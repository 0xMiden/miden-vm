//! Constraint evaluation for the prover.
//!
//! - `evaluate_constraints_into`: SIMD-parallel constraint evaluation on the quotient domain
//! - `folder`: SIMD-optimized constraint folder and finalization
//! - `layout`: Constraint layout discovery (base vs extension) and alpha decomposition

mod folder;
pub(crate) mod layout;
mod packed_row_bitrev;

use alloc::vec::Vec;

use folder::ProverConstraintFolder;
use p3_field::{
    Algebra, BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue,
    TwoAdicField,
};
use p3_matrix::{Matrix, dense::RowMajorMatrixView};
#[cfg(feature = "concurrent")]
use p3_maybe_rayon::prelude::*;
use packed_row_bitrev::collect_vertically_packed_row_pair_bitrev_into;

use crate::{
    air::{LiftedAir, RowWindow, symbolic::ConstraintLayout},
    domain::EvaluationDomain,
    prover::periodic::PeriodicLde,
    selectors::Selectors,
};

/// Row-blocks (`i_start = r * packing_width`) processed per rayon task.
const ROW_BLOCKS_PER_PARALLEL_TASK: usize = 32;

/// Type alias for packed base field from F.
type PackedVal<F> = <F as Field>::Packing;

/// Type alias for packed extension field from EF.
type PackedExt<F, EF> = <EF as ExtensionField<F>>::ExtensionPacking;

/// Logical row indices on a bit-reversed matrix. The step to the successor is
/// independent of the distance between sampled points.
#[derive(Clone, Copy)]
pub(super) struct Rows {
    pub offset: usize,
    pub stride: usize,
    pub next: usize,
}

impl Rows {
    fn at(self, i: usize) -> usize {
        self.offset + self.stride * i
    }
}

/// Fold constraints with alpha and divide by the trace vanishing polynomial.
/// Public columns and selectors are indexed on the original row domain, so
/// their indices wrap when a private trace repeats. The private scratch grid
/// can also interleave current and successor rows.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_constraints_into<F, EF, A>(
    output: &mut [EF],
    air: &A,
    main_on_gj: RowMajorMatrixView<'_, F>,
    preprocessed_on_gj: Option<RowMajorMatrixView<'_, F>>,
    aux_on_gj: RowMajorMatrixView<'_, F>,
    private: Rows,
    public: Rows,
    eval_domain: &EvaluationDomain<F>,
    alpha: EF,
    randomness: &[EF],
    public_values: &[F],
    periodic_lde: &PeriodicLde<F>,
    layout: &ConstraintLayout,
    permutation_values: &[EF],
) where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    PackedExt<F, EF>: Algebra<EF> + Algebra<PackedVal<F>> + BasedVectorSpace<PackedVal<F>>,
    A: LiftedAir<F, EF>,
    A::EvalData<PackedVal<F>, PackedExt<F, EF>>: Sync,
{
    type P<F> = PackedVal<F>;
    type PE<F, EF> = PackedExt<F, EF>;

    let width = P::<F>::WIDTH;
    let inv_z_h = eval_domain.inv_vanishing_evals();
    let sels = eval_domain.selectors();

    // ─── Decompose alpha powers by constraint layout ───
    let aux_ef_width = air.aux_width();
    let base_count = layout.base_indices.len();
    let ext_count = layout.ext_indices.len();
    let (base_alpha_powers, ext_alpha_powers) = layout.decompose_alpha(alpha);

    // Main trace width
    let main_width = main_on_gj.width();
    let preprocessed_width = preprocessed_on_gj.as_ref().map_or(0, Matrix::width);

    // Pack randomness for aux trace
    let packed_randomness: Vec<PE<F, EF>> = randomness.iter().copied().map(Into::into).collect();

    // Pack permutation values
    let packed_perm_values: Vec<PE<F, EF>> =
        permutation_values.iter().copied().map(Into::into).collect();

    let packed_public_values: Vec<P<F>> = public_values.iter().copied().map(Into::into).collect();
    let data = air.prepare(crate::air::EvalInputs {
        public_values: &packed_public_values,
        challenges: &packed_randomness,
        aux_values: &packed_perm_values,
    });

    let points_per_task = width * ROW_BLOCKS_PER_PARALLEL_TASK;

    let eval_big_slice = |main_buf: &mut Vec<P<F>>,
                          preproc_buf: &mut Vec<P<F>>,
                          aux_base_buf: &mut Vec<P<F>>,
                          aux_pe_buf: &mut Vec<PE<F, EF>>,
                          g: usize,
                          big_slice: &mut [EF]| {
        for (sub_r, chunk) in big_slice.chunks_mut(width).enumerate() {
            let r = g * ROW_BLOCKS_PER_PARALLEL_TASK + sub_r;
            let i_start = r * width;

            let start = public.at(i_start) & (sels.is_first_row.len() - 1);
            let selectors = if public.stride == 1 && start + width <= sels.is_first_row.len() {
                sels.packed_at::<P<F>>(start)
            } else {
                let gather = |values: &[F]| {
                    P::<F>::from_fn(|lane| values[public.at(i_start + lane) & (values.len() - 1)])
                };
                Selectors {
                    is_first_row: gather(&sels.is_first_row),
                    is_last_row: gather(&sels.is_last_row),
                    is_transition: gather(&sels.is_transition),
                }
            };

            // Get main trace as packed row pair (stays in base field)
            collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                &main_on_gj,
                private.at(i_start),
                private.stride,
                private.next,
                main_buf,
            );
            let main_mat = RowMajorMatrixView::new(main_buf.as_slice(), main_width);

            // Get preprocessed trace as packed row pair (when present). For AIRs
            // without preprocessed columns, the window is empty and the AIR must
            // not call `builder.preprocessed()`.
            let preprocessed = if let Some(view) = preprocessed_on_gj.as_ref() {
                collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                    view,
                    public.at(i_start),
                    public.stride,
                    public.next,
                    preproc_buf,
                );
                let m = RowMajorMatrixView::new(preproc_buf.as_slice(), preprocessed_width);
                RowWindow::from_view(&m)
            } else {
                let empty: &[P<F>] = &[];
                RowWindow::from_two_rows(empty, empty)
            };

            // Get aux trace as packed row pair and convert to packed extension field
            collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                &aux_on_gj,
                private.at(i_start),
                private.stride,
                private.next,
                aux_base_buf,
            );

            // Convert from packed base field to packed extension field
            // Each EF element is formed from DIMENSION consecutive base field elements
            aux_pe_buf.clear();
            aux_pe_buf.reserve(aux_ef_width * 2);
            for i in 0..aux_ef_width * 2 {
                aux_pe_buf.push(PE::<F, EF>::from_basis_coefficients_fn(|j| {
                    aux_base_buf[i * EF::DIMENSION + j]
                }));
            }
            let aux_mat = RowMajorMatrixView::new(aux_pe_buf.as_slice(), aux_ef_width);

            // Get packed periodic values
            let periodic_values: Vec<P<F>> =
                periodic_lde.packed_values_at(public.at(i_start), public.stride).collect();

            // Build packed folder and evaluate constraints
            let mut folder: ProverConstraintFolder<'_, F, EF> = ProverConstraintFolder {
                main: RowWindow::from_view(&main_mat),
                preprocessed,
                aux: RowWindow::from_view(&aux_mat),
                packed_randomness: &packed_randomness,
                public_values,
                periodic_values: &periodic_values,
                permutation_values: &packed_perm_values,
                selectors,
                base_constraints: Vec::with_capacity(base_count),
                ext_constraints: Vec::with_capacity(ext_count),
            };

            #[cfg(debug_assertions)]
            crate::air::debug::check_builder_shape(air, &folder);
            air.eval(&mut folder, &data);
            let folded = folder.finalize_constraints(&base_alpha_powers, &ext_alpha_powers);

            // Unpack the folded result, multiply by 1/Z_H (modular indexing since Z_H
            // takes only D_j distinct values on gJ_j), and write into the output chunk.
            for (k, (slot, val)) in
                chunk.iter_mut().zip(PE::<F, EF>::to_ext_iter([folded])).enumerate()
            {
                *slot = val * inv_z_h[public.at(i_start + k) & (inv_z_h.len() - 1)];
            }
        }
    };

    #[cfg(feature = "concurrent")]
    output.par_chunks_mut(points_per_task).enumerate().for_each_init(
        || {
            (
                Vec::<P<F>>::new(),
                Vec::<P<F>>::new(),
                Vec::<P<F>>::new(),
                Vec::<PE<F, EF>>::new(),
            )
        },
        |(main_buf, preproc_buf, aux_base_buf, aux_pe_buf), (g, big_slice)| {
            eval_big_slice(main_buf, preproc_buf, aux_base_buf, aux_pe_buf, g, big_slice);
        },
    );

    #[cfg(not(feature = "concurrent"))]
    {
        let mut main_buf = Vec::<P<F>>::new();
        let mut preproc_buf = Vec::<P<F>>::new();
        let mut aux_base_buf = Vec::<P<F>>::new();
        let mut aux_pe_buf = Vec::<PE<F, EF>>::new();
        output.chunks_mut(points_per_task).enumerate().for_each(|(g, big_slice)| {
            eval_big_slice(
                &mut main_buf,
                &mut preproc_buf,
                &mut aux_base_buf,
                &mut aux_pe_buf,
                g,
                big_slice,
            );
        });
    }
}
