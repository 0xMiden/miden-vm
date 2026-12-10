//! Constraint evaluation for the prover.
//!
//! - [`ConstraintEvaluator`]: SIMD-parallel constraint evaluation on the quotient domain
//! - `folder`: SIMD-optimized constraint folder and finalization
//! - `layout`: Constraint layout discovery (base vs extension) and alpha decomposition

mod folder;
pub(crate) mod layout;
mod packed_row_bitrev;

use alloc::vec::Vec;

use folder::ProverConstraintFolder;
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue, TwoAdicField,
};
use p3_matrix::{Matrix, dense::RowMajorMatrixView};
#[cfg(feature = "concurrent")]
use p3_maybe_rayon::prelude::*;
use packed_row_bitrev::collect_vertically_packed_row_pair_bitrev_into;

use crate::{
    air::{EvalInputs, LiftedAir, RowWindow},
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

/// Sample `i` reads logical rows `offset + i * stride` and `offset + i * stride + next`,
/// modulo the matrix height. On a grid with `D` points per trace row, one AIR transition
/// advances by `D` even when sampling skips rows. Compact scratch matrices instead store
/// each current row beside its successor in logical order (`stride = 2`, `next = 1`).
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

/// Packed inputs and folding weights shared by all quotient grids of one AIR.
pub(super) struct ConstraintEvaluator<'a, F: Field, EF: ExtensionField<F>, A: LiftedAir<F, EF>> {
    air: &'a A,
    public_values: &'a [F],
    challenges: Vec<EF::ExtensionPacking>,
    aux_values: Vec<EF::ExtensionPacking>,
    data: A::EvalData<F::Packing, EF::ExtensionPacking>,
    base_alpha_powers: Vec<Vec<F>>,
    ext_alpha_powers: Vec<EF>,
}

impl<'a, F, EF, A> ConstraintEvaluator<'a, F, EF, A>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    A::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    pub(super) fn new(air: &'a A, alpha: EF, inputs: EvalInputs<'a, F, EF>) -> Self {
        let (base_alpha_powers, ext_alpha_powers) =
            layout::get_constraint_layout::<F, EF, _>(air).decompose_alpha(alpha);
        let public_values = inputs.public_values;
        let packed_public: Vec<F::Packing> =
            public_values.iter().copied().map(Into::into).collect();
        let challenges: Vec<EF::ExtensionPacking> =
            inputs.challenges.iter().copied().map(Into::into).collect();
        let aux_values: Vec<EF::ExtensionPacking> =
            inputs.aux_values.iter().copied().map(Into::into).collect();
        let data = air.prepare(EvalInputs {
            public_values: &packed_public,
            challenges: &challenges,
            aux_values: &aux_values,
        });
        Self {
            air,
            public_values,
            challenges,
            aux_values,
            data,
            base_alpha_powers,
            ext_alpha_powers,
        }
    }

    /// Evaluate an AIR's constraints on its native quotient coset or a sparse set of extra
    /// points and return the per-AIR quotient evaluations (constraint numerator divided by
    /// `Z_{H_j}`).
    ///
    /// The AIR's native quotient evaluation coset `gJ_j` has size `n_j * D_j`,
    /// where `n_j = m` is the AIR's trace height after repetition and `D_j = 2^log_quotient_degree`
    /// is its per-AIR constraint-degree bound. For each sampled point we evaluate every
    /// constraint, fold with powers of `alpha`, multiply by the precomputed `1 / Z_H`
    /// value, and write the result:
    ///
    /// `output[i] = folded_constraints(x_i) / Z_{H_j}(x_i)`.
    ///
    /// The output has one slot per sample. Each point is written once. Interpolation,
    /// lifting and beta-accumulation into the shared quotient accumulator happen in the caller.
    ///
    /// The trace matrices use bit-reversed storage. For each sample, `private` must select
    /// the main and auxiliary rows at `x_i`, while `public` selects the corresponding rows
    /// at `y_i = x_i^(m/n)` on the original `n`-row domain. Preprocessed columns, periodic
    /// columns and selectors all use this projection. It also gives the correct denominator
    /// because `y_i^n − 1 = x_i^m − 1`.
    ///
    /// On a projected grid of size `n * D`, `inv_z_h` is a length-`D` slice. The vanishing
    /// polynomial takes only `D` distinct values by periodicity, so batch-inverting them once
    /// suffices (see [`EvaluationDomain::inv_vanishing_evals`]). Fusing the divide into the
    /// write loop saves a second pass over the output buffer.
    ///
    /// Uses SIMD-packed iteration, parallelized via rayon with the `concurrent` feature:
    /// - Processes `WIDTH` points simultaneously using packed field types
    /// - Main trace stays in base field, only aux trace uses extension field
    /// - Constraints are collected then finalized in batches via decomposed alpha powers
    ///
    /// Why we fold with `alpha`: the prover does not want to carry K separate constraint
    /// polynomials through the rest of the protocol. A random linear combination
    ///
    /// `C_fold(x) = Σₖ α^{K−1−k}·Cₖ(x)`
    ///
    /// collapses them into one numerator polynomial while preserving soundness (a non-zero
    /// constraint survives with high probability). [`layout`] records emission order so the
    /// separate base and extension folds use the same powers as the verifier's Horner fold.
    ///
    /// Why we evaluate on the native coset: the ordinary quotient `Q_j = C_j / Z_{H_j}` has degree
    /// `< n_j * D_j` by construction, so `n_j * D_j` evaluation points suffice to determine
    /// it. The committed LDE coset (size `n_j * B`, with `B >= D_j`) contains `gJ_j` as a
    /// subset, so the truncated view the caller passes in is zero-copy.
    /// When masking raises the degree beyond this grid, the caller also evaluates a sparse
    /// set of extra points to recover the missing coefficients.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn evaluate(
        &self,
        main_on_gj: RowMajorMatrixView<'_, F>,
        aux_on_gj: RowMajorMatrixView<'_, F>,
        preprocessed_on_gj: Option<RowMajorMatrixView<'_, F>>,
        eval_domain: &EvaluationDomain<F>,
        private: Rows,
        public: Rows,
        count: usize,
    ) -> Vec<EF> {
        let air = self.air;
        let periodic_lde = PeriodicLde::build(eval_domain, air.periodic_columns_matrix());
        let mut output = EF::zero_vec(count);
        type P<F> = PackedVal<F>;
        type PE<F, EF> = PackedExt<F, EF>;

        let width = P::<F>::WIDTH;
        let inv_z_h = eval_domain.inv_vanishing_evals();
        // Precompute selectors over the projected evaluation coset.
        let sels = eval_domain.selectors();

        let aux_ef_width = air.aux_width();
        let base_count = self.base_alpha_powers[0].len();
        let ext_count = self.ext_alpha_powers.len();

        // Main trace width
        let main_width = main_on_gj.width();
        let preprocessed_width = preprocessed_on_gj.as_ref().map_or(0, Matrix::width);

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

                // Extract packed selectors from precomputed vectors. A short final pack can
                // wrap around the public grid. Arithmetic is lane-wise, and the write below
                // discards lanes beyond the end of the output slice.
                let start = public.at(i_start) & (sels.is_first_row.len() - 1);
                let selectors = if public.stride == 1 && start + width <= sels.is_first_row.len() {
                    sels.packed_at::<P<F>>(start)
                } else {
                    let gather = |values: &[F]| {
                        P::<F>::from_fn(|lane| {
                            values[public.at(i_start + lane) & (values.len() - 1)]
                        })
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
                    packed_randomness: &self.challenges,
                    public_values: self.public_values,
                    periodic_values: &periodic_values,
                    permutation_values: &self.aux_values,
                    selectors,
                    base_constraints: Vec::with_capacity(base_count),
                    ext_constraints: Vec::with_capacity(ext_count),
                };

                #[cfg(debug_assertions)]
                crate::air::debug::check_builder_shape(air, &folder);
                air.eval(&mut folder, &self.data);
                let folded =
                    folder.finalize_constraints(&self.base_alpha_powers, &self.ext_alpha_powers);

                // Unpack the folded result, multiply by 1/Z_H (modular indexing since Z_H
                // takes only D distinct values on the projected grid), and write into the output
                // chunk. A sparse sample uses its public grid index, even when the
                // output is dense.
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
        output
    }
}
