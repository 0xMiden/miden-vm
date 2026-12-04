//! Ordinary proofs lift quotient coefficients directly into the batch accumulator.
//! Blinded proofs combine selected coset evaluations before recovering the masked chunks.

mod compact;
pub(super) mod eligibility;

use alloc::{vec, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, TwoAdicField, par_add_scaled_slice_in_place,
    par_scale_slice_in_place,
};
use p3_matrix::{Matrix, bitrev::BitReversibleMatrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;

use super::{
    ProverError,
    blinding::{Blinding, matrix_size, salt_matrix},
};
use crate::{
    Preprocessed, StarkConfig,
    air::{BaseAir, LiftedAir, MultiAir, Statement},
    domain::{Coset, EvaluationDomain, LiftedDomain},
    lmcs::Lmcs,
    order::{AirPosition, TraceOrder},
    prover::{
        commit::Committed,
        constraints::{QuotientCosets, evaluate_constraints_into, layout::get_constraint_layout},
        periodic::PeriodicLde,
    },
};

/// Ordinary quotients hold lifted coefficients. Blinded quotients hold the selected evaluations.
pub(super) struct QuotientSamples<EF> {
    cosets: QuotientCosets,
    values: Vec<EF>,
}

/// Evaluates the same AIR constraints on private and public grids in both modes.
pub(super) struct QuotientEvaluator<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    pub(super) config: &'a SC,
    pub(super) statement: &'a Statement<F, EF, MA>,
    pub(super) order: &'a TraceOrder,
    pub(super) domains: &'a [LiftedDomain<F>],
    pub(super) degrees: &'a [u8],
    pub(super) main: &'a Committed<F, RowMajorMatrix<F>, SC::Lmcs>,
    pub(super) aux: &'a Committed<F, RowMajorMatrix<F>, SC::Lmcs>,
    pub(super) main_extra: &'a [Option<RowMajorMatrix<F>>],
    pub(super) aux_extra: &'a [Option<RowMajorMatrix<F>>],
    pub(super) preprocessed: Option<&'a Preprocessed<F, SC::Lmcs>>,
    pub(super) aux_values: &'a [Vec<EF>],
    pub(super) challenges: &'a [EF],
    pub(super) alpha: EF,
}

impl<F, EF, MA, SC> QuotientEvaluator<'_, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    /// Aggregate ordinary quotients in coefficient form and blinded quotients on selected cosets.
    pub(super) fn aggregate(
        &self,
        degree: u8,
        extra_capacity: u8,
        height: usize,
        beta: EF,
        cosets: QuotientCosets,
    ) -> Result<QuotientSamples<EF>, ProverError> {
        let setup_slots =
            self.order.preprocessed_trace_index_for_air::<F, EF, _>(self.statement.airs());
        if extra_capacity == 0 {
            // Lift each native quotient by X -> X^(L/m), retaining its Horner weight.
            let mut acc = EF::zero_vec(matrix_size::<EF>(height, 1)?);
            for position in self.order.positions(&setup_slots) {
                let native = self.domains[position.private];
                let lift = (height >> degree) / native.trace_height();
                let weight = beta.exp_u64((self.domains.len() - 1 - position.private) as u64);
                let values = self.evaluate(position, 0, QuotientCosets::All)?;
                let q = self.config.dft().coset_idft_algebra(values, native.lde_shift());
                debug_assert!(q.len() <= acc.len() / lift);
                acc.par_chunks_mut(lift)
                    .zip(q.par_iter())
                    .for_each(|(row, &c)| row[0] += c * weight);
            }
            return Ok(QuotientSamples { cosets, values: acc });
        }

        let mut accumulator = Vec::new();
        for position in self.order.positions(&setup_slots) {
            let air_degree = self.degrees[position.air];
            // A lower-degree AIR uses its entire smaller native FFT grid. Interpolate before
            // selecting cosets so its contribution agrees with the full-grid prover everywhere.
            let evals = if degree == air_degree {
                self.evaluate(position, extra_capacity, cosets)?
            } else {
                let native = self.evaluate(position, extra_capacity, QuotientCosets::All)?;
                let mut evals = upsample_evals::<F, EF, _>(
                    self.config.dft(),
                    native,
                    (degree - air_degree).into(),
                );
                if let QuotientCosets::ReconstructionAndExtra { chunks } = cosets {
                    select_quotient_cosets(&mut evals, chunks);
                }
                evals
            };
            cyclic_extend_and_accumulate(&mut accumulator, evals, beta);
        }
        // The declared capacity can exceed every native height.
        let height = cosets.sample_count(height);
        if accumulator.len() < height {
            matrix_size::<EF>(height, 1)?;
            accumulator.reserve_exact(height - accumulator.len());
            while accumulator.len() < height {
                accumulator.extend_from_within(..);
            }
        }
        debug_assert_eq!(accumulator.len(), height);
        Ok(QuotientSamples { cosets, values: accumulator })
    }

    fn evaluate(
        &self,
        position: AirPosition,
        extra_capacity: u8,
        cosets: QuotientCosets,
    ) -> Result<Vec<EF>, ProverError> {
        let domain = self.domains[position.private];
        let slack = self.config.pcs().rate_slack().0 != 0;
        let log_rows = domain.log_trace_height() - if slack { 0 } else { extra_capacity };
        let native = domain.with_row_subgroup(log_rows);
        let evaluation_log = self.degrees[position.air] + extra_capacity;
        if evaluation_log <= native.log_blowup() {
            return self.evaluate_grid(
                &position,
                native.evaluation_domain(evaluation_log),
                cosets,
                None,
            );
        }

        // D = blowup. The committed grid contains the even cosets. Its first odd
        // neighbour has the same row rotation, so the regular evaluator applies to it too.
        if let QuotientCosets::ReconstructionAndExtra { chunks } = cosets {
            let mut samples = self.evaluate_grid(
                &position,
                native.evaluation_domain(evaluation_log - 1),
                QuotientCosets::All,
                None,
            )?;
            let extra = self.evaluate_grid(
                &position,
                native.odd_lde_coset().evaluation_domain(0),
                QuotientCosets::All,
                Some((
                    self.main_extra[position.private].as_ref().expect("extra main coset"),
                    self.aux_extra[position.private].as_ref().expect("extra auxiliary coset"),
                )),
            )?;
            // Interleave in place from the back so no unread reconstruction value is lost.
            samples.resize(matrix_size::<EF>(extra.len(), chunks + 1)?, EF::ZERO);
            for (row, value) in extra.into_iter().enumerate().rev() {
                let src = row * chunks;
                let dst = row * (chunks + 1);
                samples.copy_within(src..src + chunks, dst);
                samples[dst + chunks] = value;
            }
            return Ok(samples);
        }

        // If the divisibility or symbolic check failed, reproduce the full-grid diagnostic.
        // The 2m-point prefix interpolates the already shifted polynomial, so extend it
        // without adding another shift. Only this fallback needs the doubled allocation.
        let wide = LiftedDomain::try_with_extra_capacity(log_rows + 1, domain.log_blowup(), 1)?
            .with_row_subgroup(log_rows);
        debug_assert_eq!(wide.lde_shift(), native.lde_shift());
        let grid = wide.evaluation_domain(evaluation_log);
        let expand = |tree: &Committed<F, RowMajorMatrix<F>, SC::Lmcs>| {
            let prefix =
                tree.evals_on_quotient_domain(position.private, &native.evaluation_domain(1));
            matrix_size::<F>(grid.size(), prefix.width())?;
            Ok::<_, ProverError>(
                self.config
                    .dft()
                    .lde_batch(prefix.to_row_major_matrix(), usize::from(evaluation_log - 1))
                    .bit_reverse_rows(),
            )
        };
        self.evaluate_grid(&position, grid, cosets, Some((&expand(self.main)?, &expand(self.aux)?)))
    }

    /// A shifted scratch grid also needs its own public, periodic and selector evaluations.
    fn evaluate_grid(
        &self,
        position: &AirPosition,
        private_grid: EvaluationDomain<F>,
        cosets: QuotientCosets,
        scratch: Option<(&RowMajorMatrix<F>, &RowMajorMatrix<F>)>,
    ) -> Result<Vec<EF>, ProverError> {
        let AirPosition { air: index, private, setup } = *position;
        let air = &self.statement.airs()[index];
        let public_grid = private_grid
            .lifted()
            .project_rows(private_grid.log_trace_height() - self.order.log_heights()[index])
            .evaluation_domain(private_grid.log_quotient_degree());
        let public_scratch;
        let (main, aux, public) = if let Some((main, aux)) = scratch {
            public_scratch = air
                .preprocessed_trace()
                .map(|table| {
                    matrix_size::<F>(public_grid.size(), table.width)?;
                    Ok::<_, ProverError>(
                        self.config
                            .dft()
                            .coset_lde_batch(
                                table,
                                usize::from(public_grid.log_quotient_degree()),
                                public_grid.shift(),
                            )
                            .bit_reverse_rows(),
                    )
                })
                .transpose()?;
            (
                main.as_view().bit_reverse_rows(),
                aux.as_view().bit_reverse_rows(),
                public_scratch.as_ref().map(|m| m.as_view().bit_reverse_rows()),
            )
        } else {
            (
                self.main.evals_on_quotient_domain(private, &private_grid),
                self.aux.evals_on_quotient_domain(private, &private_grid),
                self.preprocessed.zip(setup).map(|(setup, slot)| {
                    setup.committed().evals_on_quotient_domain(slot, &public_grid)
                }),
            )
        };
        let periodic = PeriodicLde::build(&public_grid, air.periodic_columns_matrix());
        let layout = get_constraint_layout::<F, EF, _>(air);
        let vanishing_inverses = private_grid.inv_vanishing_evals();

        let size = cosets.sample_count(private_grid.size());
        let mut quotient = EF::zero_vec(matrix_size::<EF>(size, 1)?);
        tracing::debug_span!(target: "miden::vm::prove", "eval_instance",
            instance = index, native_height = private_grid.size(), samples = size,
        )
        .in_scope(|| {
            evaluate_constraints_into::<F, EF, _>(
                &mut quotient,
                cosets,
                air,
                &main,
                public.as_ref(),
                &aux,
                &private_grid,
                &public_grid,
                self.alpha,
                &self.challenges[..air.num_randomness()],
                &self.statement.air_inputs()[index],
                &periodic,
                &layout,
                &self.aux_values[index],
                &vanishing_inverses,
            );
        });
        Ok(quotient)
    }
}

/// Pack each row's even reconstruction cosets followed by its first odd coset.
fn select_quotient_cosets<EF: Copy>(values: &mut Vec<EF>, chunks: usize) {
    let rows = values.len() / (2 * chunks);
    for row in 0..rows {
        let src = row * (2 * chunks);
        let dst = row * (chunks + 1);
        let extra = values[src + 1];
        for column in 0..chunks {
            values[dst + column] = values[src + 2 * column];
        }
        values[dst + chunks] = extra;
    }
    values.truncate(rows * (chunks + 1));
}

// ============================================================================
// Domain lifting and accumulation
// ============================================================================

/// Low-degree extend coset evaluations onto a larger two-adic coset.
///
/// Treats `evals` as evaluations of a polynomial `p` on a coset `g*H` of size
/// `evals.len()`, and returns evaluations of the same `p` on the coset `g*K`
/// of size `evals.len() << added_bits` (same shift `g`, larger two-adic
/// subgroup).
///
/// # Precondition
///
/// `deg(p) < evals.len()`. If the input evaluations are of a polynomial whose
/// actual degree is `>= evals.len()`, this function silently returns evaluations
/// of a different polynomial (the unique degree-`< evals.len()` interpolant of
/// the input). The caller is responsible for ensuring the degree bound.
pub(crate) fn upsample_evals<F, EF, DFT>(dft: &DFT, evals: Vec<EF>, added_bits: usize) -> Vec<EF>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    DFT: TwoAdicSubgroupDft<F>,
{
    if added_bits == 0 {
        return evals;
    }

    dft.lde_algebra_batch(RowMajorMatrix::new_col(evals), added_bits).values
}

/// Fold a new AIR's quotient contribution into the cross-AIR accumulator via one
/// Horner step, after lifting the prior accumulator onto the larger coset:
///
/// ```text
/// acc <- lift_r(acc) * beta + contribution,    r = contribution.len() / acc.len()
/// ```
///
/// On return, `accumulator.len() == contribution.len()`. Both grids have the same
/// coset selection, so the larger grid contains a whole number of smaller-grid periods.
/// For a contribution on `g * H_m`, a nonempty prior accumulator must be evaluated on
/// `g^r * H_n`, where `n` and `m` are their lengths and `r = m / n`.
///
/// # Why
///
/// - **Scale before repetition.** Multiply the smaller accumulator once, then add its cyclic
///   repetitions into the owned contribution buffer. This avoids allocating a lifted copy.
/// - **Cyclic repetition = polynomial lift on two-adic cosets.** Compatible subgroup generators
///   satisfy `(g * omega_m^i)^r = g^r * omega_n^i`. Repeating the old values in natural order
///   therefore evaluates `P(X^r)` on the larger coset.
pub(super) fn cyclic_extend_and_accumulate<EF: Field>(
    accumulator: &mut Vec<EF>,
    contribution: Vec<EF>,
    beta: EF,
) {
    debug_assert!(accumulator.is_empty() || contribution.len().is_multiple_of(accumulator.len()));

    if accumulator.is_empty() {
        *accumulator = contribution;
        return;
    }

    if accumulator.len() == contribution.len() {
        // No lift needed; fuse the Horner mul and add into a single packed pass by
        // computing `contribution + beta * accumulator` in place on the (owned)
        // contribution buffer and swapping it in.
        let mut contribution = contribution;
        par_add_scaled_slice_in_place(&mut contribution, accumulator, beta);
        *accumulator = contribution;
        return;
    }

    par_scale_slice_in_place(accumulator, beta);
    let mut contribution = contribution;
    contribution.par_chunks_mut(accumulator.len()).for_each(|period| {
        period
            .par_iter_mut()
            .zip(accumulator.par_iter())
            .for_each(|(new, old)| *new += *old);
    });
    *accumulator = contribution;
}

// ============================================================================
// Quotient decomposition + commitment
// ============================================================================

/// Commit the ordinary quotient from its coefficients. A blinded quotient additionally
/// recovers the overflow from selected cosets or the full doubled grid to correlate the masks.
pub(super) fn commit_quotient<F, EF, SC>(
    config: &SC,
    samples: QuotientSamples<EF>,
    reconstruction: &EvaluationDomain<F>,
    pcs: &LiftedDomain<F>,
    degree_bound: usize,
    blinding: Option<&mut Blinding<'_, F>>,
) -> Result<Committed<F, RowMajorMatrix<F>, SC::Lmcs>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let QuotientSamples { cosets, values } = samples;
    let height = pcs.lde_height();
    let width = reconstruction.quotient_degree() * EF::DIMENSION;
    let elements = matrix_size::<F>(height, width)?;
    let Some(blinding) = blinding else {
        let lde = quotient_chunk_lde_from_coefficients(config, values, reconstruction);
        return Ok(Committed::new(config.lmcs().build_aligned_tree(vec![lde])));
    };

    let q_evals = values;
    let mut chunks = match cosets {
        QuotientCosets::All => blinded_chunk_coefficients(
            config.dft(),
            q_evals,
            reconstruction,
            degree_bound,
            blinding,
        )?,
        QuotientCosets::ReconstructionAndExtra { .. } => compact::blinded_chunk_coefficients(
            config.dft(),
            q_evals,
            reconstruction,
            degree_bound,
            blinding,
        )?,
    };
    chunks.values.resize(elements, F::ZERO);
    let chunks = config.dft().coset_dft_batch(chunks, pcs.lde_shift()).bit_reverse_rows();

    let mask_elements = matrix_size::<F>(height, EF::DIMENSION)?;
    let mask_height = config
        .pcs()
        .coefficient_bound(pcs.log_trace_height())
        .filter(|&n| n <= height)
        .ok_or(ProverError::BlindingCapacity)?;
    let mut mask: Vec<F> = (0..mask_height * EF::DIMENSION).map(|_| blinding.draw()).collect();
    mask.resize(mask_elements, F::ZERO);
    let mask = config
        .dft()
        .coset_dft_batch(RowMajorMatrix::new(mask, EF::DIMENSION), pcs.lde_shift())
        .bit_reverse_rows();
    let salt = salt_matrix(config, height, blinding)?;

    Ok(Committed::new(
        config.lmcs().build_aligned_with_optional_salt(vec![chunks, mask], Some(salt)),
    ))
}

/// Compute chunks q_j + (X^L - a_j) u_j. Here q_j is the residue of Q
/// modulo X^L - a_j, and the masks satisfy Σ_j b_j u_j = Q div ∏_j(X^L - a_j).
/// Multiplying the j-th Lagrange reconstruction weight by X^L - a_j gives
/// b_j ∏_j(X^L - a_j), so the chunks reconstruct Q everywhere.
fn blinded_chunk_coefficients<F, EF>(
    dft: &impl TwoAdicSubgroupDft<F>,
    q_evals: Vec<EF>,
    reconstruction: &EvaluationDomain<F>,
    degree_bound: usize,
    blinding: &mut Blinding<'_, F>,
) -> Result<RowMajorMatrix<F>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    let rows = reconstruction.trace_height();
    let chunks = reconstruction.quotient_degree();
    let grid = reconstruction.size();
    debug_assert_eq!(q_evals.len(), 2 * grid);
    debug_assert!(degree_bound <= 2 * grid);
    debug_assert!(blinding.h <= rows);
    let q = dft
        .coset_idft_algebra_batch(RowMajorMatrix::new_col(q_evals), reconstruction.shift())
        .values;
    if let Some(last) = q[degree_bound..].iter().rposition(|c| !c.is_zero()) {
        return Err(ProverError::QuotientDegreeTooHigh {
            degree: last + degree_bound,
            bound: degree_bound,
        });
    }

    let basis = reconstruction.recomposition_inputs();
    let mut coeffs = EF::zero_vec(matrix_size::<EF>(2 * rows, chunks)?);
    let nodes = basis.shift_ratio.shifted_powers(basis.first_shift).take(chunks);
    for (j, node) in nodes.enumerate() {
        for (block, power) in q.chunks_exact(rows).zip(node.powers()) {
            for (row, &coefficient) in block.iter().enumerate() {
                coeffs[row * chunks + j] += coefficient * power;
            }
        }
    }
    // P = X^(LD) - a_0^D, so Q div P is the high part of Q.
    for (hi, &tail) in coeffs[grid..].chunks_exact_mut(chunks).zip(&q[grid..]) {
        hi[chunks - 1] = tail;
    }
    Ok(mask_chunk_coefficients(coeffs, reconstruction, blinding))
}

/// The low block contains the residues Q mod (X^L - a_j). The high block is zero except
/// for its final column, which contains T = Q div P for P = ∏(X^L - a_j).
fn mask_chunk_coefficients<F, EF>(
    mut coeffs: Vec<EF>,
    reconstruction: &EvaluationDomain<F>,
    blinding: &mut Blinding<'_, F>,
) -> RowMajorMatrix<F>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    let chunks = reconstruction.quotient_degree();
    let last = chunks - 1;
    let (low, high) = coeffs.split_at_mut(reconstruction.size());
    let basis = reconstruction.recomposition_inputs();
    let mut node = basis.first_shift;
    let mut weight = basis.first_weight;
    for j in 0..last {
        for (lo, hi) in
            low.chunks_exact_mut(chunks).zip(high.chunks_exact_mut(chunks)).take(blinding.h)
        {
            let mask = blinding.draw_extension::<EF>();
            hi[j] = mask;
            hi[last] -= mask * weight;
            lo[j] -= mask * node;
        }
        node *= basis.shift_ratio;
        weight *= basis.shift_ratio;
    }
    // Solve ∑ b_j u_j = T for the final mask and apply (X^L - a_last)u_last.
    let last_inverse_weight = weight.inverse();
    for (lo, hi) in low.chunks_exact_mut(chunks).zip(high.chunks_exact_mut(chunks)) {
        hi[last] *= last_inverse_weight;
        lo[last] -= hi[last] * node;
    }
    RowMajorMatrix::new(
        <EF as BasedVectorSpace<F>>::flatten_to_base(coeffs),
        chunks * EF::DIMENSION,
    )
}

/// Decompose an ordinary quotient in coefficient form and evaluate its chunks on the PCS grid.
pub fn quotient_chunk_lde_from_coefficients<F, EF, SC>(
    config: &SC,
    q: Vec<EF>,
    domain: &EvaluationDomain<F>,
) -> p3_matrix::bitrev::BitReversedMatrixView<RowMajorMatrix<F>>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let rows = domain.trace_height();
    let width = domain.quotient_degree();
    debug_assert_eq!(q.len(), domain.size());
    // Evaluate the blocks of L coefficients as a polynomial in X^L at each node.
    let residues = config.dft().coset_dft_algebra_batch(
        RowMajorMatrix::new(q, rows),
        domain.recomposition_inputs().first_shift,
    );
    let mut coeffs = EF::zero_vec(domain.size());
    residues.transpose_into(&mut p3_matrix::dense::RowMajorMatrixViewMut::new(&mut coeffs, width));
    let chunks = RowMajorMatrix::new(
        <EF as BasedVectorSpace<F>>::flatten_to_base(coeffs),
        width * EF::DIMENSION,
    );
    super::lde::coefficient_lde(chunks, &[], *domain.lifted(), None)
        .0
        .bit_reverse_rows()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_dft::{NaiveDft, TwoAdicSubgroupDft};
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_matrix::{Matrix, dense::RowMajorMatrix};

    use super::upsample_evals;
    use crate::testing::configs::goldilocks_poseidon2::{Felt, QuadFelt};

    #[test]
    fn full_grid_detects_a_quotient_that_vanishes_on_every_selected_coset() {
        use rand::{SeedableRng, rngs::StdRng};

        use super::{Coset, LiftedDomain, ProverError, blinded_chunk_coefficients};
        use crate::prover::blinding::test_blinding;

        let domain = LiftedDomain::<Felt>::try_with_extra_capacity(5, 3, 1).unwrap();
        let reconstruction = domain.with_row_subgroup(4).evaluation_domain(3);
        let grid = domain.evaluation_domain(3);
        let rows = reconstruction.trace_height();
        let size = reconstruction.size();
        let degree = size + rows;
        let roots = reconstruction.shift().exp_u64(size as u64);
        let extra = (grid.shift() * grid.generator()).exp_u64(rows as u64);
        let full: Vec<QuadFelt> = grid
            .points()
            .into_iter()
            .map(|x| ((x.exp_u64(size as u64) - roots) * (x.exp_u64(rows as u64) - extra)).into())
            .collect();
        let mut selected = full.clone();
        super::select_quotient_cosets(&mut selected, reconstruction.quotient_degree());
        assert!(selected.iter().all(Field::is_zero));

        let mut rng = StdRng::seed_from_u64(3);
        let err = blinded_chunk_coefficients(
            &NaiveDft,
            full,
            &reconstruction,
            degree,
            &mut test_blinding(8, &mut rng),
        )
        .unwrap_err();
        assert!(matches!(err, ProverError::QuotientDegreeTooHigh { degree: actual, bound }
            if actual == degree && bound == degree));
    }

    #[test]
    fn blinded_chunks_reconstruct_the_full_grid_polynomial() {
        use p3_field::BasedVectorSpace;
        use rand::{SeedableRng, rngs::StdRng};

        use super::{Coset, LiftedDomain, blinded_chunk_coefficients};
        use crate::prover::blinding::test_blinding;

        for log_chunks in [0, 1, 3] {
            let domain = LiftedDomain::<Felt>::try_with_extra_capacity(5, 3, 1).unwrap();
            let reconstruction = domain.with_row_subgroup(4).evaluation_domain(log_chunks);
            let size = reconstruction.size();
            let bound = size + 4;
            let q: Vec<_> = (0..bound)
                .map(|i| {
                    QuadFelt::from_basis_coefficients_fn(|limb| Felt::from_usize(i + limb + 1))
                })
                .collect();
            let grid = domain.evaluation_domain(log_chunks);
            let horner = |point: QuadFelt| {
                q.iter()
                    .rev()
                    .fold(QuadFelt::ZERO, |acc, &coefficient| acc * point + coefficient)
            };
            let q_evals: Vec<_> = grid.points().into_iter().map(|x| horner(x.into())).collect();
            let chunks = reconstruction.quotient_degree();
            let compact_evals: Vec<_> = q_evals
                .chunks_exact(2 * chunks)
                .flat_map(|row| row.iter().step_by(2).copied().chain(core::iter::once(row[1])))
                .collect();

            for seed in [13, 17] {
                let mut rng = StdRng::seed_from_u64(seed);
                let mut blinding = test_blinding(8, &mut rng);
                let coefficients = blinded_chunk_coefficients(
                    &NaiveDft,
                    q_evals.clone(),
                    &reconstruction,
                    bound,
                    &mut blinding,
                )
                .unwrap();
                let mut compact_rng = StdRng::seed_from_u64(seed);
                let compact = super::compact::blinded_chunk_coefficients(
                    &NaiveDft,
                    compact_evals.clone(),
                    &reconstruction,
                    bound,
                    &mut test_blinding(8, &mut compact_rng),
                )
                .unwrap();
                assert_eq!(compact, coefficients);
                assert_eq!(rand::Rng::next_u64(&mut rng), rand::Rng::next_u64(&mut compact_rng));
                let width = coefficients.width;
                let points = [
                    QuadFelt::from(reconstruction.shift()),
                    QuadFelt::from(Felt::from_u8(7)),
                    QuadFelt::from_basis_coefficients_fn(|i| Felt::from_usize(8 + i)),
                ];
                for point in points {
                    let values: Vec<_> = (0..chunks)
                        .map(|j| {
                            coefficients.values.chunks_exact(width).rev().fold(
                                QuadFelt::ZERO,
                                |acc, row| {
                                    let limbs = &row
                                        [j * <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION..]
                                        [..<QuadFelt as BasedVectorSpace<Felt>>::DIMENSION];
                                    acc * point
                                        + QuadFelt::from_basis_coefficients_slice(limbs).unwrap()
                                },
                            )
                        })
                        .collect();
                    assert_eq!(reconstruction.reconstruct_quotient(point, &values), horner(point));
                }
            }

            for compact in [false, true] {
                let mut rng = StdRng::seed_from_u64(3);
                let mut before = StdRng::seed_from_u64(3);
                let encode = if compact {
                    super::compact::blinded_chunk_coefficients
                } else {
                    blinded_chunk_coefficients
                };
                let samples = if compact { &compact_evals } else { &q_evals };
                let err = encode(
                    &NaiveDft,
                    samples.clone(),
                    &reconstruction,
                    bound - 1,
                    &mut test_blinding(8, &mut rng),
                )
                .unwrap_err();
                assert!(matches!(err, super::ProverError::QuotientDegreeTooHigh {
                    degree, bound: limit,
                } if degree == bound - 1 && limit == bound - 1));
                assert_eq!(rand::Rng::next_u64(&mut rng), rand::Rng::next_u64(&mut before));
            }
        }
    }

    fn coeffs(height: usize) -> Vec<QuadFelt> {
        (0..height).map(|i| QuadFelt::from_u64((i as u64) + 1)).collect()
    }

    /// Checks that `upsample_evals` on `dft` produces the same result as a direct
    /// coset DFT of zero-padded coefficients.
    fn assert_upsample_matches_direct<D: TwoAdicSubgroupDft<Felt>>(dft: &D, shift: Felt) {
        let small_height = 8;
        let added_bits = 2;
        let large_height = small_height << added_bits;

        let small_coeffs = RowMajorMatrix::new(coeffs(small_height), 1);
        let small_evals = NaiveDft.coset_dft_algebra_batch(small_coeffs, shift).values;

        let mut large_coeffs = coeffs(small_height);
        large_coeffs.resize(large_height, QuadFelt::ZERO);
        let direct_large = NaiveDft
            .coset_dft_algebra_batch(RowMajorMatrix::new(large_coeffs, 1), shift)
            .values;

        let upsampled = upsample_evals::<Felt, QuadFelt, _>(dft, small_evals, added_bits);
        assert_eq!(upsampled, direct_large);
    }

    #[test]
    fn accumulation_matches_lifted_polynomial() {
        let old_height = 8;
        let new_height = 32;
        let ratio = new_height / old_height;
        let shift = Felt::GENERATOR;
        let beta = QuadFelt::new([Felt::from_u64(7), Felt::from_u64(13)]);
        let old_coeffs = coeffs(old_height);
        let mut expected_coeffs = coeffs(new_height);
        let contribution = NaiveDft
            .coset_dft_algebra_batch(RowMajorMatrix::new(coeffs(new_height), 1), shift)
            .values;
        // Evaluating f(X^ratio) on shift * H_new reads f on shift^ratio * H_old.
        let mut accumulator = NaiveDft
            .coset_dft_algebra_batch(
                RowMajorMatrix::new(old_coeffs.clone(), 1),
                shift.exp_u64(ratio as u64),
            )
            .values;
        for (i, coefficient) in old_coeffs.into_iter().enumerate() {
            expected_coeffs[i * ratio] += beta * coefficient;
        }
        let expected = NaiveDft
            .coset_dft_algebra_batch(RowMajorMatrix::new(expected_coeffs, 1), shift)
            .values;
        super::cyclic_extend_and_accumulate(&mut accumulator, contribution, beta);
        assert_eq!(accumulator, expected);
    }

    #[test]
    fn upsample_evals_matches_direct_coset_dft() {
        assert_upsample_matches_direct(&NaiveDft, Felt::GENERATOR.exp_power_of_2(2));
    }

    /// Same check with the production DFT backend.
    #[test]
    fn upsample_evals_with_radix2_dit_parallel_matches_naive() {
        use p3_dft::Radix2DitParallel;
        let dft = Radix2DitParallel::<Felt>::default();
        assert_upsample_matches_direct(&dft, Felt::GENERATOR.exp_power_of_2(2));
    }

    #[test]
    fn upsample_evals_with_zero_added_bits_returns_input_unchanged() {
        let evals = coeffs(8);
        let out = upsample_evals::<Felt, QuadFelt, _>(&NaiveDft, evals.clone(), 0);
        assert_eq!(out, evals);
    }

    #[test]
    fn ordinary_chunks_recover_quotient_evaluations_on_each_coset() {
        use p3_field::BasedVectorSpace;

        use super::{Coset, LiftedDomain, quotient_chunk_lde_from_coefficients};
        use crate::testing::configs::goldilocks_poseidon2::test_config;

        let config = test_config();
        for log_d in [0, 1, 3] {
            let domain = LiftedDomain::<Felt>::try_canonical(4, 3).unwrap();
            let grid = domain.evaluation_domain(log_d);
            let q: Vec<_> = (0..grid.size())
                .map(|i| {
                    QuadFelt::from_basis_coefficients_fn(|limb| Felt::from_usize(2 * i + limb))
                })
                .collect();
            let evals = NaiveDft.coset_dft_algebra(q.clone(), grid.shift());
            let chunks = quotient_chunk_lde_from_coefficients(&config, q, &grid);
            // Column j is Q modulo X^L - a_j. It agrees with Q at the original
            // points g ω_(DL)^j H_L even when the PCS grid is denser.
            let stride = domain.lde_height() / grid.size();
            for (i, q) in evals.into_iter().enumerate() {
                let row = chunks.row_slice(i * stride).unwrap();
                let j = i % grid.quotient_degree();
                assert_eq!(
                    QuadFelt::from_basis_coefficients_slice(&row[2 * j..2 * j + 2]),
                    Some(q)
                );
            }
        }
    }
}
