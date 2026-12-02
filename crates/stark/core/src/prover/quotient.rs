//! Quotient polynomial helpers used by the prover's per-AIR pipeline.
//!
//! - [`upsample_evals`]: Low-degree extend coset evaluations onto a larger two-adic coset (the
//!   constraint-degree axis: `D_j -> D_max`, same polynomial, denser evaluations).
//! - [`cyclic_extend_and_accumulate`]: Lift the running accumulator along the trace-height axis
//!   (`n_j -> N`) by cyclic repetition, and Horner-fold a new AIR's contribution in via beta.
//! - [`commit_quotient`]: Decompose Q(gJ) into chunks and commit on gK.

use alloc::{format, vec, vec::Vec};

use p3_dft::{Layout, TwoAdicSubgroupDft};
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, TwoAdicField, par_add_scaled_slice_in_place,
    par_scale_slice_in_place,
};
use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use p3_util::{log2_strict_usize, reverse_bits_len};
use tracing::trace_span;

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
        constraints::{evaluate_constraints_into, layout::get_constraint_layout},
        periodic::PeriodicLde,
    },
};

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
    /// Fold the AIR quotients in commitment order on a grid large enough for every AIR.
    pub(super) fn aggregate(
        &self,
        degree: u8,
        extra_capacity: u8,
        height: usize,
        beta: EF,
    ) -> Result<Vec<EF>, ProverError> {
        let setup_slots =
            self.order.preprocessed_trace_index_for_air::<F, EF, _>(self.statement.airs());
        let mut accumulator = Vec::new();
        for position in self.order.positions(&setup_slots) {
            let air_degree = self.degrees[position.air];
            let evals = self.evaluate(position, extra_capacity)?;
            // Upsample on the same coset before composing with the lift into the batch grid.
            let evals =
                upsample_evals::<F, EF, _>(self.config.dft(), evals, (degree - air_degree).into());
            cyclic_extend_and_accumulate(&mut accumulator, evals, beta);
        }
        // An ordinary proof can declare a capacity above every native height.
        if accumulator.len() < height {
            matrix_size::<EF>(height, 1)?;
            accumulator.reserve_exact(height - accumulator.len());
            while accumulator.len() < height {
                accumulator.extend_from_within(..);
            }
        }
        debug_assert_eq!(accumulator.len(), height);
        Ok(accumulator)
    }

    fn evaluate(&self, position: AirPosition, extra_capacity: u8) -> Result<Vec<EF>, ProverError> {
        let AirPosition { air: index, private, setup } = position;
        let air = &self.statement.airs()[index];
        let log_rows = self.domains[private].log_trace_height() - extra_capacity;
        let native = self.domains[private].with_row_subgroup(log_rows);
        let evaluation_log = self.degrees[index] + extra_capacity;
        let private_grid = native.evaluation_domain(evaluation_log);
        let public_grid = native
            .project_rows(log_rows - self.order.log_heights()[index])
            .evaluation_domain(evaluation_log);

        let main = self.main.evals_on_quotient_domain(private, &private_grid);
        let aux = self.aux.evals_on_quotient_domain(private, &private_grid);
        let public = self
            .preprocessed
            .zip(setup)
            .map(|(setup, slot)| setup.committed().evals_on_quotient_domain(slot, &public_grid));
        let periodic = PeriodicLde::build(&public_grid, air.periodic_columns_matrix());
        let layout = get_constraint_layout::<F, EF, _>(air);
        let vanishing_inverses = private_grid.inv_vanishing_evals();

        let mut quotient = EF::zero_vec(matrix_size::<EF>(private_grid.size(), 1)?);
        tracing::debug_span!(target: "miden::vm::prove", "eval_instance",
            instance = index, native_height = private_grid.size(),
        )
        .in_scope(|| {
            evaluate_constraints_into::<F, EF, _>(
                &mut quotient,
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
/// On return, `accumulator.len() == contribution.len()`. `contribution.len()` and
/// (when non-empty) `accumulator.len()` must be powers of two, with
/// `contribution.len() >= accumulator.len()`.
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
    debug_assert!(contribution.len().is_power_of_two());
    debug_assert!(accumulator.is_empty() || accumulator.len().is_power_of_two());
    debug_assert!(contribution.len() >= accumulator.len());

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
    let mask = accumulator.len() - 1;
    let mut contribution = contribution;
    contribution
        .par_iter_mut()
        .enumerate()
        .for_each(|(i, value)| *value += accumulator[i & mask]);
    *accumulator = contribution;
}

// ============================================================================
// Quotient decomposition + commitment
// ============================================================================

/// Commit the quotient polynomial by splitting across the `D` quotient cosets.
///
/// The quotient is naturally evaluated on the quotient evaluation coset `gJ` of size
/// `N·D` (N = trace height, D = constraint degree). We view `J` as `D` disjoint
/// `H`-cosets: `J = ⋃_{t=0..D−1} ω_Jᵗ·H`. Reshaping `Q(gJ)` into an `N×D`
/// matrix makes column `t` the evaluations of a degree-`< N` polynomial qₜ on the
/// coset `g·ω_Jᵗ·H`.
///
/// We commit to all qₜ by LDE-extending them to the PCS domain `gK` (size `N·B`) and
/// hashing the resulting matrix. Naïvely this would require `D` separate coset-iDFT /
/// coset-DFT pairs (one per chunk). The "fused scaling" trick below collapses all of
/// them into a single plain iDFT, a diagonal scaling pass, and one plain DFT:
///
/// - a plain iDFT on each column yields coefficients multiplied by `(g·ω_Jᵗ)ᵏ` (the inverse coset
///   shift is absorbed into the coefficients),
/// - multiplying by `(ω_J⁻ᵏ)ᵗ` removes the per-chunk shift ω_Jᵗ while keeping the common factor gᵏ
///   baked in,
/// - a plain (unshifted) forward DFT then evaluates directly on the shifted coset `gK`, because gᵏ
///   already accounts for the coset offset.
///
/// `q_evals` is consumed and flattened to the base field for commitment.
///
/// # Panics
///
/// - If `q_evals.len()` is not divisible by N
/// - If blowup B < constraint degree D
pub(super) fn commit_quotient<F, EF, SC>(
    config: &SC,
    q_evals: Vec<EF>,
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
    let height = pcs.lde_height();
    let width = reconstruction.quotient_degree() * EF::DIMENSION;
    let elements = matrix_size::<F>(height, width)?;
    let Some(blinding) = blinding else {
        let lde = quotient_chunk_lde(config, q_evals, reconstruction);
        return Ok(Committed::new(config.lmcs().build_aligned_tree(vec![lde])));
    };

    let mut chunks =
        blinded_chunk_coefficients(config.dft(), q_evals, reconstruction, degree_bound, blinding)?;
    chunks.values.resize(elements, F::ZERO);
    let chunks = config.dft().coset_dft_batch(chunks, pcs.lde_shift()).bit_reverse_rows();

    let mask_elements = matrix_size::<F>(height, EF::DIMENSION)?;
    let mut mask: Vec<F> =
        (0..pcs.trace_height() * EF::DIMENSION).map(|_| blinding.draw()).collect();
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

    let first = reconstruction.shift().exp_power_of_2(reconstruction.log_trace_height().into());
    let ratio = reconstruction
        .generator()
        .exp_power_of_2(reconstruction.log_trace_height().into());
    let nodes: Vec<F> = ratio.shifted_powers(first).take(chunks).collect();
    let mut coeffs = EF::zero_vec(matrix_size::<EF>(2 * rows, chunks)?);
    // ∏(X^L - a_j) = X^(LD) - a_0^D. The full grid has 2LD coefficients,
    // so the polynomial quotient by that product is the upper LD coefficients.
    for (j, &node) in nodes.iter().enumerate() {
        let inverse_weight = nodes
            .iter()
            .enumerate()
            .filter(|&(k, _)| k != j)
            .fold(F::ONE, |product, (_, &other)| product * (node - other));
        let weight = inverse_weight.inverse();
        for (block, power) in q.chunks_exact(rows).zip(node.powers()) {
            for (row, &coefficient) in block.iter().enumerate() {
                coeffs[row * chunks + j] += coefficient * power;
            }
        }

        for row in 0..rows {
            let mask = if j + 1 == chunks {
                (q[grid + row] + coeffs[(rows + row) * chunks + j]) * inverse_weight
            } else if row < blinding.h {
                let mask = blinding.draw_extension::<EF>();
                coeffs[(rows + row) * chunks + chunks - 1] -= mask * weight;
                mask
            } else {
                EF::ZERO
            };
            coeffs[(rows + row) * chunks + j] = mask;
            coeffs[row * chunks + j] -= mask * node;
        }
    }

    Ok(RowMajorMatrix::new(
        <EF as BasedVectorSpace<F>>::flatten_to_base(coeffs),
        chunks * EF::DIMENSION,
    ))
}

pub fn quotient_chunk_lde<F, EF, SC>(
    config: &SC,
    q_evals: Vec<EF>,
    domain: &EvaluationDomain<F>,
) -> <SC::Dft as TwoAdicSubgroupDft<F>>::Evaluations
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let n = domain.trace_height();
    let d = domain.quotient_degree();
    let lde_height = domain.lifted().lde_height();

    debug_assert_eq!(q_evals.len(), n * d, "q_evals length must equal N · D");
    // D ≤ B (i.e. lde_height ≥ N · D) is enforced by `EvaluationDomain::new`.

    // ═══════════════════════════════════════════════════════════════════════
    // Step 0: Reshape to N × D and flatten EF → F
    // ═══════════════════════════════════════════════════════════════════════
    // q_evals[r·D + t] = Q(g·ω_Jᵗ·ω_Hʳ), so column t gives qₜ evaluated on the
    // coset g·ω_Jᵗ·H. The commitment is base-valued and the iDFT/DFT are
    // F-linear, so flattening to the base field commutes with both.
    let base_width = d * EF::DIMENSION;
    let coeffs =
        RowMajorMatrix::new(<EF as BasedVectorSpace<F>>::flatten_to_base(q_evals), base_width);

    // ═══════════════════════════════════════════════════════════════════════
    // Steps 1–4: fused iDFT over H → coefficient scaling → coset LDE onto gK
    // ═══════════════════════════════════════════════════════════════════════
    // `coset_lde_batch_with_transform` runs the iDFT, applies `transform` to the
    // coefficient buffer, zero-pads by `added_bits`, then evaluates on the
    // coset. The iDFT treats each column as evaluations on H, producing shifted
    // coefficients c_hat[k, t] = a[k, t]·(g·ω_Jᵗ)ᵏ. `transform` multiplies by
    // (ω_Jᵗ)⁻ᵏ, removing the per-coset shift ω_Jᵗ while keeping gᵏ baked in, so a
    // shift-1 LDE then evaluates directly on the shifted coset gK.
    let added_bits = log2_strict_usize(lde_height) - log2_strict_usize(n);
    let omega_j_inv = domain.subgroup().generator_inverse();
    let row_bases: Vec<F> = omega_j_inv.powers().take(n).collect();
    let log_n = log2_strict_usize(n);

    trace_span!(target: "miden::vm::prove", "quotient LDE", dims = %format!("{lde_height}x{base_width}")).in_scope(|| {
            config.dft().coset_lde_batch_with_transform(
                coeffs,
                added_bits,
                F::ONE,
                |buf, layout| {
                    // Row r holds coefficient index k — bit-reversed when the buffer is in
                    // bit-reversed layout. Multiply column t (each spanning `EF::DIMENSION`
                    // flattened base columns) by (ω_J⁻ᵏ)ᵗ.
                    let width = buf.width;
                    buf.values.par_chunks_mut(width).enumerate().for_each(|(r, row)| {
                        let k = match layout {
                            Layout::Natural => r,
                            Layout::BitReversed => reverse_bits_len(r, log_n),
                        };
                        let row_base = row_bases[k];
                        let mut scale = F::ONE;
                        // `EF::DIMENSION` cannot be used as an `as_chunks_mut` const argument
                        // while generic const expressions remain unsupported.
                        #[allow(clippy::chunks_exact_to_as_chunks)]
                        for chunk in row.chunks_exact_mut(EF::DIMENSION) {
                            for val in chunk {
                                *val *= scale;
                            }
                            scale *= row_base;
                        }
                    });
                },
            )
        })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_dft::{NaiveDft, TwoAdicSubgroupDft};
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_matrix::dense::RowMajorMatrix;

    use super::upsample_evals;
    use crate::testing::configs::goldilocks_poseidon2::{Felt, QuadFelt};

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
                let width = coefficients.width;
                let chunks = reconstruction.quotient_degree();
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

            let mut rng = StdRng::seed_from_u64(3);
            let mut before = StdRng::seed_from_u64(3);
            let mut blinding = test_blinding(8, &mut rng);
            let err = blinded_chunk_coefficients(
                &NaiveDft,
                q_evals,
                &reconstruction,
                bound - 1,
                &mut blinding,
            )
            .unwrap_err();
            assert!(matches!(err, super::ProverError::QuotientDegreeTooHigh {
                degree, bound: limit,
            } if degree == bound - 1 && limit == bound - 1));
            assert_eq!(rand::Rng::next_u64(&mut rng), rand::Rng::next_u64(&mut before));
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
}
