//! Interpolate each AIR's quotient on its native grid, lift the coefficients to the
//! common domain, and commit the residues at the quotient reconstruction nodes.

pub(super) mod eligibility;

use alloc::{vec, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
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
    /// Lift each native quotient by X -> X^(L/m), retaining its Horner weight.
    pub(super) fn aggregate(
        &self,
        reconstruction: &EvaluationDomain<F>,
        beta: EF,
        extra_samples: &[usize],
    ) -> Result<Vec<EF>, ProverError> {
        let slots = self.order.preprocessed_trace_index_for_air::<F, EF, _>(self.statement.airs());
        let degree = reconstruction.quotient_degree();
        // A compact blinded quotient needs one extra block of L coefficients. If the
        // symbolic bound fails for any AIR, reserve the full doubled grid.
        let blocks = if extra_samples.is_empty() {
            degree
        } else if extra_samples.contains(&0) {
            2 * degree
        } else {
            degree + 1
        };
        let mut acc = EF::zero_vec(matrix_size::<EF>(reconstruction.trace_height(), blocks)?);
        let capacity_bit = reconstruction.lifted().log_blowup() - self.config.pcs().log_blowup();
        for position in self.order.positions(&slots) {
            let domain = self.domains[position.private];
            let native = domain.with_row_subgroup(domain.log_trace_height() - capacity_bit);
            let lift = reconstruction.trace_height() / native.trace_height();
            let weight = beta.exp_u64((self.domains.len() - 1 - position.private) as u64);
            let q = self.native_coefficients(
                &position,
                native,
                extra_samples.get(position.air).copied(),
            )?;
            debug_assert!(q.len() <= acc.len() / lift);
            acc.par_chunks_mut(lift)
                .zip(q.par_iter())
                .for_each(|(row, &c)| row[0] += c * weight);
        }
        Ok(acc)
    }

    fn native_coefficients(
        &self,
        position: &AirPosition,
        native: LiftedDomain<F>,
        count: Option<usize>,
    ) -> Result<Vec<EF>, ProverError> {
        let log_d = self.degrees[position.air];
        let dft = self.config.dft();
        let grid = native.evaluation_domain(log_d);
        if count == Some(0) {
            let full = self.full_grid(position, native, log_d + 1)?;
            return Ok(dft.coset_idft_algebra(full, grid.shift()));
        }

        let values = self.evaluate_grid(position, grid, QuotientCosets::All, None)?;
        let Some(count) = count else {
            return Ok(dft.coset_idft_algebra(values, grid.shift()));
        };
        // The first odd coset of the doubled grid is already committed when D < blowup.
        // At full blowup the private scratch matrices supply these points and their successors.
        let extra = if log_d < native.log_blowup() {
            let doubled = native.evaluation_domain(log_d + 1);
            self.evaluate_grid(
                position,
                doubled,
                QuotientCosets::Subcoset {
                    offset: 1,
                    stride: doubled.size() / count,
                },
                None,
            )?
        } else {
            self.evaluate_grid(
                position,
                native.odd_lde_coset().evaluation_domain(0),
                QuotientCosets::Subcoset {
                    offset: 0,
                    stride: native.trace_height() / count,
                },
                Some((
                    self.main_extra[position.private].as_ref().expect("extra main coset"),
                    self.aux_extra[position.private].as_ref().expect("extra auxiliary coset"),
                )),
            )?
        };
        Ok(recover_coefficients(dft, values, extra, &grid))
    }

    fn full_grid(
        &self,
        position: &AirPosition,
        native: LiftedDomain<F>,
        evaluation_log: u8,
    ) -> Result<Vec<EF>, ProverError> {
        if evaluation_log <= native.log_blowup() {
            return self.evaluate_grid(
                position,
                native.evaluation_domain(evaluation_log),
                QuotientCosets::All,
                None,
            );
        }
        let log_rows = native.log_trace_height();
        // The 2m-point prefix interpolates the already shifted polynomial, so extend it
        // without adding another shift. Only this fallback needs the doubled allocation.
        let wide = LiftedDomain::try_with_extra_capacity(log_rows + 1, native.log_blowup(), 1)?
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
        self.evaluate_grid(
            position,
            grid,
            QuotientCosets::All,
            Some((&expand(self.main)?, &expand(self.aux)?)),
        )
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

/// Recover Q = R + (X^N - G) T, where N = Dm and G = g^N. The ordinary grid
/// determines R. On the odd subcoset cH_k, X^N = -G, so T = (R - Q)/(2G).
/// Reduce R modulo X^k - c^k to compare both residues without another large FFT.
fn recover_coefficients<F: TwoAdicField, EF: ExtensionField<F>>(
    dft: &impl TwoAdicSubgroupDft<F>,
    values: Vec<EF>,
    extra: Vec<EF>,
    grid: &EvaluationDomain<F>,
) -> Vec<EF> {
    let k = extra.len();
    let c = grid.shift() * F::two_adic_generator(usize::from(grid.log_size()) + 1);
    let step = c.exp_u64(k as u64);
    let g = grid.shift().exp_u64(grid.size() as u64);
    let scale = g.double().inverse();
    let mut r = dft.coset_idft_algebra(values, grid.shift());
    let mut tail = dft.coset_idft_algebra(extra, c);
    // Process contiguous columns together while folding each block of k coefficients.
    const BLOCK: usize = 64;
    tail.par_chunks_mut(BLOCK).enumerate().for_each(|(block, out)| {
        let start = BLOCK * block;
        let mut folded = [EF::ZERO; BLOCK];
        for row in r.chunks_exact(k).rev() {
            for (dst, &v) in folded.iter_mut().zip(&row[start..start + out.len()]) {
                *dst = *dst * step + v;
            }
        }
        for (q, v) in out.iter_mut().zip(folded) {
            *q = (v - *q) * scale;
        }
    });
    for (lo, &hi) in r.iter_mut().zip(&tail) {
        *lo -= hi * g;
    }
    r.extend(tail);
    r
}

/// Commit the residues of Q modulo X^L - a_j on the PCS domain. Blinded proofs
/// also commit an independent DEEP mask and salt the leaves.
pub(super) fn commit_quotient<F, EF, SC>(
    config: &SC,
    quotient: Vec<EF>,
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
    matrix_size::<F>(height, width)?;
    let mut blinding = blinding;
    let mut chunks = chunk_coefficients(
        config.dft(),
        quotient,
        reconstruction,
        degree_bound,
        blinding.as_deref_mut(),
    )?;
    let high = chunks.values.split_off(reconstruction.trace_height() * width);
    let (chunks, _) = super::lde::coefficient_lde(chunks, &high, *reconstruction.lifted(), None);
    let Some(blinding) = blinding else {
        return Ok(Committed::new(
            config.lmcs().build_aligned_tree(vec![chunks.bit_reverse_rows()]),
        ));
    };
    blinding.tails.push(high);

    matrix_size::<F>(height, EF::DIMENSION)?;
    let mask_height = config
        .pcs()
        .coefficient_bound(pcs.log_trace_height())
        .filter(|&n| n <= height)
        .ok_or(ProverError::BlindingCapacity)?;
    let mut mask: Vec<F> = (0..mask_height * EF::DIMENSION).map(|_| blinding.draw()).collect();
    let high = mask.split_off(pcs.trace_height() * EF::DIMENSION);
    let (mask, _) =
        super::lde::coefficient_lde(RowMajorMatrix::new(mask, EF::DIMENSION), &high, *pcs, None);
    let salt = salt_matrix(config, height, blinding)?;

    Ok(Committed::new(
        config.lmcs().build_aligned_with_optional_salt(vec![chunks, mask], Some(salt)),
    ))
}

/// Compute the chunk coefficients, optionally adding (X^L - a_j) u_j to each residue q_j.
/// Each q_j is Q modulo X^L - a_j. The masks satisfy Σ_j b_j u_j = Q div ∏_j(X^L - a_j).
/// Multiplying the j-th Lagrange reconstruction weight by X^L - a_j gives
/// b_j ∏_j(X^L - a_j), so the chunks reconstruct Q everywhere.
fn chunk_coefficients<F, EF>(
    dft: &impl TwoAdicSubgroupDft<F>,
    mut q: Vec<EF>,
    reconstruction: &EvaluationDomain<F>,
    degree_bound: usize,
    blinding: Option<&mut Blinding<'_, F>>,
) -> Result<RowMajorMatrix<F>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    let rows = reconstruction.trace_height();
    let chunks = reconstruction.quotient_degree();
    let grid = reconstruction.size();
    debug_assert!((grid..=2 * grid).contains(&q.len()));
    debug_assert!(degree_bound <= 2 * grid);
    debug_assert!(blinding.as_ref().is_none_or(|mode| mode.h <= rows));
    if let Some(last) = q[degree_bound..].iter().rposition(|c| !c.is_zero()) {
        return Err(ProverError::QuotientDegreeTooHigh {
            degree: last + degree_bound,
            bound: degree_bound,
        });
    }

    let basis = reconstruction.recomposition_inputs();
    // Reduce modulo X^(LD) - G, then evaluate the D blocks as a polynomial in X^L
    // at the D reconstruction nodes. The high coefficients are the correlated mask tail.
    // Only the overflow and the h random rows can contribute to a chunk's high block.
    let tail = blinding
        .as_ref()
        .map_or(0, |mode| mode.h.max(degree_bound.saturating_sub(grid)));
    let mut coeffs = EF::zero_vec(matrix_size::<EF>(rows + tail, chunks)?);
    let g = basis.first_shift.exp_u64(chunks as u64);
    let (low, high) = q.split_at_mut(grid);
    for ((lo, &hi), row) in
        low.iter_mut().zip(high.iter()).zip(coeffs[grid..].chunks_exact_mut(chunks))
    {
        *lo += hi * g;
        row[chunks - 1] = hi;
    }
    q.truncate(grid);
    let residues = dft.coset_dft_algebra_batch(RowMajorMatrix::new(q, rows), basis.first_shift);
    residues.transpose_into(&mut p3_matrix::dense::RowMajorMatrixViewMut::new(
        &mut coeffs[..grid],
        chunks,
    ));

    if let Some(blinding) = blinding {
        // The last column of the high block holds T. Sample the other masks first.
        let last = chunks - 1;
        let (low, high) = coeffs.split_at_mut(grid);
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
    }
    Ok(RowMajorMatrix::new(
        <EF as BasedVectorSpace<F>>::flatten_to_base(coeffs),
        chunks * EF::DIMENSION,
    ))
}

/// Decompose an ordinary quotient in coefficient form and evaluate its chunks on the PCS grid.
#[cfg(any(test, feature = "testing"))]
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
    let chunks = chunk_coefficients(config.dft(), q, domain, domain.size(), None)
        .expect("ordinary quotient fits its reconstruction grid");
    super::lde::coefficient_lde(chunks, &[], *domain.lifted(), None)
        .0
        .bit_reverse_rows()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_dft::{NaiveDft, TwoAdicSubgroupDft};
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_matrix::Matrix;

    use crate::testing::configs::goldilocks_poseidon2::{Felt, QuadFelt};

    #[test]
    fn full_grid_detects_a_quotient_that_vanishes_on_every_selected_coset() {
        use rand::{SeedableRng, rngs::StdRng};

        use super::{Coset, LiftedDomain, ProverError, chunk_coefficients};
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
        assert!(full.iter().step_by(2).all(Field::is_zero));
        assert!(
            full.iter()
                .skip(1)
                .step_by(2 * reconstruction.quotient_degree())
                .all(Field::is_zero)
        );

        let mut rng = StdRng::seed_from_u64(3);
        let err = chunk_coefficients(
            &NaiveDft,
            NaiveDft.coset_idft_algebra(full, grid.shift()),
            &reconstruction,
            degree,
            Some(&mut test_blinding(8, &mut rng)),
        )
        .unwrap_err();
        assert!(matches!(err, ProverError::QuotientDegreeTooHigh { degree: actual, bound }
            if actual == degree && bound == degree));
    }

    #[test]
    fn blinded_chunks_reconstruct_the_full_grid_polynomial() {
        use p3_field::BasedVectorSpace;
        use rand::{SeedableRng, rngs::StdRng};

        use super::{Coset, LiftedDomain, chunk_coefficients};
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
            let full = NaiveDft.coset_idft_algebra(q_evals.clone(), grid.shift());
            for k in [4, 8, 16] {
                let ordinary = q_evals.iter().step_by(2).copied().collect();
                let odd = q_evals.iter().skip(1).step_by(2 * size / k).copied().collect();
                let recovered =
                    super::recover_coefficients(&NaiveDft, ordinary, odd, &reconstruction);
                assert_eq!(recovered, full[..size + k]);
                assert!(full[size + k..].iter().all(Field::is_zero));
            }

            for seed in [13, 17] {
                let mut rng = StdRng::seed_from_u64(seed);
                let mut blinding = test_blinding(8, &mut rng);
                let coefficients = chunk_coefficients(
                    &NaiveDft,
                    full.clone(),
                    &reconstruction,
                    bound,
                    Some(&mut blinding),
                )
                .unwrap();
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

            {
                let mut rng = StdRng::seed_from_u64(3);
                let mut before = StdRng::seed_from_u64(3);
                let err = chunk_coefficients(
                    &NaiveDft,
                    full.clone(),
                    &reconstruction,
                    bound - 1,
                    Some(&mut test_blinding(8, &mut rng)),
                )
                .unwrap_err();
                assert!(matches!(err, super::ProverError::QuotientDegreeTooHigh {
                    degree, bound: limit,
                } if degree == bound - 1 && limit == bound - 1));
                assert_eq!(rand::Rng::next_u64(&mut rng), rand::Rng::next_u64(&mut before));
            }
        }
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
