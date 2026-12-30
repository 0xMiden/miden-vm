//! Quotient polynomial helpers used by the prover's per-AIR pipeline.
//!
//! - [`compute`]: Recover each quotient on its native grid, lift it and accumulate with beta.
//! - [`commit_quotient`]: Decompose Q into chunks and commit on gK.
//!
//! For native height `m` and quotient factor `D`, the first `m * D` bit-reversed LDE
//! rows determine the ordinary quotient. Masking can raise its degree beyond this grid.
//! In that case the same rows determine a residue, and [`recover_tail`] uses a smaller
//! coset to recover the missing coefficients. When `D` is below the LDE blowup, the
//! extra points are already committed. At full blowup they come from private scratch.

use alloc::{vec, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;

use super::{
    ProofShape, ProverError,
    blinding::{Blinding, salt_matrix},
    commit::{Committed, TraceCoefficients, TraceCommitment},
    constraints::{ConstraintEvaluator, Rows},
    lde::coefficient_lde,
};
use crate::{
    StarkConfig,
    air::{EvalInputs, LiftedAir, MultiAir, Statement},
    domain::{Coset, EvaluationDomain},
    lmcs::{Lmcs, LmcsTree},
    preprocessed::Preprocessed,
};

/// Fold the optional joint first-row quotient followed by each local quotient in
/// commitment order. Coefficient form makes each lift a strided addition even when
/// native degrees differ.
/// The native and sparse evaluations of each AIR share its constraint layout and
/// decomposed powers of `alpha`. Each grid needs its own selectors and vanishing inverses.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute<F, EF, MA, SC>(
    config: &SC,
    statement: &Statement<F, EF, MA>,
    shape: &ProofShape<F>,
    main: &TraceCommitment<F, SC::Lmcs>,
    aux: &TraceCommitment<F, SC::Lmcs>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenges: &[EF],
    aux_values: &[Vec<EF>],
    balance: Option<FirstRow<EF>>,
    alpha: EF,
    beta: EF,
) -> Result<Vec<EF>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    // The lifted tail of each maximal-degree AIR rounds up to a power of two.
    let grid = shape.reconstruction.size();
    let overflow = shape.degree_bound - grid;
    let padded = if overflow == 0 { 0 } else { overflow.next_power_of_two() };
    let mut aggregate = match balance {
        Some(sum) => sum.into_quotient(beta.exp_u64(shape.airs.len() as u64))?,
        None => Vec::new(),
    };
    if aggregate.len() < grid + padded {
        aggregate.resize(grid + padded, EF::ZERO);
    }
    for position in shape.commitment_order.positions(statement.preprocessed_order()) {
        let j = position.private;
        let air = &statement.airs()[position.air];
        let evaluator = ConstraintEvaluator::new(
            air,
            alpha,
            EvalInputs {
                public_values: &statement.air_inputs()[position.air],
                challenges: &challenges[..air.num_randomness()],
                aux_values: &aux_values[j],
            },
        );
        let spec = &shape.airs[j];
        let m = spec.domain.trace_height();
        let original = spec.original_domain();
        // Per-AIR native quotient evaluation domain `gJ_j` (size m_j · D_j).
        let native = spec.domain.evaluation_domain(spec.log_degree);
        let eval_span = |native_height: usize, samples: usize| {
            tracing::debug_span!(target: "miden::vm::prove", "eval_instance",
                instance = position.air, native_height, samples)
            .entered()
        };

        // Truncate the committed LDE to the AIR's quotient evaluation domain gJ_j.
        // Since B >= D_j, the committed LDE on gK (size m_j*B) contains gJ_j as a prefix
        // in bit-reversed storage, so this is a zero-copy view. Projection by X^r
        // preserves the logical index modulo the public grid size.
        let committed = |grid: EvaluationDomain<F>, rows, count| {
            let _span = eval_span(grid.size(), count);
            let projected = original.evaluation_domain(grid.log_quotient_degree());
            // Preprocessed view: fetched only when this AIR declares preprocessed
            // columns. Resolve the committed trace via the inverse mapping in
            // `position.setup` and truncate it to the projected grid at its original height.
            let setup = position.setup.map(|index| {
                let tree = preprocessed.expect("validated setup").committed().tree();
                tree.leaves()[index].split_rows(projected.size()).0
            });
            evaluator.evaluate(
                main.committed.evals_on_quotient_domain(j, &grid).inner,
                aux.committed.evals_on_quotient_domain(j, &grid).inner,
                setup,
                &projected,
                rows,
                rows,
                count,
            )
        };
        let rows = Rows {
            offset: 0,
            stride: 1,
            next: native.quotient_degree(),
        };
        let values = committed(native, rows, native.size());
        let mut coefficients = config.dft().coset_idft_algebra(values, native.shift());
        if spec.samples > 0 {
            let k = spec.samples;
            let stride = m / k;
            let (shift, extra) = if spec.needs_scratch() {
                let _span = eval_span(m, k);
                let odd = spec.domain.odd_lde_coset();
                let projected = odd.project_rows(spec.log_repeat).evaluation_domain(0);
                // The setup commitment only covers the even coset. Evaluate the
                // original public polynomial on the odd coset at its own height.
                let setup =
                    preprocessed.and_then(|p| p.raw_traces()[position.air].as_ref()).map(|trace| {
                        config
                            .dft()
                            .coset_lde_batch(trace.clone(), 0, projected.shift())
                            .bit_reverse_rows()
                    });
                let extra = evaluator.evaluate(
                    main.scratch[j].as_ref().expect("main scratch").as_view(),
                    aux.scratch[j].as_ref().expect("aux scratch").as_view(),
                    setup.as_ref().map(|matrix| matrix.as_view()),
                    &projected,
                    Rows { offset: 0, stride: 2, next: 1 },
                    Rows { offset: 0, stride, next: 1 },
                    k,
                );
                (odd.lde_shift(), extra)
            } else {
                let doubled = spec.domain.evaluation_domain(spec.log_degree + 1);
                let rows = Rows {
                    offset: 1,
                    stride: stride * doubled.quotient_degree(),
                    next: doubled.quotient_degree(),
                };
                (doubled.point_at(1), committed(doubled, rows, k))
            };
            recover_tail(config.dft(), &mut coefficients, native.shift(), shift, extra);
        }

        let lift = shape.reconstruction.trace_height() / m;
        let weight = beta.exp_u64((shape.airs.len() - 1 - j) as u64);
        // The sample count rounds the degree bound up to a power of two.
        // Retain the padding until after the sum so cancellations are respected.
        let len = (coefficients.len() - 1) * lift + 1;
        aggregate[..len].par_chunks_mut(lift).zip(coefficients).for_each(|(slot, c)| {
            slot[0] += c * weight;
        });
    }
    if let Some(i) = aggregate[shape.degree_bound..].iter().rposition(|c| !c.is_zero()) {
        return Err(ProverError::QuotientDegreeTooHigh {
            degree: shape.degree_bound + i,
            bound: shape.degree_bound,
        });
    }
    aggregate.truncate(shape.degree_bound);
    Ok(aggregate)
}

/// Numerator of the joint first-row constraint in the common variable.
pub(super) struct FirstRow<EF> {
    coefficients: Vec<EF>,
}

impl<EF: p3_field::Field> FirstRow<EF> {
    pub(super) fn new(correction: EF, height: usize, blinded: bool) -> Self {
        // A trace mask has at most one additional block of coefficients.
        let mut coefficients = EF::zero_vec(if blinded { 2 * height } else { height });
        coefficients[0] = correction;
        Self { coefficients }
    }

    /// Each AIR contributes the first extension-field column of its auxiliary trace.
    pub(super) fn add_trace<F: TwoAdicField>(&mut self, trace: TraceCoefficients<'_, F>)
    where
        EF: ExtensionField<F>,
    {
        for (k, row) in trace.lifted_rows() {
            self.coefficients[k] += EF::from_basis_coefficients_slice(&row[..EF::DIMENSION])
                .expect("first auxiliary column");
        }
    }

    /// Divide once by X - 1. Only the sum must vanish at 1, and its remainder
    /// must be checked independently of the folding weight.
    fn into_quotient(mut self, weight: EF) -> Result<Vec<EF>, ProverError> {
        let mut remainder = EF::ZERO;
        for c in self.coefficients.iter_mut().rev() {
            let next = remainder + *c;
            *c = remainder * weight;
            remainder = next;
        }
        if !remainder.is_zero() {
            return Err(ProverError::FirstRowBalanceFailed);
        }
        Ok(self.coefficients)
    }
}

/// The native interpolant is R = Q mod (X^N - G), G = g^N. At the k extra
/// points c H_k, X^N = -G, hence T = (R - Q)/(2G) for Q = R + (X^N - G)T.
/// Reduce R modulo X^k - c^k to compare coefficients on the small coset.
fn recover_tail<F: TwoAdicField, EF: ExtensionField<F>>(
    dft: &impl TwoAdicSubgroupDft<F>,
    residue: &mut Vec<EF>,
    g: F,
    c: F,
    extra: Vec<EF>,
) {
    let k = extra.len();
    let big_g = g.exp_u64(residue.len() as u64);
    // Interpolate the extra values once, then subtract in coefficient space.
    let mut tail = dft.coset_idft_algebra(extra, c);
    let inverse = big_g.double().inverse();
    let step = c.exp_u64(k as u64);
    const BLOCK: usize = 64;
    tail.par_chunks_mut(BLOCK).enumerate().for_each(|(j, out)| {
        let start = j * BLOCK;
        let mut reduced = [EF::ZERO; BLOCK];
        for row in residue.chunks_exact(k).rev() {
            for (slot, &value) in reduced.iter_mut().zip(&row[start..start + out.len()]) {
                *slot = *slot * step + value;
            }
        }
        for (value, r) in out.iter_mut().zip(reduced) {
            *value = (r - *value) * inverse;
        }
    });
    for (low, &high) in residue.iter_mut().zip(&tail) {
        *low -= high * big_g;
    }
    residue.extend(tail);
}

/// Write Q = R + (X^(DL) - G)T, deg R < DL. For each i < L the DFT
/// evaluates Σ_j R[i + jL] Y^j at a_t = (g ω_DL^t)^L. Column t of the
/// transpose then holds the coefficients of Q mod (X^L - a_t).
fn chunks<F: TwoAdicField, EF: ExtensionField<F>>(
    dft: &impl TwoAdicSubgroupDft<F>,
    mut coefficients: Vec<EF>,
    domain: &EvaluationDomain<F>,
    blinding: Option<&mut Blinding<'_, F>>,
) -> (RowMajorMatrix<F>, Vec<F>) {
    let n = domain.trace_height();
    let d = domain.quotient_degree();
    let nodes = domain.recomposition_inputs();
    let tail = coefficients.split_off(domain.size());
    let big_g = domain.shift().exp_u64(domain.size() as u64);
    for (low, &high) in coefficients.iter_mut().zip(&tail) {
        *low += high * big_g;
    }
    let mut low = if d == 1 {
        coefficients
    } else {
        dft.coset_dft_algebra_batch(RowMajorMatrix::new(coefficients, n), nodes.first_shift)
            .transpose()
            .values
    };
    let mut high = Vec::new();
    if let Some(rng) = blinding {
        // Add (X^L - a_t) M_t to each residue. Its Lagrange basis cancels
        // that factor, leaving (X^(DL) - G) w_t M_t. Draw all but M_0
        // independently and solve Σ w_t M_t = T, where w_t/w_0 = ω_D^t.
        let inverse = nodes.first_weight.inverse();
        let height = rng.h.max(tail.len());
        high = EF::zero_vec(height * d);
        for (i, row) in high.chunks_exact_mut(d).enumerate() {
            let mut first = tail.get(i).copied().unwrap_or(EF::ZERO) * inverse;
            for (mask, ratio) in row.iter_mut().zip(nodes.shift_ratio.powers()).skip(1) {
                if i < rng.h {
                    *mask = rng.draw_extension::<EF>();
                    first -= *mask * ratio;
                }
            }
            row[0] = first;
            for ((value, &mask), node) in low[i * d..][..d]
                .iter_mut()
                .zip(row.iter())
                .zip(nodes.shift_ratio.shifted_powers(nodes.first_shift))
            {
                *value -= mask * node;
            }
        }
    } else {
        debug_assert!(tail.is_empty());
    }
    // Column t holds the coefficients of qₜ. The commitment is base-valued and
    // the coset DFT is F-linear, so flattening to the base field commutes with
    // evaluating each chunk on the LDE coset.
    let flatten = <EF as BasedVectorSpace<F>>::flatten_to_base;
    (RowMajorMatrix::new(flatten(low), d * EF::DIMENSION), flatten(high))
}

/// Commit the quotient polynomial by splitting across the `D` quotient cosets.
///
/// The quotient evaluation coset `gJ` has size `L·D` (L = maximum native trace height,
/// D = constraint degree). We view `J` as `D` disjoint `H`-cosets:
/// `J = ⋃_{t=0..D−1} ω_Jᵗ·H`. Each chunk qₜ agrees with the aggregate quotient on
/// `g·ω_Jᵗ·H`. Blinding preserves this agreement and correlates the masks so
/// reconstruction also holds off the cosets.
///
/// We commit to all qₜ by LDE-extending them to the PCS domain `gK` (size `L·B`) and
/// hashing the resulting matrix. The quotient is committed on the same LDE coset
/// as the private traces.
///
/// The second return value contains the chunk coefficients from degree `L` onward,
/// flattened into base-field coordinates for the PCS opening correction.
#[allow(clippy::type_complexity)]
pub(super) fn commit_quotient<F, EF, SC>(
    config: &SC,
    coeffs: Vec<EF>,
    shape: &ProofShape<F>,
    mut blinding: Option<&mut Blinding<'_, F>>,
) -> Result<(Committed<F, RowMajorMatrix<F>, SC::Lmcs>, Vec<F>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let domain = &shape.reconstruction;
    let lifted = *domain.lifted();
    let n = domain.trace_height();
    let height = lifted.lde_height();
    let len = height
        .checked_mul(domain.quotient_degree())
        .ok_or(ProverError::BlindingCapacity)?;
    core::alloc::Layout::array::<EF>(len).map_err(|_| ProverError::BlindingCapacity)?;
    let (low, high) = chunks(config.dft(), coeffs, domain, blinding.as_deref_mut());
    let mut leaves = vec![coefficient_lde(low, &high, lifted)];
    let salt = if let Some(rng) = blinding {
        // The DEEP mask is queried with the chunks but never opened at the
        // OOD points. Fill all coefficients allowed by the rounded FRI bound.
        let count = config
            .pcs()
            .coefficient_bound(domain.log_trace_height())
            .filter(|&count| (n..=2 * n).contains(&count))
            .ok_or(ProverError::BlindingCapacity)?;
        let mut mask: Vec<F> = (0..count * EF::DIMENSION).map(|_| rng.draw()).collect();
        let tail = mask.split_off(n * EF::DIMENSION);
        leaves.push(coefficient_lde(RowMajorMatrix::new(mask, EF::DIMENSION), &tail, lifted));
        salt_matrix(config.pcs().mode().salt_width(), height, rng)?
    } else {
        None
    };
    let tree = config.lmcs().build_aligned_with_optional_salt(leaves, salt);
    Ok((Committed::new(tree), high))
}

/// Decompose and encode an ordinary quotient for the commitment benchmark.
#[cfg(any(test, feature = "testing"))]
pub fn quotient_chunk_lde_from_coefficients<F, EF, SC>(
    config: &SC,
    coefficients: Vec<EF>,
    domain: &EvaluationDomain<F>,
) -> p3_matrix::bitrev::BitReversedMatrixView<RowMajorMatrix<F>>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let (low, high) = chunks(config.dft(), coefficients, domain, None);
    coefficient_lde(low, &high, *domain.lifted()).bit_reverse_rows()
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use chacha20::ChaCha12Rng;
    use p3_dft::{NaiveDft, TwoAdicSubgroupDft};
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
    use p3_matrix::Matrix;
    use rand::{
        SeedableRng,
        rand_core::{Infallible, TryCryptoRng, TryRng, utils},
    };

    use super::{Blinding, chunks, quotient_chunk_lde_from_coefficients, recover_tail};
    use crate::{
        domain::{Coset, EvaluationDomain},
        testing::{
            canonical_domain,
            configs::goldilocks_poseidon2::{Felt, QuadFelt, test_config},
        },
    };

    fn polynomial(len: usize) -> Vec<QuadFelt> {
        (1..=len)
            .map(|i| QuadFelt::new([Felt::from_usize(i), Felt::from_usize(3 * i + 1)]))
            .collect()
    }

    fn evaluate(coeffs: &[QuadFelt], z: QuadFelt) -> QuadFelt {
        coeffs.iter().rev().fold(QuadFelt::ZERO, |acc, &c| acc * z + c)
    }

    #[test]
    fn first_row_quotient_binds_the_combined_constant() {
        let mut numerator = polynomial(11);
        let at_one = evaluate(&numerator, QuadFelt::ONE);
        numerator[0] -= at_one;
        let z = QuadFelt::new([Felt::from_u32(13), Felt::ONE]);
        let weight = QuadFelt::from_u32(5);
        let expected = weight * evaluate(&numerator, z);
        let quotient = super::FirstRow { coefficients: numerator.clone() }
            .into_quotient(weight)
            .unwrap();
        assert_eq!(evaluate(&quotient, z) * (z - QuadFelt::ONE), expected);

        // A nonzero remainder must be rejected before weighting, even at zero weight.
        numerator[0] += QuadFelt::ONE;
        assert!(matches!(
            super::FirstRow { coefficients: numerator }.into_quotient(QuadFelt::ZERO),
            Err(super::ProverError::FirstRowBalanceFailed)
        ));
    }

    #[test]
    fn sparse_odd_coset_recovers_high_coefficients() {
        let domain = canonical_domain::<Felt>(4, 3);
        for log_degree in [0, 2, 3] {
            let grid = domain.evaluation_domain(log_degree);
            let shift = if log_degree == 3 {
                domain.odd_lde_coset().lde_shift()
            } else {
                domain.evaluation_domain(log_degree + 1).point_at(1)
            };
            let k = 4;
            let coeffs = polynomial(grid.size() + k);
            let values = grid.points().into_iter().map(|x| evaluate(&coeffs, x.into())).collect();
            let mut residue = NaiveDft.coset_idft_algebra(values, grid.shift());
            let step = grid.generator().exp_u64((grid.size() / k) as u64);
            let extra = step
                .shifted_powers(shift)
                .take(k)
                .map(|x| evaluate(&coeffs, x.into()))
                .collect();
            recover_tail(&NaiveDft, &mut residue, grid.shift(), shift, extra);
            assert_eq!(residue, coeffs);
        }
    }

    #[test]
    fn ordinary_chunks_recover_quotient_evaluations_on_each_coset() {
        let config = test_config();
        let domain = canonical_domain::<Felt>(4, 3);
        for log_degree in [0, 1, 3] {
            let grid = domain.evaluation_domain(log_degree);
            let q = polynomial(grid.size());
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

    fn masked_chunks(
        coeffs: &[QuadFelt],
        domain: &EvaluationDomain<Felt>,
        blind: &mut Blinding<'_, Felt>,
    ) -> Vec<Vec<QuadFelt>> {
        let d = domain.quotient_degree();
        let (low, high) = chunks(&NaiveDft, coeffs.to_vec(), domain, Some(blind));
        let mut all = <QuadFelt as BasedVectorSpace<Felt>>::reconstitute_from_base(low.values);
        all.extend(<QuadFelt as BasedVectorSpace<Felt>>::reconstitute_from_base(high));
        (0..d).map(|t| all[t..].iter().step_by(d).copied().collect()).collect()
    }

    #[test]
    fn correlated_masks_preserve_reconstruction() {
        let mut rng = ChaCha12Rng::seed_from_u64(42);
        let mut blind = Blinding::new(&mut rng, 3);
        for (log_degree, tail) in [(0, 2), (2, 0), (2, 2), (3, 5)] {
            let domain = canonical_domain::<Felt>(4, 3).evaluation_domain(log_degree);
            let d = domain.quotient_degree();
            let coeffs = polynomial(domain.size() + tail);
            let masked = masked_chunks(&coeffs, &domain, &mut blind);
            let z = QuadFelt::new([Felt::from_u8(5), Felt::from_u8(7)]);
            for point in domain.points().into_iter().take(d).map(QuadFelt::from).chain([z]) {
                let openings: Vec<_> = masked.iter().map(|q| evaluate(q, point)).collect();
                assert_eq!(domain.reconstruct_quotient(point, &openings), evaluate(&coeffs, point));
            }
        }
    }

    // Feed specified Goldilocks coordinates through the prover's usual mask sampler.
    struct MaskRng<'a>(core::slice::Iter<'a, u64>);

    impl TryRng for MaskRng<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            utils::next_word_via_fill(self)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(*self.0.next().expect("unexpected mask draw"))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            utils::fill_bytes_via_next_word(dst, || self.try_next_u64())
        }
    }

    // The test supplies deterministic draws in place of private randomness.
    impl TryCryptoRng for MaskRng<'_> {}

    #[test]
    fn free_masks_have_full_rank_at_each_reconstruction_node() {
        let domain = canonical_domain::<Felt>(4, 3).evaluation_domain(2);
        let d = domain.quotient_degree();
        let coeffs = polynomial(domain.size() + 2);
        // With h = 1 each M_j for j > 0 is a free constant. M_0 absorbs the tail.
        let with_mask = |unit: Option<usize>| {
            let mut draws = vec![[0, 0]; d - 1];
            if let Some(j) = unit {
                draws[j - 1] = [1, 0];
            }
            let mut rng = MaskRng(draws.as_flattened().iter());
            masked_chunks(&coeffs, &domain, &mut Blinding::new(&mut rng, 1))
        };
        let baseline = with_mask(None);
        for j in 1..d {
            let varied = with_mask(Some(j));
            for (i, fixed) in baseline.iter().enumerate() {
                let x = QuadFelt::from(domain.point_at(i as u64));
                assert_eq!(evaluate(fixed, x), evaluate(&coeffs, x));
                // Changing M_j moves chunks j and 0, except the one fixed at node i.
                // Thus each j != i pivots in its own row. For i != 0 the remaining
                // column j = i moves only row 0, giving rank d - 1 at every node.
                for (t, (before, after)) in baseline.iter().zip(&varied).enumerate() {
                    let changed = evaluate(before, x) != evaluate(after, x);
                    assert_eq!(
                        changed,
                        t != i && (t == 0 || t == j),
                        "node {i}, mask {j}, chunk {t}"
                    );
                }
            }
        }
    }
}
