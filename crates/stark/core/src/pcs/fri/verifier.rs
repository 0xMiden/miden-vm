//! FRI Verifier
//!
//! Verifies that a committed polynomial is close to low-degree.
//!
//! # Domain Structure
//!
//! The prover commits to evaluations on domain D of size 2^log_domain_size. The LMCS tree
//! is indexed by domain order (natural index). Internally, evaluations are in bit-reversed
//! order within the committed matrix (wrapped in `BitReversedMatrixView`).
//!
//! # Index Semantics
//!
//! The query `index` is a domain index. For each folding round:
//!   - Low bits (`index & (folded_size - 1)`): which row (coset) in the committed matrix
//!   - High bits (`index >> (log_domain_size - log_arity)`): position within the coset
//!
//! After each fold, we mask to the new folded domain size.

use alloc::{collections::BTreeMap, vec::Vec};

use p3_field::{ExtensionField, HornerIter, TwoAdicField};
use p3_util::reverse_bits_len;
use thiserror::Error;

use crate::{
    domain::{Coset, LiftedDomain, TwoAdicSubgroup},
    grinding::FoldingGrinding,
    lmcs::{Lmcs, LmcsError, tree_indices::TreeIndices},
    pcs::fri::FriParams,
    transcript::{TranscriptError, VerifierChannel},
};

/// FRI low-degree test oracle.
///
/// Created via [`FriOracle::new`], which samples folding challenges from
/// the Fiat-Shamir transcript. The oracle verifies that evaluations are close
/// to a low-degree polynomial by checking that each folding round was performed
/// correctly via spot-check queries, and that the final (small) polynomial
/// matches the prover's claim exactly.
///
/// Uses a single base-field LMCS. Opened base field values are reconstructed
/// to extension field for folding verification.
pub(crate) struct FriOracle<F, EF, L>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    L: Lmcs<F = F>,
{
    /// Initial round's domain (the LDE evaluation subgroup).
    subgroup: TwoAdicSubgroup<F>,
    /// Per-round commitment and folding challenge.
    rounds: Vec<FriRoundOracle<L::Commitment, EF>>,
    /// Coefficients of the final low-degree polynomial in descending degree order
    /// `[cₙ, ..., c₁, c₀]`, ready for direct Horner evaluation.
    final_poly: Vec<EF>,
}

struct FriRoundOracle<Commitment, EF> {
    commitment: Commitment,
    beta: EF,
}

impl<F, EF, L> FriOracle<F, EF, L>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + Clone,
    L: Lmcs<F = F>,
{
    /// Create oracle by reading from a verifier channel.
    pub fn new<Ch>(
        params: FriParams,
        folding: &FoldingGrinding,
        domain: &LiftedDomain<F>,
        channel: &mut Ch,
    ) -> Result<Self, FriError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let subgroup = *domain.lde_coset().subgroup();
        let difficulties = params.round_difficulties(domain, folding);
        let mut rounds = Vec::with_capacity(difficulties.len());

        for bits in difficulties {
            let commitment = channel.receive_commitment()?.clone();

            channel.grind(bits)?;

            let beta: EF = channel.sample_algebra_element();
            rounds.push(FriRoundOracle { commitment, beta });
        }

        let final_poly_len = params.final_poly_len(domain);
        let final_poly = channel.receive_algebra_slice(final_poly_len)?;

        Ok(Self { subgroup, rounds, final_poly })
    }

    /// Test low-degree proximity by reading openings from a verifier channel.
    ///
    /// `evals` maps domain indices to DEEP evaluations.
    /// Domain point for index `d` = `g·ω^d`.
    ///
    /// Empty `evals` will fail at the first round's LMCS `open_batch` call,
    /// which rejects empty indices.
    ///
    /// For each query, the verifier opens the committed row and re-computes the fold
    /// locally. A mismatch at any round indicates that the prover did not fold honestly.
    /// After all rounds, the final polynomial is checked exactly against the prover's claim.
    pub fn test_low_degree<Ch>(
        &self,
        lmcs: &L,
        params: FriParams,
        mut evals: BTreeMap<usize, EF>,
        mut tree_indices: TreeIndices,
        channel: &mut Ch,
    ) -> Result<(), FriError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let log_arity = params.fold.log_arity();
        let arity = params.fold.arity();
        // FRI commits base-field values; each extension element spans DIMENSION base elements.
        let base_width = arity * EF::DIMENSION;
        let widths = [base_width];

        // Per-round state: the subgroup carries the working domain size as a typed
        // value, and `g_inv` is raised to the power `2^log_arity` in lockstep
        // (matching `subgroup.shrink(log_arity)`) to avoid re-inverting each round.
        let mut subgroup = self.subgroup;
        let mut g_inv = subgroup.generator_inverse();

        for (round_idx, round) in self.rounds.iter().enumerate() {
            let folded_subgroup = subgroup.shrink(log_arity);
            let folded_size = folded_subgroup.size();
            let log_folded_domain_size = folded_subgroup.log_size();

            // Shrink indices by log_arity to get this round's row indices.
            tree_indices.shrink_depth(log_arity);

            // FRI round trees are full-height at the (already shrunk) round depth.
            let opened_rows = lmcs
                .open_batch(&round.commitment, &widths, &tree_indices, channel)
                .map_err(|source| FriError::LmcsError { source, round: round_idx })?;

            // Drain, verify, fold, and rebuild with new keys.
            //
            // SOUNDNESS NOTE: Multiple indices can map to the same row_idx after folding
            // (they share the same coset). This is safe because:
            //
            // 1. Each closure verifies its specific position: `row[position] == eval`. All closures
            //    execute (Rust's collect drives the full iterator).
            //
            // 2. The folded value depends only on (row, s_inv, beta), not on position. Indices in
            //    the same coset share the same row and s_inv, so they fold to identical values.
            //    Keeping any one in the BTreeMap is correct.
            //
            // 3. The prover cannot provide different row data for the same row_idx. LMCS opens each
            //    row exactly once via `opened_rows[&row_idx]`.
            evals = evals
                .into_iter()
                .map(|(idx, eval)| {
                    // Decompose domain index: low bits = row (coset), high bits = position.
                    // The position bits must be bit-reversed within `log_arity` bits
                    // because the physical matrix rows store coset evaluations in
                    // bit-reversed order within each row.
                    let row_idx = idx & (folded_size - 1);
                    let position =
                        reverse_bits_len(idx >> log_folded_domain_size, log_arity as usize);

                    // FRI commits one matrix per round; iter_rows().next() yields it safely.
                    let flat_row =
                        opened_rows.get(&row_idx).and_then(|rows| rows.iter_rows().next()).ok_or(
                            FriError::InvalidOpening { tree_index: row_idx, round: round_idx },
                        )?;
                    // Reinterpret base-field elements as extension field for folding.
                    let row: Vec<EF> = EF::reconstitute_from_base(flat_row.to_vec());

                    if row.get(position) != Some(&eval) {
                        return Err(FriError::EvaluationMismatch {
                            round: round_idx,
                            tree_index: row_idx,
                            position,
                        });
                    }

                    // s⁻¹ = ω_N^{-row_idx}, needed for iFFT over <s>.
                    // In domain order, row_idx is the domain index directly.
                    let s_inv = g_inv.exp_u64(row_idx as u64);
                    let folded = params.fold.fold_evals(&row, s_inv, round.beta);
                    Ok((row_idx, folded))
                })
                .collect::<Result<_, _>>()?;

            subgroup = folded_subgroup;
            g_inv = g_inv.exp_power_of_2(log_arity as usize);
        }

        // After all folding rounds, the polynomial has been reduced to degree < final_degree.
        // The prover sent this final polynomial's coefficients; we evaluate it at each
        // folded query point on the final-round subgroup and check consistency with the
        // folded values. This closes the FRI proximity argument: if the original codeword
        // was far from low-degree, at least one query fails with high probability.
        //
        // `final_poly` is in descending degree order [cₙ, ..., c₁, c₀], which is
        // the native order for Horner evaluation.
        let generator = subgroup.generator();
        for (idx, eval) in evals {
            // Domain index directly gives the exponent (no bit-reversal needed).
            let x = generator.exp_u64(idx as u64);
            let final_eval: EF = self.final_poly.iter().copied().rev().horner(x);

            if final_eval != eval {
                return Err(FriError::FinalPolyMismatch { tree_index: idx });
            }
        }

        Ok(())
    }
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during FRI verification.
#[derive(Debug, Error)]
pub enum FriError {
    #[error("LMCS verification failed at round {round}: {source}")]
    LmcsError { source: LmcsError, round: usize },
    #[error("invalid opening for tree index {tree_index} at round {round}")]
    InvalidOpening { tree_index: usize, round: usize },
    #[error(
        "evaluation mismatch at round {round}, tree index {tree_index}, coset position {position}"
    )]
    EvaluationMismatch {
        round: usize,
        tree_index: usize,
        position: usize,
    },
    #[error("final polynomial mismatch at tree index {tree_index}")]
    FinalPolyMismatch { tree_index: usize },
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}
