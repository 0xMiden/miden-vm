use alloc::{collections::BTreeMap, vec::Vec};
use core::{iter::zip, marker::PhantomData};

use p3_field::{ExtensionField, HornerIter, TwoAdicField};
use p3_matrix::Matrix;
use thiserror::Error;

use crate::{
    domain::{Coset, LiftedDomain},
    lmcs::{Lmcs, LmcsError, tree_indices::TreeIndices},
    pcs::{
        deep::{proof::OpenedValues, read_eval_matrices},
        verifier::CommitmentGroup,
    },
    transcript::{TranscriptError, VerifierChannel},
    util::align::aligned_len,
};

/// Verifier's view of the DEEP quotient as a point-query oracle.
///
/// The prover claims OOD evaluations for all committed columns at a small set of points
/// `zⱼ`. The verifier uses a random `α` to reduce (batch) all columns into a single
/// polynomial `f_red`, and a random `β` to combine multiple opening points into one
/// DEEP quotient polynomial:
///
/// ```text
/// Q(X) = Σⱼ βʲ · (f_red(zⱼ) − f_red(X)) / (zⱼ − X)
/// ```
///
/// This oracle stores the commitments and the reduced OOD claims `(zⱼ, f_red(zⱼ))`.
/// At query time it:
/// - verifies Merkle openings for all committed matrices at the query index,
/// - reduces the opened row to `f_red(X)` using Horner with the same `α`,
/// - reconstructs `Q(X)` and returns it to the FRI verifier.
///
/// For blinded openings, it returns `M(X) + scale · Q(X)` using the mask in the final group.
///
/// Full-height groups live on the max domain. Shorter groups are interpreted by
/// folding query indices to their committed depth.
pub(in crate::pcs) struct DeepOracle<F: TwoAdicField, EF: ExtensionField<F>, L: Lmcs<F = F>> {
    /// Committed groups (root + widths + tree depth), one per tree.
    ///
    /// Widths must match the committed rows (including any alignment padding if
    /// `build_aligned_tree` was used). A group's `log_height` may be below the
    /// query depth — a virtually-lifted, setup-fixed preprocessed tree.
    commitments: Vec<CommitmentGroup<L::Commitment>>,

    /// Max LDE coset; query indices are sampled at `domain.log_lde_height()` and
    /// folded down to each group's committed depth when shorter.
    domain: LiftedDomain<F>,

    /// Reduced openings: pairs of `(zⱼ, f_reduced(zⱼ))` from the prover's claims.
    reduced_openings: Vec<(EF, EF)>,

    /// Challenge `α` for batching columns into `f_reduced`.
    challenge_columns: EF,
    /// Challenge `β` for batching opening points.
    challenge_points: EF,

    mask_scale: Option<EF>,

    _marker: PhantomData<F>,
}

impl<F: TwoAdicField, EF: ExtensionField<F>, L: Lmcs<F = F>> DeepOracle<F, EF, L> {
    /// Construct by reading evaluations, checking PoW, and sampling challenges.
    ///
    /// Commitment widths must match the committed rows (including any alignment padding).
    /// Each group's `log_height` must be `≤ domain.log_lde_height()`; shorter groups
    /// are virtually lifted at query time.
    ///
    /// Preconditions: `eval_points` must be distinct and lie outside the trace subgroup `H`
    /// and LDE evaluation coset `gK`. The outer protocol is expected to enforce this.
    ///
    /// Returns the oracle and per-matrix evaluations: `evals[g][m]` is a
    /// `RowMajorMatrix<EF>` with one row per evaluation point.
    pub fn new<Ch>(
        pow_bits: usize,
        eval_points: &[EF],
        commitments: Vec<CommitmentGroup<L::Commitment>>,
        domain: &LiftedDomain<F>,
        channel: &mut Ch,
    ) -> Result<(Self, OpenedValues<EF>), DeepError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let group_widths: Vec<&[usize]> = commitments.iter().map(|g| g.widths.as_slice()).collect();
        let evals = read_eval_matrices::<F, EF, Ch>(&group_widths, eval_points.len(), channel)?;

        // 1. Check grinding witness
        channel.grind(pow_bits)?;

        // 2. Sample DEEP challenges
        let challenge_columns: EF = channel.sample_algebra_element();
        let challenge_points: EF = channel.sample_algebra_element();

        // Horner reduction: fold across all evals for each evaluation point
        let reduced_openings: Vec<(EF, EF)> = eval_points
            .iter()
            .enumerate()
            .map(|(p, &point)| {
                let val = evals.iter().flat_map(|g| g.iter()).fold(EF::ZERO, |acc, mat| {
                    // mat has num_eval_points rows (one per z), p < num_eval_points.
                    let row = mat.row_slice(p).expect("eval point index in range");
                    row.iter().copied().rev().horner_acc(acc, challenge_columns)
                });
                (point, val)
            })
            .collect();

        let mask_scale = commitments
            .last()
            .is_some_and(|g| g.mask)
            .then(|| channel.sample_algebra_element());

        let oracle = Self {
            commitments,
            domain: *domain,
            reduced_openings,
            challenge_columns,
            challenge_points,
            mask_scale,
            _marker: PhantomData,
        };

        Ok((oracle, evals))
    }

    /// Open the oracle at given tree indices by reading proofs from a verifier channel.
    ///
    /// `tree_indices` are domain indices (sorted, deduplicated).
    /// Returns a map from domain index to DEEP evaluation at that point.
    ///
    /// The reduction to `f_red` must match the prover's exactly.
    ///
    /// In particular, the prover streams columns in a fixed commitment-group order
    /// (e.g. main, aux, quotient). The verifier must iterate groups in the same order so
    /// that `horner_acc` assigns the same `α` powers to the same columns; otherwise the
    /// reconstructed `Q(X)` will not match the FRI-committed codeword.
    pub fn open_batch<Ch>(
        &self,
        lmcs: &L,
        tree_indices: &TreeIndices,
        channel: &mut Ch,
    ) -> Result<BTreeMap<usize, EF>, DeepError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let mut reduced_rows: BTreeMap<usize, EF> =
            tree_indices.iter().map(|&idx| (idx, EF::ZERO)).collect();

        let last_group = self.commitments.len() - 1;
        for (group_idx, group) in self.commitments.iter().enumerate() {
            let open = || DeepError::LmcsError {
                source: LmcsError::InvalidProof,
                tree: group_idx,
            };
            // Fold query indices to the group's committed depth. Queries that differ
            // only in the discarded high bits share a single authenticated leaf.
            let leaves = tree_indices
                .fold_to_depth(group.log_height)
                .map_err(|source| DeepError::LmcsError { source, tree: group_idx })?;
            let widths = group.query_widths(aligned_len(EF::DIMENSION, lmcs.alignment()));
            let opened_rows = lmcs
                .open_batch_with_salt(&group.root, &widths, group.salt_width, &leaves, channel)
                .map_err(|source| DeepError::LmcsError { source, tree: group_idx })?;

            // Reduce opened rows via Horner: f_reduced(X) = Σᵢ αᵂ⁻¹⁻ⁱ · fᵢ(X).
            //
            // `horner_acc` continues the running accumulation across commitment groups:
            // group 0's columns get the highest powers, group 1's continue from where
            // group 0 left off. The coefficient ordering must match the prover's exactly;
            // otherwise the reconstructed DEEP quotient diverges from the FRI-committed
            // codeword, causing verification failure.
            for (&tree_idx, acc) in &mut reduced_rows {
                // Look up the folded leaf but keep the original query index for Q(X).
                let leaf = tree_idx & ((1usize << group.log_height) - 1);
                let rows = opened_rows
                    .get(&leaf)
                    .ok_or(DeepError::InvalidOpening { tree: group_idx, tree_index: tree_idx })?;
                // The query-only mask is excluded from the column reduction.
                let source_len: usize = group.widths.iter().sum();
                *acc = rows.as_slice()[..source_len]
                    .iter()
                    .copied()
                    .rev()
                    .horner_acc(*acc, self.challenge_columns);
                if group_idx != last_group {
                    continue;
                }

                // Reconstruct Q(X) at the queried domain point X = g·ω^{tree_idx}.
                // Q(X) = Σⱼ βʲ · (f_reduced(zⱼ) - f_reduced(X)) / (zⱼ - X)
                // Precondition: eval points lie outside the LDE domain.
                let row_point = self.domain.lde_coset().point_at(tree_idx as u64);
                let mut deep_eval = EF::ZERO;
                for ((point, reduced_eval), coeff_point) in
                    zip(&self.reduced_openings, self.challenge_points.powers())
                {
                    let denom_inv = (*point - row_point)
                        .try_inverse()
                        .ok_or(DeepError::EvalPointOnDomain { tree_index: tree_idx })?;
                    deep_eval += coeff_point * (*reduced_eval - *acc) * denom_inv;
                }
                if let Some(scale) = self.mask_scale {
                    let row = rows.row(group.widths.len());
                    let (limbs, padding) = row.split_at(EF::DIMENSION);
                    if padding.iter().any(|x| !x.is_zero()) {
                        return Err(open());
                    }
                    let mask = EF::from_basis_coefficients_slice(limbs).ok_or_else(open)?;
                    deep_eval = mask + scale * deep_eval;
                }
                *acc = deep_eval;
            }
        }

        Ok(reduced_rows)
    }
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during DEEP oracle construction or verification.
#[derive(Debug, Error)]
pub enum DeepError {
    #[error("LMCS verification failed for commitment group {tree}: {source}")]
    LmcsError { source: LmcsError, tree: usize },
    #[error("invalid opening for tree index {tree_index} in commitment group {tree}")]
    InvalidOpening { tree: usize, tree_index: usize },
    #[error("evaluation point coincides with domain point at tree index {tree_index}")]
    EvalPointOnDomain { tree_index: usize },
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use p3_challenger::CanObserve;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
    use p3_matrix::dense::RowMajorMatrix;
    use rand::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::{
        grinding::GrindingSchedule,
        lmcs::LmcsTree,
        pcs::{
            fri::verifier::FriOracle, params::PcsParams, prover::open_with_channel,
            verifier::verify_aligned,
        },
        testing::{
            canonical_domain,
            configs::goldilocks_poseidon2::{
                Felt, QuadFelt, random_lde_matrix, test_challenger, test_lmcs,
            },
        },
        transcript::{Channel, ProverTranscript, VerifierTranscript},
    };

    #[test]
    fn fri_rejects_the_wrong_composition_even_with_an_authenticated_mask() {
        let params = PcsParams::new(2, 1, 2, 5).unwrap();
        let domain = canonical_domain(5, params.log_blowup());
        let lmcs = test_lmcs();
        let mut rng = SmallRng::seed_from_u64(17);
        let shift = domain.lde_shift();
        let source = random_lde_matrix(&mut rng, 5, 2, 1, shift);
        let mask = random_lde_matrix(&mut rng, 5, 2, 2, shift);
        let salt = RowMajorMatrix::rand(&mut rng, domain.lde_height(), 4);
        let tree = lmcs.build_aligned_with_optional_salt(vec![source, mask], Some(salt));
        let root = tree.root();
        let group = CommitmentGroup {
            root,
            widths: vec![1],
            log_height: domain.log_lde_height(),
            mask: true,
            salt_width: 4,
        };
        let points = [
            QuadFelt::from_basis_coefficients_fn(|i| Felt::from_usize(3 + i)),
            QuadFelt::from_basis_coefficients_fn(|i| Felt::from_usize(5 + i)),
        ];
        let challenger = || {
            let mut challenger = test_challenger();
            challenger.observe(root);
            challenger
        };
        let mut prover = ProverTranscript::new(challenger());
        open_with_channel::<Felt, QuadFelt, _, _, _, 2>(
            params,
            &GrindingSchedule::NONE,
            &lmcs,
            &domain,
            points,
            &[&tree],
            Some(&[]),
            &mut prover,
        );
        let (digest, transcript) = prover.finalize();
        let mut verifier = VerifierTranscript::from_data(challenger(), &transcript);
        verify_aligned(
            params,
            &GrindingSchedule::NONE,
            &lmcs,
            core::slice::from_ref(&group),
            &domain,
            points,
            &mut verifier,
        )
        .unwrap();
        assert_eq!(verifier.finalize().unwrap(), digest);

        let mut verifier = VerifierTranscript::from_data(challenger(), &transcript);
        let (mut oracle, _) = DeepOracle::<Felt, QuadFelt, _>::new(
            usize::from(GrindingSchedule::NONE.deep),
            &points,
            vec![group.aligned(lmcs.alignment())],
            &domain,
            &mut verifier,
        )
        .unwrap();
        let fri =
            FriOracle::new(params.fri, &GrindingSchedule::NONE.folding, &domain, &mut verifier)
                .unwrap();
        let _ = verifier.grind(usize::from(GrindingSchedule::NONE.query)).unwrap();
        let depth = domain.log_lde_height();
        let indices = TreeIndices::new(
            (0..params.num_queries()).map(|_| verifier.sample_bits(depth.into())),
            depth,
        )
        .unwrap();
        oracle.mask_scale = Some(QuadFelt::ZERO);
        let authenticated = oracle.open_batch(&lmcs, &indices, &mut verifier).unwrap();
        assert!(
            fri.test_low_degree(&lmcs, params.fri, authenticated, indices, &mut verifier)
                .is_err()
        );
    }
}
