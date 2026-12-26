//! PCS Verifier
//!
//! Verifies polynomial evaluation claims against commitments.
//!
//! Two entry points with the same signature, differing only in alignment handling:
//!
//! | Function          | Alignment |
//! |-------------------|-----------|
//! | [`verify`]        | caller    |
//! | [`verify_aligned`]| automatic |
//!
//! Callers should use
//! [`VerifierTranscript::finalize`](crate::transcript::VerifierTranscript::finalize)
//! after verification to check that the transcript is fully consumed.

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, horizontally_truncated::HorizontallyTruncated};
use thiserror::Error;

use crate::{
    domain::LiftedDomain,
    grinding::GrindingSchedule,
    lmcs::{Lmcs, tree_indices::TreeIndices},
    pcs::{
        deep::{
            proof::OpenedValues,
            verifier::{DeepError, DeepOracle},
        },
        fri::{proof::FriProof, verifier::FriError},
        params::PcsParams,
    },
    transcript::{TranscriptError, VerifierChannel},
    util::align::aligned_widths,
};

/// A committed group to open: its root, per-matrix (unpadded) widths, and tree depth.
///
/// `log_height` is `log₂` of the committed tree's leaf count. It is `≤
/// domain.log_lde_height()`: a tree committed below the query domain (e.g. a
/// setup-fixed preprocessed tree) is virtually lifted by folding query indices
/// to the committed depth, as in [`Lmcs::open_lifted_batch`].
/// Full-height groups set it to `domain.log_lde_height()`.
#[derive(Clone, Debug)]
pub(crate) struct CommitmentGroup<C> {
    pub root: C,
    pub widths: Vec<usize>,
    pub log_height: u8,
    pub mask: bool,
    pub salt_width: usize,
}

impl<C: Clone> CommitmentGroup<C> {
    pub(crate) fn aligned(&self, alignment: usize) -> Self {
        Self {
            widths: aligned_widths(self.widths.clone(), alignment),
            ..self.clone()
        }
    }

    pub(crate) fn query_widths(&self, mask_width: usize) -> Vec<usize> {
        let mut widths = self.widths.clone();
        if self.mask {
            widths.push(mask_width);
        }
        widths
    }
}

/// Verify polynomial evaluation claims against commitments.
///
/// Commitment widths must match the committed rows (including any alignment padding
/// from `build_aligned_tree`). The PCS is alignment-agnostic; callers that use
/// aligned trees must pass aligned widths and handle truncation themselves.
/// See [`verify_aligned`] for automatic alignment handling.
///
/// Does **not** check that the channel is fully consumed after verification.
/// Callers should use
/// [`VerifierTranscript::finalize`](crate::transcript::VerifierTranscript::finalize) to
/// enforce transcript exhaustion.
///
/// # Preconditions
/// - `eval_points` must lie outside both the trace-domain subgroup `H` and the LDE evaluation coset
///   `gK`. Otherwise denominators `(zⱼ − X)` in the DEEP quotient become zero, making it undefined.
/// - Each group's `log_height` must be `≤ domain.log_lde_height()`; shorter groups are virtually
///   lifted (their query indices fold down to the committed depth).
///
/// # Returns
/// `opened[group][matrix]` as a `RowMajorMatrix<EF>` with `N` rows
/// (one per evaluation point), using the same widths that were passed in.
pub(crate) fn verify<F, EF, L, Ch, const N: usize>(
    params: PcsParams,
    grinding: &GrindingSchedule,
    lmcs: &L,
    commitments: &[CommitmentGroup<L::Commitment>],
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    channel: &mut Ch,
) -> Result<OpenedValues<EF>, PcsError>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + PartialEq + Clone,
    L: Lmcs<F = F>,
    Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
{
    const { assert!(N > 0, "at least one evaluation point required") };

    if commitments.is_empty() {
        return Err(PcsError::NoCommitments);
    }

    let log_lde_height = domain.log_lde_height();

    // Construct verifier's DEEP oracle (observes evals, checks PoW, samples α/β)
    let (deep_oracle, evals) = DeepOracle::<F, EF, L>::new(
        usize::from(grinding.deep),
        &eval_points,
        commitments.to_vec(),
        domain,
        channel,
    )?;

    // Read the FRI commitments and final polynomial, checking each round's PoW.
    let fri = FriProof::read_from_channel(params.fri, &grinding.folding, domain, channel)
        .map_err(FriError::from)?;

    // Check query PoW witness and sample query indices
    channel.grind(usize::from(grinding.query))?;

    // Sample query indices (domain indices). The LMCS tree is indexed by domain order.
    let sampled_indices_iter =
        (0..params.num_queries()).map(|_| channel.sample_bits(log_lde_height as usize));
    let tree_indices = TreeIndices::new(sampled_indices_iter, log_lde_height)
        .expect("sampled indices are in range");

    // Verify DEEP openings for all sampled domain indices at once.
    let deep_evals = deep_oracle.open_batch(lmcs, &tree_indices, channel)?;

    // Test low-degree proximity for all queries at once
    fri.test_low_degree(lmcs, params.fri, domain, deep_evals, tree_indices, channel)?;

    Ok(evals)
}

/// Like [`verify`], but handles LMCS alignment automatically.
///
/// Commitment widths should be the original (unpadded) data widths. This function:
/// 1. Aligns widths to `lmcs.alignment()`
/// 2. Calls [`verify`] with aligned widths
/// 3. Truncates returned evals back to original widths
pub(crate) fn verify_aligned<F, EF, L, Ch, const N: usize>(
    params: PcsParams,
    grinding: &GrindingSchedule,
    lmcs: &L,
    commitments: &[CommitmentGroup<L::Commitment>],
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    channel: &mut Ch,
) -> Result<OpenedValues<EF>, PcsError>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + PartialEq + Clone,
    L: Lmcs<F = F>,
    Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
{
    let alignment = lmcs.alignment();
    let aligned_commitments: Vec<_> = commitments.iter().map(|g| g.aligned(alignment)).collect();

    let evals = verify(params, grinding, lmcs, &aligned_commitments, domain, eval_points, channel)?;

    // Truncate each matrix back to original widths, removing alignment padding.
    let truncated = evals
        .into_iter()
        .zip(commitments)
        .map(|(group, g)| {
            group
                .into_iter()
                .zip(&g.widths)
                .map(|(mat, &orig_w)| {
                    HorizontallyTruncated::new(mat, orig_w)
                        .expect("original width must not exceed aligned width")
                        .to_row_major_matrix()
                })
                .collect()
        })
        .collect();

    Ok(truncated)
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during PCS verification.
#[derive(Debug, Error)]
pub enum PcsError {
    #[error("no commitments provided")]
    NoCommitments,
    #[error("DEEP error: {0}")]
    DeepError(#[from] DeepError),
    #[error("FRI error: {0}")]
    FriError(#[from] FriError),
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}
