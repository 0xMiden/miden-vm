//! PCS Prover
//!
//! Opens committed matrices at out-of-domain evaluation points.

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::Matrix;
use tracing::{instrument, trace_span};

use crate::{
    domain::LiftedDomain,
    grinding::PcsGrinding,
    lmcs::{Lmcs, LmcsTree, tree_indices::TreeIndices},
    pcs::{deep::prover::DeepPoly, fri::prover::FriPolys, params::PcsParams},
    transcript::ProverChannel,
};

/// Open committed matrices at N evaluation points, writing to a prover channel.
///
/// Pass `None` for ordinary openings. Blinded openings use `Some(tails)` for the
/// private matrices in commitment order, excluding the query-only DEEP mask.
/// `Some(&[])` selects dense interpolation when the coefficients are unavailable.
///
/// # Preconditions
/// - `eval_points` must lie outside both the trace-domain subgroup `H` and the LDE evaluation coset
///   `gK` used by the PCS. If a point lies in either set, denominators `(zⱼ − X)` in the DEEP
///   quotient become zero for some domain element, making the quotient undefined.
/// - Every trace tree's height must be a power of two `≤ domain.lde_height()`. A tree shorter than
///   the max (e.g. a setup-fixed preprocessed tree) is virtually lifted — the query phase folds the
///   sampled indices down to each tree's own depth.
/// - At least one trace tree must have height `domain.lde_height()`, so the DEEP quotient is
///   constructed over the full max domain.
/// - The domain must admit full folds down to the remainder cap. The grinding schedule must cover
///   each fold, and each difficulty must fit the base field.
///
/// `domain` is the max LDE coset the trace trees were committed on; `domain.log_lde_height`
/// equals `log_trace_height + domain.log_blowup()` for the tallest trace.
///
/// Alignment is derived from the trace trees to pad DEEP evaluations consistently.
/// Trace trees must be built with `build_aligned_tree` to match this padding.
#[instrument(target = "miden::vm::prove", level = "trace", name = "PCS opening", skip_all)]
pub fn open_with_channel<F, EF, L, M, Ch, const N: usize>(
    params: PcsParams,
    grinding: &PcsGrinding,
    lmcs: &L,
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    trace_trees: &[&L::Tree<M>],
    setup_stride: u8,
    tails: Option<&[Vec<F>]>,
    channel: &mut Ch,
) where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    L: Lmcs<F = F>,
    M: Matrix<F>,
    Ch: ProverChannel<F = F, Commitment = L::Commitment>,
{
    const { assert!(N > 0, "at least one evaluation point required") };

    // Trees shorter than the max (e.g. a setup-fixed preprocessed tree) are virtually
    // lifted: `prove_lifted_batch` projects sampled query indices down to each tree's
    // own depth. `DeepPoly::from_trees` validates the tree-height preconditions below.
    let log_lde_height = domain.log_lde_height();
    // ─────────────────────────────────────────────────────────────────────────
    // Construct DEEP quotient (observes evals, grinds, samples alpha and beta)
    // ─────────────────────────────────────────────────────────────────────────
    let deep_poly = trace_span!(target: "miden::vm::prove", "DEEP quotient").in_scope(|| {
        DeepPoly::from_trees::<L, M, N, Ch>(
            params,
            grinding.deep(),
            domain,
            trace_trees,
            eval_points,
            setup_stride,
            tails,
            channel,
        )
    });

    // ─────────────────────────────────────────────────────────────────────────
    // FRI commit phase (observes commitments, grinds per-round, samples betas)
    // ─────────────────────────────────────────────────────────────────────────
    // The deep_poly contains evaluations on the LDE domain (size 2^log_lde_height).
    // FRI will prove that this polynomial is low-degree.
    let fri_polys = trace_span!(target: "miden::vm::prove", "FRI commit phase").in_scope(|| {
        FriPolys::<F, EF, L>::new(
            params.fri,
            grinding.folding(),
            lmcs,
            domain,
            deep_poly.deep_evals,
            channel,
        )
    });

    // ─────────────────────────────────────────────────────────────────────────
    // Grind for query sampling
    // ─────────────────────────────────────────────────────────────────────────
    let _query_pow_witness =
        trace_span!(target: "miden::vm::prove", "query grind", bits = grinding.query())
            .in_scope(|| channel.grind(grinding.query()));

    // ─────────────────────────────────────────────────────────────────────────
    // Sample query indices (domain indices)
    // ─────────────────────────────────────────────────────────────────────────
    // Sampled indices are domain indices: domain point = g·ω^{index}.
    // The LMCS tree is indexed by domain order (no bit-reversal needed).
    let sampled_indices_iter =
        (0..params.num_queries()).map(|_| channel.sample_bits(log_lde_height as usize));
    let tree_indices = TreeIndices::new(sampled_indices_iter, log_lde_height)
        .expect("sampled indices are in range");

    // ─────────────────────────────────────────────────────────────────────────
    // Generate query proofs
    // ─────────────────────────────────────────────────────────────────────────
    trace_span!(target: "miden::vm::prove", "query phase").in_scope(|| {
        // Open input trees at all query indices at once (one proof per tree)
        trace_span!(target: "miden::vm::prove", "open input trees", n_trees = trace_trees.len())
            .in_scope(|| {
                for (i, tree) in trace_trees.iter().enumerate() {
                    let stride = if i == 0 { setup_stride } else { 0 };
                    let depth = crate::air::log2_strict_u8(tree.height());
                    let leaves =
                        tree_indices.project(depth, stride).expect("checked commitment domain");
                    tree.prove_batch(lmcs, &leaves, channel);
                }
            });

        // Open all FRI rounds at all query indices at once (one proof per round)
        trace_span!(target: "miden::vm::prove", "open FRI trees").in_scope(|| {
            fri_polys.prove_queries(params.fri, lmcs, tree_indices, channel);
        });
    });
}
