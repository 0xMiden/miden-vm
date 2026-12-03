//! PCS structured proof types — parsed view of the PCS sub-transcript.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field, TwoAdicField};

use crate::{
    domain::LiftedDomain,
    lmcs::{Lmcs, LmcsError, tree_indices::TreeIndices},
    pcs::{
        deep::proof::DeepProof, fri::proof::FriProof, params::PcsParams, verifier::CommitmentGroup,
    },
    transcript::VerifierChannel,
};

/// Structured view of the full PCS sub-proof.
///
/// Captures observed transcript data plus parsed LMCS batch openings for inspection.
pub struct PcsProof<EF, L>
where
    L: Lmcs,
    L::F: Field,
    EF: ExtensionField<L::F>,
{
    /// DEEP sub-proof (evals, PoW witness, challenges).
    pub deep_proof: DeepProof<L::F, EF>,
    /// FRI sub-proof (round commitments/challenges, final polynomial).
    pub(crate) fri_proof: FriProof<L::F, EF, L::Commitment>,
    /// Proof-of-work witness for query sampling.
    pub(crate) query_pow_witness: L::F,
    /// Query indices in sampling order (original domain indices, may contain duplicates).
    pub query_indices: Vec<usize>,
    /// Batch witness per committed group (leaf data + Merkle witness).
    ///
    /// The order matches the commitment groups passed to `read_from_channel`; each
    /// witness is keyed by leaf index after folding `query_indices` to that
    /// group's depth.
    pub deep_witnesses: Vec<L::BatchProof>,
    /// Batch witness per FRI round (leaf data + Merkle witness).
    pub(crate) fri_witnesses: Vec<L::BatchProof>,
}

impl<EF, L> PcsProof<EF, L>
where
    L: Lmcs,
    L::F: TwoAdicField,
    EF: ExtensionField<L::F>,
{
    /// Parse a [`PcsProof`] from a verifier channel without validation.
    ///
    /// Composes [`DeepProof`], [`FriProof`], and per-query LMCS batch proofs.
    /// Does not verify any claims; validation happens in
    /// [`verify`](crate::VerifierInstance::verify).
    /// Commitment widths must match the committed rows (including any alignment padding).
    /// Each commitment carries its tree depth; groups below the query domain are parsed
    /// using folded leaf indices.
    pub(crate) fn read_from_channel<Ch, const N: usize>(
        params: &PcsParams,
        lmcs: &L,
        commitments: &[CommitmentGroup<L::Commitment>],
        domain: &LiftedDomain<L::F>,
        eval_points: [EF; N],
        channel: &mut Ch,
    ) -> Result<Self, super::verifier::PcsError>
    where
        L::F: TwoAdicField,
        Ch: VerifierChannel<F = L::F, Commitment = L::Commitment>,
    {
        let log_lde_height = domain.log_lde_height();
        if commitments.is_empty() {
            return Err(super::verifier::PcsError::NoCommitments);
        }

        let deep_commitments: Vec<_> = commitments
            .iter()
            .map(|group| (group.root.clone(), group.widths.clone()))
            .collect();
        let deep_proof = DeepProof::read_from_channel::<Ch>(
            params.deep,
            &deep_commitments,
            eval_points.len(),
            channel,
        )?;

        if commitments.last().is_some_and(|group| group.mask) {
            let _: EF = channel.sample_algebra_element();
        }
        let fri_proof = FriProof::read_from_channel(&params.fri, domain, channel)?;

        let query_pow_witness = channel.grind(params.query_pow_bits())?;

        // Sample query indices (domain indices), matching the prover/verifier convention.
        let query_indices: Vec<usize> = (0..params.num_queries())
            .map(|_| channel.sample_bits(log_lde_height as usize))
            .collect();
        let tree_indices = TreeIndices::new(query_indices.iter().copied(), log_lde_height)
            .expect("sampled indices are in range");

        let deep_witnesses: Vec<_> = commitments
            .iter()
            .enumerate()
            .map(|(tree, group)| {
                use crate::pcs::deep::verifier::DeepError;
                let mut parse = || {
                    let leaves = tree_indices.project(group.log_height, group.setup_stride)?;
                    let mask_width =
                        crate::util::align::aligned_len(EF::DIMENSION, lmcs.alignment());
                    lmcs.read_batch_proof_with_salt(
                        &group.query_widths(mask_width),
                        group.salt_width,
                        &leaves,
                        channel,
                    )
                };
                parse().map_err(|source| match source {
                    LmcsError::TranscriptError(error) => error.into(),
                    source => {
                        super::verifier::PcsError::from(DeepError::LmcsError { source, tree })
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let log_arity = params.fri.fold.log_arity();
        let arity = params.fri.fold.arity();
        let num_rounds = params.fri.num_rounds(domain);

        let mut fri_witnesses = Vec::with_capacity(num_rounds);
        let mut round_indices = tree_indices;
        for round in 0..num_rounds {
            round_indices.shrink_depth(log_arity);
            let base_width = arity * EF::DIMENSION;
            // FRI round openings are unaligned, so use the base width directly.
            let round_widths = [base_width];
            let batch =
                lmcs.read_batch_proof(&round_widths, &round_indices, channel).map_err(
                    |source| match source {
                        LmcsError::TranscriptError(error) => super::verifier::PcsError::from(error),
                        source => super::verifier::PcsError::from(
                            super::fri::verifier::FriError::LmcsError { source, round },
                        ),
                    },
                )?;
            fri_witnesses.push(batch);
        }

        Ok(Self {
            deep_proof,
            fri_proof,
            query_pow_witness,
            query_indices,
            deep_witnesses,
            fri_witnesses,
        })
    }
}
