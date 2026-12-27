//! FRI structured proof types — parsed view of the FRI sub-transcript.

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};

use crate::{
    domain::LiftedDomain,
    grinding::FoldingGrinding,
    pcs::fri::FriParams,
    transcript::{TranscriptError, VerifierChannel},
};

/// Structured view of a single FRI folding round.
pub struct FriRoundProof<F, EF, Commitment> {
    /// Commitment to the folded evaluation matrix for this round.
    pub(crate) commitment: Commitment,
    /// Proof-of-work witness sampled before `beta`.
    pub(crate) pow_witness: F,
    /// Folding challenge `β` for this round.
    pub beta: EF,
}

/// Structured view of the full FRI sub-proof.
pub struct FriProof<F, EF, Commitment> {
    /// Per-round commitments and challenges.
    pub(crate) rounds: Vec<FriRoundProof<F, EF, Commitment>>,
    /// Coefficients of the final low-degree polynomial in descending degree order
    /// `[cₙ, ..., c₁, c₀]`, ready for direct Horner evaluation.
    pub(crate) final_poly: Vec<EF>,
}

impl<F, EF, Commitment> FriProof<F, EF, Commitment>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    Commitment: Clone,
{
    /// Parse a [`FriProof`] from a verifier channel.
    ///
    /// Reads commitments, verifies PoW witnesses, samples challenges, and reads the
    /// final polynomial. [`Self::test_low_degree`] checks the openings and folds separately.
    pub(crate) fn read_from_channel<Ch>(
        params: FriParams,
        folding: &FoldingGrinding,
        domain: &LiftedDomain<F>,
        channel: &mut Ch,
    ) -> Result<Self, TranscriptError>
    where
        Ch: VerifierChannel<F = F, Commitment = Commitment>,
    {
        let difficulties = params.round_difficulties(domain, folding);
        let mut rounds = Vec::with_capacity(difficulties.len());

        for bits in difficulties {
            let commitment = channel.receive_commitment()?.clone();

            let pow_witness = channel.grind(bits)?;

            let beta: EF = channel.sample_algebra_element();
            rounds.push(FriRoundProof { commitment, pow_witness, beta });
        }

        let final_poly_len = params.final_poly_len(domain);
        let final_poly = channel.receive_algebra_slice(final_poly_len)?;
        folding.observe_declaration::<F>(rounds.len(), channel);

        Ok(Self { rounds, final_poly })
    }
}
