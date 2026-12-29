//! Protocol configuration and the pinned identity of the VM relation.
//!
//! This module owns the immutable VM PCS preset, protocol ID, and accepted relation and setup
//! identities. Concrete runtime configuration construction belongs to the VM STARK backend.

use miden_core::Felt;
pub use miden_stark::{
    config::RelationDigest, grinding::GrindingSchedule, pcs::PcsParams, proof::LOG_FOLDING_ARITY,
};
use miden_stark::{
    grinding::{FoldingGrinding, PcsGrinding},
    proof::{ProofLayout, StarkParameters},
};

pub use crate::byte_pair_commitments::{
    blake3_preprocessed_commitment, eidos_preprocessed_commitment, keccak_preprocessed_commitment,
};

// PCS PARAMETERS
// ================================================================================================

/// Base-two logarithm of the low-degree extension blowup used by canonical VM proofs.
pub const LOG_BLOWUP: u8 = 3;
/// Proof-of-work bits for FRI folding challenges.
const FOLDING_POW_BITS: u8 = 4;
/// Proof-of-work bits for DEEP composition polynomial.
const DEEP_POW_BITS: u8 = 12;
/// Proof-of-work bits for the query phase.
const QUERY_POW_BITS: u8 = 17;

/// Default STARK parameters for the VM layout, shared by all commitment hashes.
pub fn default_parameters(layout: ProofLayout) -> StarkParameters {
    let queries = match layout {
        ProofLayout::Ordinary => 27,
        ProofLayout::Blinded => 29,
    };
    StarkParameters::new(LOG_BLOWUP, queries, grinding()).expect("valid default VM parameters")
}

/// Default PCS parameters for an ordinary VM proof.
pub fn pcs_params() -> PcsParams {
    default_parameters(ProofLayout::Ordinary).resolve(ProofLayout::Ordinary).0
}

/// Default PCS parameters for a blinded VM proof.
///
/// With 29 queries and three quadratic-extension openings, each private column needs
/// 2 * 29 + 3 * 2 = 64 random base-field coefficients.
pub fn zk_pcs_params() -> PcsParams {
    default_parameters(ProofLayout::Blinded).resolve(ProofLayout::Blinded).0
}

/// Default grinding schedule shared by all hash function configurations.
///
/// It grinds only before the PCS challenges, with one difficulty for every FRI fold.
pub fn grinding() -> GrindingSchedule {
    let folding = FoldingGrinding::uniform(FOLDING_POW_BITS);
    let pcs = PcsGrinding::new(DEEP_POW_BITS, folding, QUERY_POW_BITS)
        .expect("invalid grinding schedule");
    GrindingSchedule::from_pcs(pcs)
}

/// Version of the VM external multi-AIR statement semantics.
pub const PROTOCOL_ID: u64 = 1;

/// Default commitment alignment, in base-field elements.
pub const SPONGE_RATE: usize = miden_crypto::hash::eidos::BLOCK_LEN;
/// Number of base-field elements in a digest.
pub const DIGEST_WIDTH: usize = 4;

/// RELATION_DIGEST = Eidos::hash_elements([PROTOCOL_ID, ACE_CIRCUIT_DIGEST]).
///
/// Compile-time constant binding the Fiat-Shamir transcript to the Miden VM AIR. The generated
/// `sys::vm` wrapper embeds it, and the pinned VM verifier root covers that module.
pub const RELATION_DIGEST: RelationDigest = [
    Felt::new_unchecked(3944049037450585107),
    Felt::new_unchecked(6509283310715731584),
    Felt::new_unchecked(3272207253404545641),
    Felt::new_unchecked(8914097185422519457),
];

/// Eidos digest of the order-invariant recursive-verifier ACE circuit's instruction stream.
///
/// One circuit serves every proof order, so this digest names the accepted circuit outright: it
/// is the advice-map key the stream is served under and the value the MASM loader pins it to.
pub const ACE_CIRCUIT_DIGEST: [Felt; 4] = [
    Felt::new_unchecked(4465317984193022749),
    Felt::new_unchecked(8705460443111136286),
    Felt::new_unchecked(750153222074786383),
    Felt::new_unchecked(1248343258323250262),
];

/// Blake3 commitment to the `And8` table at the VM preset.
pub const BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = blake3_preprocessed_commitment(LOG_BLOWUP)
    .expect("missing Blake3 commitment for the VM preset");
/// Eidos commitment to the `And8` table at the VM preset.
pub const EIDOS_PREPROCESSED_COMMITMENT: [u64; 4] =
    eidos_preprocessed_commitment(LOG_BLOWUP).expect("missing Eidos commitment for the VM preset");
/// Keccak commitment to the `And8` table at the VM preset.
pub const KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = keccak_preprocessed_commitment(LOG_BLOWUP)
    .expect("missing Keccak commitment for the VM preset");

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::{format, vec::Vec};

    use miden_air_definitions::compiler::vm::build_recursive_verifier_ace_circuit;
    use miden_core::{Felt, field::QuadFelt};

    const UPDATE_HINT: &str = "an intentional relation change must update the pinned constants \
                               in crates/air/generated/src/vm/config.rs and update \
                               CURRENT_VM_VERIFIER_ROOT in core/src/proof.rs";

    /// A reusable preset must admit full FRI folds at every trace height, so no proof height
    /// fails validation in production.
    #[test]
    fn pcs_preset_supports_every_trace_height() {
        assert!(super::pcs_params().supports_every_trace_height());
    }

    /// Every authored AIR must fit within the degree admitted by the production PCS policy.
    #[test]
    fn handwritten_degrees_fit_the_pcs_policy() {
        for air in miden_air_definitions::vm::AIRS {
            assert!(
                miden_stark::log_quotient_degree::<Felt, QuadFelt, _>(&air) <= super::LOG_BLOWUP
            );
            assert!(
                air.column_shape().len()
                    <= miden_stark::air::LiftedAir::<Felt, QuadFelt>::aux_width(&air)
            );
        }
    }

    /// Snapshot test: catches any AIR change that alters the constraint circuit.
    #[test]
    fn relation_digest_matches_current_air() {
        let circuit =
            build_recursive_verifier_ace_circuit().expect("recursive-verifier ACE circuit");
        let commitment: Vec<u64> = circuit.commitment.iter().map(Felt::as_canonical_u64).collect();

        let digest = miden_stark::config::relation_digest(super::PROTOCOL_ID, &circuit.commitment);
        let expected: Vec<u64> = digest.iter().map(Felt::as_canonical_u64).collect();

        let snapshot = format!(
            "num_inputs: {}\nnum_eval_gates: {}\nstream_len: {}\ncircuit_digest: {:?}\n\
             relation_digest: {:?}",
            circuit.num_inputs, circuit.num_eval_gates, circuit.stream_len, commitment, expected,
        );
        insta::assert_snapshot!(snapshot);

        let actual: Vec<u64> = super::RELATION_DIGEST.iter().map(Felt::as_canonical_u64).collect();
        assert_eq!(actual, expected, "RELATION_DIGEST is stale; {UPDATE_HINT}");
    }

    /// The pinned circuit digest must equal the commitment of the canonical circuit the recursive
    /// verifier evaluates: it binds the transcript to that circuit, so any drift between them
    /// would let a proof be verified against a circuit the protocol constant never committed to.
    #[test]
    fn ace_circuit_digest_matches_canonical_circuit() {
        let expected: Vec<u64> = build_recursive_verifier_ace_circuit()
            .expect("recursive-verifier ACE circuit")
            .commitment
            .iter()
            .map(Felt::as_canonical_u64)
            .collect();
        let actual: Vec<u64> =
            super::ACE_CIRCUIT_DIGEST.iter().map(Felt::as_canonical_u64).collect();
        assert_eq!(actual, expected, "ACE_CIRCUIT_DIGEST is stale; {UPDATE_HINT}");
    }
}
