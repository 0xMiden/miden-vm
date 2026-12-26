//! Protocol configuration and the pinned identity of the VM relation.
//!
//! This module owns the immutable VM PCS preset, protocol ID, and accepted relation and setup
//! identities. Concrete runtime configuration construction belongs to the VM STARK backend.

use core::num::NonZeroU32;

use miden_core::Felt;
use miden_stark::{ProofMode, grinding::FoldingGrinding};
pub use miden_stark::{
    ProtocolParams, config::RelationDigest, grinding::GrindingSchedule, pcs::PcsParams,
};

// PCS PARAMETERS
// ================================================================================================

/// Base-two logarithm of the low-degree extension blowup used by canonical VM proofs.
pub const LOG_BLOWUP: u8 = 3;
/// Log2 of the FRI folding arity (arity = 4).
pub const LOG_FOLDING_ARITY: u8 = 2;
/// Log2 of the ordinary FRI remainder cap (128 coefficients).
const LOG_FINAL_DEGREE: u8 = 7;
/// Proof-of-work bits for FRI folding challenges.
const FOLDING_POW_BITS: u8 = 4;
/// Proof-of-work bits for DEEP composition polynomial.
const DEEP_POW_BITS: u8 = 12;
/// Number of FRI query repetitions.
const NUM_QUERIES: u32 = 27;
/// Proof-of-work bits for the query phase. Together with 27 queries, this gives the query round
/// exactly 96 conjectured bits; lowering either value drops the preset below that target.
const QUERY_POW_BITS: u8 = 17;

/// Default ordinary VM protocol for all commitment backends.
pub const fn default_params() -> ProtocolParams {
    ProtocolParams {
        log_blowup: LOG_BLOWUP,
        log_folding_arity: LOG_FOLDING_ARITY,
        log_final_degree: LOG_FINAL_DEGREE,
        num_queries: NUM_QUERIES,
        mode: ProofMode::Clear,
        grinding: GrindingSchedule {
            deep: DEEP_POW_BITS,
            folding: FoldingGrinding::uniform(FOLDING_POW_BITS),
            query: QUERY_POW_BITS,
            ..GrindingSchedule::NONE
        },
    }
}

/// Private leaves use four independent salt elements.
/// Blinded proofs extend a 128-coefficient FRI remainder to 144. If folding leaves only
/// 64 ordinary coefficients, the prover adds eight for a total of 72.
/// With 29 queries and three quadratic-extension openings, each private column needs
/// 2 × 29 + 3 × 2 = 64 random base-field coefficients.
pub const fn zk_params() -> ProtocolParams {
    ProtocolParams {
        num_queries: 29,
        mode: ProofMode::Blinded {
            extra_final_coefficients: NonZeroU32::new(16).unwrap(),
            salt_width: 4,
        },
        ..default_params()
    }
}

/// Checked PCS geometry for the default VM protocol.
pub fn pcs_params() -> PcsParams {
    default_params().validate::<Felt>().expect("valid VM preset")
}

/// Checked PCS geometry for the blinded VM protocol.
pub fn zk_pcs_params() -> PcsParams {
    zk_params().validate::<Felt>().expect("valid blinded VM preset")
}

/// Default VM grinding schedule.
pub const fn grinding() -> GrindingSchedule {
    default_params().grinding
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

// Preprocessed commitments to the And8 table at the native VM preset.
pub const BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = [
    237, 165, 181, 150, 170, 183, 11, 117, 116, 34, 106, 27, 89, 68, 113, 212, 124, 97, 90, 201,
    199, 30, 220, 145, 185, 5, 104, 155, 67, 55, 138, 126,
];
pub const EIDOS_PREPROCESSED_COMMITMENT: [u64; 4] = [
    1070440981155119101,
    2022626773377316756,
    6941685244114430330,
    5172579525468662096,
];
pub const KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = [
    8953595915908445159,
    18286975921588085812,
    1662605580119539545,
    8308041584975270064,
];

/// Returns the Eidos preprocessed commitment at `log_blowup`, or `None` if no commitment is pinned.
///
/// At the native preset's log blowup, this is [`EIDOS_PREPROCESSED_COMMITMENT`].
pub const fn eidos_preprocessed_commitment(log_blowup: u8) -> Option<[u64; 4]> {
    match log_blowup {
        LOG_BLOWUP => Some(EIDOS_PREPROCESSED_COMMITMENT),
        4 => Some([
            6996842398023604449,
            3401346607419917221,
            1128004831333890330,
            5760773401096804541,
        ]),
        5 => Some([
            4084399661674622862,
            784734303695419545,
            3568696037564673938,
            6246578179339031967,
        ]),
        6 => Some([
            4161201693518767835,
            5056958084067190998,
            1588163960628185276,
            4120447645970032748,
        ]),
        _ => None,
    }
}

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
