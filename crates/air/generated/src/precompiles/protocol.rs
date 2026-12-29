//! Pinned identity and build-compiled artifacts of the precompile relation.
//!
//! Independent capture and setup tests verify that the authored AIRs still reproduce these pins.

/// Encoded circuit returned by the production relation's embedded artifact.
pub use miden_air_definitions::precompiles::ace::PvmRecursiveAceCircuit;
use miden_core::{Felt, Word};
pub use miden_stark::security::{AirShape, LookupShape};

pub use crate::byte_pair_commitments::{
    blake3_preprocessed_commitment, eidos_preprocessed_commitment, keccak_preprocessed_commitment,
};

/// Pinned identity and preprocessed commitments at the precompile preset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelationPins {
    /// `Eidos(PROTOCOL_ID || ace_circuit_digest)`, binding the relation's circuit into the
    /// Fiat-Shamir transcript.
    pub relation_digest: [u64; 4],
    /// Eidos digest of the relation's order-invariant ACE instruction stream.
    pub ace_circuit_digest: [u64; 4],
    /// Preprocessed commitment to the `BytePairLut` table at the native Eidos preset.
    pub preprocessed_commitment: [u64; 4],
    /// Blake3 commitment to the `BytePairLut` table at the precompile preset.
    pub blake3_preprocessed_commitment: [u8; 32],
    /// Keccak commitment to the `BytePairLut` table at the precompile preset.
    pub keccak_preprocessed_commitment: [u64; 4],
}

/// Pinned identity of the canonical precompile relation.
#[rustfmt::skip]
pub const PINS: RelationPins = RelationPins {
    relation_digest: [
        6496619449094680289,
        4700417627553407333,
        4555374998658437406,
        5297014836982611969,
    ],
    ace_circuit_digest: [
        6711936120937878222,
        585576491011331851,
        8360183699605117126,
        1422827016949075464,
    ],
    preprocessed_commitment: eidos_preprocessed_commitment(super::policy::LOG_BLOWUP)
        .expect("missing Eidos commitment for the precompile preset"),
    blake3_preprocessed_commitment: blake3_preprocessed_commitment(super::policy::LOG_BLOWUP)
        .expect("missing Blake3 commitment for the precompile preset"),
    keccak_preprocessed_commitment: keccak_preprocessed_commitment(super::policy::LOG_BLOWUP)
        .expect("missing Keccak commitment for the precompile preset"),
};

/// Relation digest of the precompile relation.
pub const PVM_RELATION_DIGEST: [u64; 4] = PINS.relation_digest;

/// ACE circuit digest of the precompile relation.
pub const PVM_ACE_CIRCUIT_DIGEST: [u64; 4] = PINS.ace_circuit_digest;

/// Eidos commitment to the `BytePairLut` table at the precompile preset.
pub const PVM_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.preprocessed_commitment;

/// Blake3 commitment to the `BytePairLut` table at the precompile preset.
pub const PVM_BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = PINS.blake3_preprocessed_commitment;

/// Keccak commitment to the `BytePairLut` table at the precompile preset.
pub const PVM_KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.keccak_preprocessed_commitment;

/// Pinned identity of the precompile relation.
pub fn pins() -> &'static RelationPins {
    &PINS
}

/// Geometry of the precompile relation, compiled from the chiplet AIRs.
#[derive(Clone, Copy, Debug)]
pub struct ProtocolMetadata {
    /// Encoded circuit shape: (READ variables, evaluation gates, stream length in felts).
    pub circuit_shape: (usize, usize, usize),
    /// Security shape of the relation at the default commitment alignment.
    pub air_shape: AirShape,
    /// Raw `(preprocessed, main, auxiliary)` widths of each AIR, in canonical order.
    pub raw_widths: &'static [(usize, usize, usize)],
    pub num_quotient_chunks: usize,
    /// One-time lookup fractions added at the boundary by the fixed `UintVal` and `EcGroup`
    /// messages, counted from the fixed-message catalogue.
    pub fixed_boundary_lookup_terms: u32,
}

impl ProtocolMetadata {
    pub fn num_deep_terms(&self, alignment: usize) -> u32 {
        miden_air_definitions::shared::geometry::num_deep_terms_for_widths(
            self.raw_widths,
            self.num_quotient_chunks,
            alignment,
        )
    }
}

include!(concat!(env!("OUT_DIR"), "/pvm_protocol.rs"));

/// Encoded circuit shape of the precompile relation.
pub const PVM_CIRCUIT_SHAPE: (usize, usize, usize) = PROTOCOL.circuit_shape;

/// Build-compiled metadata of the precompile relation.
pub fn metadata() -> &'static ProtocolMetadata {
    &PROTOCOL
}

/// Materialize the relation's embedded instruction stream without symbolic AIR capture.
///
/// The commitment is the relation's pinned ACE circuit digest; the recursive verifier rejects a
/// stream that does not hash to it.
pub fn recursive_circuit() -> PvmRecursiveAceCircuit {
    let (num_inputs, num_eval_gates, stream_len) = metadata().circuit_shape;
    PvmRecursiveAceCircuit {
        num_inputs,
        num_eval_gates,
        stream_len,
        commitment: Word::new(pins().ace_circuit_digest.map(Felt::new_unchecked)),
        instructions: ACE_INSTRUCTIONS.iter().copied().map(Felt::new_unchecked).collect(),
    }
}

static ACE_INSTRUCTIONS: &[u64] = &include!(concat!(env!("OUT_DIR"), "/pvm_ace_instructions.rs"));

#[cfg(test)]
mod tests {
    use miden_air_definitions::compiler::precompiles::build_pvm_recursive_verifier_ace_circuit;

    use super::*;
    use crate::precompiles::policy;

    const UPDATE_HINT: &str = "an intentional relation change must update PINS in crates/air/generated/src/precompiles/protocol.rs and CURRENT_PVM_VERIFIER_ROOT in core/src/proof.rs";

    #[test]
    fn embedded_circuit_matches_the_authored_relation() {
        let independent = build_pvm_recursive_verifier_ace_circuit().unwrap();
        assert_eq!(recursive_circuit(), independent, "{UPDATE_HINT}");
    }

    #[test]
    fn relation_digest_binds_the_circuit_digest() {
        let digest = miden_stark::config::relation_digest(
            policy::PROTOCOL_ID,
            &Word::new(PINS.ace_circuit_digest.map(Felt::new_unchecked)),
        );
        assert_eq!(
            digest.map(|felt| felt.as_canonical_u64()),
            PINS.relation_digest,
            "{UPDATE_HINT}"
        );
    }

    #[test]
    fn preprocessed_commitment_matches_the_authored_setup() {
        use miden_air_definitions::precompiles as source;
        use miden_core::field::QuadFelt;
        use miden_stark::air::MultiAir;

        const COMMITMENT_HINT: &str =
            "Check the shared commitments in crates/air/generated/src/byte_pair_commitments.rs.";

        // Setup must be reconstructed from authored AIRs, independently of the production
        // evaluator adapter. Preprocessing only needs this list, not relation hook logic.
        struct AuthoredAirs([source::ChipletAir; source::NUM_CHIPLETS]);
        impl MultiAir<Felt, QuadFelt> for AuthoredAirs {
            type Air = source::ChipletAir;

            fn airs(&self) -> &[Self::Air] {
                &self.0
            }
        }

        let multi_air = AuthoredAirs(source::ChipletAir::all());
        let relation_digest = PINS.relation_digest.map(Felt::new_unchecked);
        let blake3_config = miden_stark::config::blake3_256_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u8; 32]>::from(
                miden_stark::Preprocessed::build(&multi_air, &blake3_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_BLAKE3_PREPROCESSED_COMMITMENT,
            "{COMMITMENT_HINT}"
        );
        let keccak_config = miden_stark::config::keccak_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u64; 4]>::from(
                miden_stark::Preprocessed::build(&multi_air, &keccak_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_KECCAK_PREPROCESSED_COMMITMENT,
            "{COMMITMENT_HINT}"
        );
        let config = miden_stark::config::eidos_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
            miden_core::program::domain::STARK_TRANSCRIPT,
        );
        let commitment = <[u64; 4]>::from(
            miden_stark::Preprocessed::build(&multi_air, &config).unwrap().commitment(),
        );
        assert_eq!(commitment, PVM_PREPROCESSED_COMMITMENT, "{COMMITMENT_HINT}");
    }
}
