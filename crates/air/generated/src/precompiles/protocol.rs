//! Pinned identity and build-compiled artifacts of the precompile relation.
//!
//! Independent capture and setup tests verify that the authored AIRs still reproduce these pins.

/// Encoded circuit returned by the production relation's embedded artifact.
pub use miden_air_definitions::precompiles::ace::PvmRecursiveAceCircuit;
use miden_core::{Felt, Word};
pub use miden_stark::security::{AirShape, LookupShape};

/// Pinned identity and preprocessed commitments for the native precompile proof configurations.
///
/// For Eidos proofs at other blowups, see [`eidos_preprocessed_commitment`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelationPins {
    /// `Eidos(PROTOCOL_ID || ace_circuit_digest)`, binding the relation's circuit into the
    /// Fiat-Shamir transcript.
    pub relation_digest: [u64; 4],
    /// Eidos digest of the relation's order-invariant ACE instruction stream.
    pub ace_circuit_digest: [u64; 4],
    /// Preprocessed commitment to the `BytePairLut` table at the native Eidos preset.
    pub preprocessed_commitment: [u64; 4],
    /// Preprocessed commitment for native proofs using Blake3.
    pub blake3_preprocessed_commitment: [u8; 32],
    /// Preprocessed commitment for native proofs using Keccak.
    pub keccak_preprocessed_commitment: [u64; 4],
}

/// Pinned identity of the canonical precompile relation.
#[rustfmt::skip]
pub const PINS: RelationPins = RelationPins {
    relation_digest: [
        1711101849943531846,
        2869618498248604217,
        6764713486846565819,
        1547072685243089758,
    ],
    ace_circuit_digest: [
        3214319045014639882,
        6009003144160433012,
        5861575214370787649,
        6941221240305074754,
    ],
    preprocessed_commitment: [
        1070440981155119101,
        2022626773377316756,
        6941685244114430330,
        5172579525468662096,
    ],
    blake3_preprocessed_commitment: [
        237, 165, 181, 150, 170, 183, 11, 117, 116, 34, 106, 27, 89, 68, 113, 212,
        124, 97, 90, 201, 199, 30, 220, 145, 185, 5, 104, 155, 67, 55, 138, 126,
    ],
    keccak_preprocessed_commitment: [
        8953595915908445159,
        18286975921588085812,
        1662605580119539545,
        8308041584975270064,
    ],
};

/// Relation digest of the precompile relation.
pub const PVM_RELATION_DIGEST: [u64; 4] = PINS.relation_digest;

/// ACE circuit digest of the precompile relation.
pub const PVM_ACE_CIRCUIT_DIGEST: [u64; 4] = PINS.ace_circuit_digest;

/// Preprocessed commitment for native precompile proofs using Eidos.
pub const PVM_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.preprocessed_commitment;

/// Preprocessed commitment for native precompile proofs using Blake3.
pub const PVM_BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = PINS.blake3_preprocessed_commitment;

/// Preprocessed commitment for native precompile proofs using Keccak.
pub const PVM_KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.keccak_preprocessed_commitment;

/// Pinned identity of the precompile relation.
pub fn pins() -> &'static RelationPins {
    &PINS
}

/// Returns the Eidos preprocessed commitment at `log_blowup`, or `None` if no commitment is pinned.
///
/// At the native preset's log blowup, this is [`PVM_PREPROCESSED_COMMITMENT`].
pub const fn eidos_preprocessed_commitment(log_blowup: u8) -> Option<[u64; 4]> {
    match log_blowup {
        super::policy::LOG_BLOWUP => Some(PVM_PREPROCESSED_COMMITMENT),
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
        use alloc::vec;

        use miden_air_definitions::precompiles as source;
        use miden_core::field::QuadFelt;
        use miden_stark::air::{MultiAir, Statement};

        // Setup must be reconstructed from authored AIRs, independently of the production
        // evaluator adapter. Preprocessing only needs this list, not relation hook logic.
        struct AuthoredAirs([source::ChipletAir; source::NUM_CHIPLETS]);
        impl MultiAir<Felt, QuadFelt> for AuthoredAirs {
            type Air = source::ChipletAir;

            fn airs(&self) -> &[Self::Air] {
                &self.0
            }
        }

        let statement = Statement::<Felt, QuadFelt, _>::new(
            AuthoredAirs(source::ChipletAir::all()),
            vec![(
                source::ChipletAir::TRANSCRIPT_EVAL_INDEX,
                vec![Felt::ZERO; source::logup::NUM_PUBLIC_VALUES],
            )],
            vec![],
        )
        .unwrap();
        let relation_digest = PINS.relation_digest.map(Felt::new_unchecked);
        let blake3_config = miden_stark::config::blake3_256_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u8; 32]>::from(
                miden_stark::Preprocessed::build(&statement, &blake3_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_BLAKE3_PREPROCESSED_COMMITMENT,
            "{UPDATE_HINT}"
        );
        let keccak_config = miden_stark::config::keccak_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u64; 4]>::from(
                miden_stark::Preprocessed::build(&statement, &keccak_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_KECCAK_PREPROCESSED_COMMITMENT,
            "{UPDATE_HINT}"
        );
        let config = miden_stark::config::eidos_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
            miden_core::program::domain::STARK_TRANSCRIPT,
        );
        let commitment = <[u64; 4]>::from(
            miden_stark::Preprocessed::build(&statement, &config).unwrap().commitment(),
        );
        assert_eq!(commitment, PVM_PREPROCESSED_COMMITMENT, "{UPDATE_HINT}");
    }
}
