//! Advice construction for the in-VM PVM STARK verifier.
//!
//! This module parses an Eidos PVM proof into the exact stack, Merkle-store, and advice-map
//! inputs consumed by `miden::core::sys::pvm::verify_proof`. The caller supplies the deferred claim
//! on the operand stack; its root is the PVM statement.

mod ace;
mod ace_constants;
#[cfg(feature = "constants-tools")]
pub mod ace_constants_regen;
#[cfg(feature = "constants-tools")]
mod fixed_boundary_codegen;
#[cfg(any(test, feature = "constants-tools"))]
pub(crate) mod pvm_ood_frames;

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use miden_air::precompiles::{
    ChipletAir, ChipletMultiAir, NUM_CHIPLETS, protocol::eidos_preprocessed_commitment,
};
use miden_core::{
    Felt, Word,
    advice::AdviceInputs,
    deferred::{DeferredClaim, MAX_PRECOMPILE_ROOTS},
    proof::{HashFunction, MAX_STARK_PROOF_BYTES, PrecompileProof},
};
use miden_stark::{
    VerifierInstance, VerifierLimits,
    air::Statement,
    proof::{ProofHeader, StarkProof},
    recursive::advice::{AdviceError, build_request_advice, packed_proof_parameters},
};

use self::ace::shared_pvm_recursive_circuit;
use crate::setup::config::eidos_config;

/// Inputs for verifying a PVM proof in MASM, stored under its request key.
///
/// The consumer supplies the expected deferred root on the operand stack, fetches the proof
/// stream from the advice map using the request key, and invokes `exec.pvm::verify_proof`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PvmRecursiveVerifierInputs {
    advice: AdviceInputs,
    claim_commitment: Word,
}

impl PvmRecursiveVerifierInputs {
    /// Builds a proof package addressed by the verifier and claim commitments.
    ///
    /// Uses [`PrecompileProof::aggregate_root`] as the proof's claim. The MASM caller must compute
    /// the expected root from the deferred work it needs to settle and pass that root to
    /// `pvm::verify_proof`. The STARK proof must use Eidos, clear mode and parameters supported
    /// by the recursive verifier.
    ///
    /// # Errors
    ///
    /// Returns an error if the proof cannot be converted into verifier advice.
    pub fn for_request(
        verifier_root: Word,
        proof: &PrecompileProof,
    ) -> Result<Self, PvmRecursiveVerifierInputsError> {
        if proof.roots.len() > MAX_PRECOMPILE_ROOTS {
            return Err(PvmRecursiveVerifierInputsError::UnsupportedRootCount {
                roots: proof.roots.len(),
            });
        }
        let root = proof
            .aggregate_root()
            .ok_or(PvmRecursiveVerifierInputsError::UnsupportedRootCount { roots: 0 })?;
        let claim = DeferredClaim::new(root);
        let proof = &proof.proof;
        if proof.hash_fn() != HashFunction::Eidos {
            return Err(PvmRecursiveVerifierInputsError::UnsupportedHashFunction);
        }
        if proof.bytes().len() > MAX_STARK_PROOF_BYTES {
            return Err(PvmRecursiveVerifierInputsError::ProofTooLarge {
                size: proof.bytes().len(),
                max: MAX_STARK_PROOF_BYTES,
            });
        }
        let header = ProofHeader::read(proof.bytes())
            .map_err(|e| PvmRecursiveVerifierInputsError::ProofDeserialization(e.to_string()))?;
        // The shared recursive geometry also permits blinded VM proofs.
        if header.params().mode.is_blinded() {
            return Err(PvmRecursiveVerifierInputsError::InvalidProofShape(
                "blinded inner proofs are unsupported",
            ));
        }
        let params = packed_proof_parameters(header.params())?;
        let preprocessed = eidos_preprocessed_commitment(header.params().log_blowup)
            .ok_or(AdviceError::UnsupportedParameters)?;
        let proof_data = header
            .decode(&VerifierLimits::Recursive, NUM_CHIPLETS)
            .map_err(|e| PvmRecursiveVerifierInputsError::ProofDeserialization(e.to_string()))?;
        let config = eidos_config(ace_constants::PVM_RELATION_DIGEST.map(Felt::new_unchecked));
        let statement = Statement::new(
            ChipletMultiAir::new(),
            vec![(ChipletAir::TRANSCRIPT_EVAL_INDEX, claim.root().as_elements().to_vec())],
            Vec::new(),
        )
        .map_err(|_| PvmRecursiveVerifierInputsError::InvalidProofShape("invalid PVM statement"))?;
        let verifier = VerifierInstance::new(&config, &statement, Some(preprocessed.into()))?;
        let (stark, _) = StarkProof::from_data(&verifier, &proof_data, &VerifierLimits::Recursive)?;

        if stark.log_trace_heights().len() != NUM_CHIPLETS {
            return Err(PvmRecursiveVerifierInputsError::InvalidProofShape(
                "unexpected AIR-height count",
            ));
        }
        let mut stream = params.to_vec();
        stream.extend(stark.log_trace_heights().iter().copied().map(Felt::from_u8));

        // MASM pins this circuit's commitment to the compiled-in digest.
        let circuit = shared_pvm_recursive_circuit();
        let claim_commitment = claim.commitment();
        let advice = build_request_advice(
            verifier_root,
            claim_commitment,
            &stark,
            stream,
            [(circuit.commitment, circuit.instructions.as_slice())],
        )?;
        Ok(Self { advice, claim_commitment })
    }

    /// Returns the packaged verifier advice.
    pub fn advice(&self) -> &AdviceInputs {
        &self.advice
    }

    /// Returns the claim commitment supplied to the verifier.
    pub fn claim_commitment(&self) -> Word {
        self.claim_commitment
    }

    /// Consumes these inputs into their packaged advice and claim commitment.
    pub fn into_parts(self) -> (AdviceInputs, Word) {
        (self.advice, self.claim_commitment)
    }
}

/// Failures while parsing and adapting a PVM proof for the MASM verifier.
#[derive(Debug, thiserror::Error)]
pub enum PvmRecursiveVerifierInputsError {
    /// The constituent root list is empty or exceeds the library limit.
    #[error("precompile proof requires 1..={MAX_PRECOMPILE_ROOTS} roots, found {roots}")]
    UnsupportedRootCount { roots: usize },
    /// The MASM verifier implements the native Eidos transcript only.
    #[error("the PVM MASM verifier supports Eidos proofs only")]
    UnsupportedHashFunction,
    /// The serialized proof exceeds the adapter's allocation limit.
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    /// The serialized proof could not be decoded.
    #[error("proof deserialization error: {0}")]
    ProofDeserialization(String),
    /// The proof transcript could not be parsed against the PVM statement and setup.
    #[error(transparent)]
    Transcript(#[from] miden_stark::VerifierError),
    /// The presence of a preprocessed commitment disagrees with the PVM AIR declarations.
    #[error(transparent)]
    Preprocessed(#[from] miden_stark::PreprocessedValidationError),
    /// The parsed proof does not have the fixed twelve-chiplet shape expected by the wrapper.
    #[error("invalid proof shape: {0}")]
    InvalidProofShape(&'static str),
    /// The supplied FRI schedule exceeds the recursive verifier's encoding capacity.
    #[error(transparent)]
    InvalidGrindingSchedule(AdviceError),
}

impl From<AdviceError> for PvmRecursiveVerifierInputsError {
    fn from(error: AdviceError) -> Self {
        match error {
            AdviceError::UnsupportedGrinding { .. } => Self::InvalidGrindingSchedule(error),
            // Preserve the PVM adapter's existing public error description.
            AdviceError::InvalidMerklePaths => Self::InvalidProofShape("invalid Merkle paths"),
            _ => Self::InvalidProofShape(error.message()),
        }
    }
}

#[cfg(test)]
mod tests {
    use miden_core::{program::proof_request_key, proof::StarkProof as SerializedStarkProof};

    use super::*;

    #[test]
    fn recursive_inputs_reject_non_eidos_proofs_before_parsing() {
        let proof = PrecompileProof {
            proof: SerializedStarkProof::new(Vec::new(), HashFunction::Blake3_256),
            roots: vec![Word::default()],
        };
        assert!(matches!(
            PvmRecursiveVerifierInputs::for_request(Word::default(), &proof),
            Err(PvmRecursiveVerifierInputsError::UnsupportedHashFunction),
        ));
    }

    #[test]
    fn recursive_inputs_reject_oversized_proofs_before_parsing() {
        let size = MAX_STARK_PROOF_BYTES + 1;
        let proof = PrecompileProof {
            proof: SerializedStarkProof::new(vec![0; size], HashFunction::Eidos),
            roots: vec![Word::default()],
        };
        assert!(matches!(
            PvmRecursiveVerifierInputs::for_request(Word::default(), &proof),
            Err(PvmRecursiveVerifierInputsError::ProofTooLarge {
                size: actual,
                max: MAX_STARK_PROOF_BYTES,
            }) if actual == size,
        ));
    }

    #[test]
    fn recursive_inputs_reject_invalid_root_counts_before_parsing() {
        let serialized = || SerializedStarkProof::new(Vec::new(), HashFunction::Eidos);
        for roots in [Vec::new(), vec![Word::default(); MAX_PRECOMPILE_ROOTS + 1]] {
            let root_count = roots.len();
            let proof = PrecompileProof { proof: serialized(), roots };
            assert!(matches!(
                PvmRecursiveVerifierInputs::for_request(Word::default(), &proof),
                Err(PvmRecursiveVerifierInputsError::UnsupportedRootCount { roots })
                    if roots == root_count,
            ));
        }
    }

    /// Unsupported proof parameters are rejected before the proof body is parsed.
    #[test]
    fn parameter_validation_precedes_proof_deserialization() {
        // Supply a complete header without a body. Only the supported header should
        // reach the missing trace count.
        let parse = |blowup, queries, folding| {
            let mut bytes = vec![3, 0, blowup, 2, 7, queries, 0, 0, 0, 0, 0, 0, 12, 17, folding];
            if folding == 0x8c {
                bytes.extend([0; 12]);
            }
            let proof = PrecompileProof {
                proof: SerializedStarkProof::new(bytes, HashFunction::Eidos),
                roots: vec![Word::default()],
            };
            PvmRecursiveVerifierInputs::for_request(Word::default(), &proof)
        };
        for (b, q) in [(2, 27), (7, 27), (3, 6), (3, 151)] {
            assert!(
                matches!(parse(b,q,4), Err(PvmRecursiveVerifierInputsError::InvalidProofShape(msg)) if msg == AdviceError::UnsupportedParameters.message())
            );
        }
        assert!(matches!(
            parse(3, 27, 0x8c),
            Err(PvmRecursiveVerifierInputsError::InvalidGrindingSchedule(
                AdviceError::UnsupportedGrinding { provided: 12, .. }
            ))
        ));
        assert!(matches!(
            parse(3, 27, 4),
            Err(PvmRecursiveVerifierInputsError::ProofDeserialization(_))
        ));
    }

    #[test]
    fn blinded_header_is_rejected_before_the_body() {
        let header = vec![3, 2, 3, 2, 7, 29, 0, 0, 0, 0, 0, 0, 12, 17, 4, 16, 0, 0, 0, 4];
        let proof = PrecompileProof {
            proof: SerializedStarkProof::new(header, HashFunction::Eidos),
            roots: vec![Word::default()],
        };
        assert!(matches!(
            PvmRecursiveVerifierInputs::for_request(Word::default(), &proof),
            Err(PvmRecursiveVerifierInputsError::InvalidProofShape(
                "blinded inner proofs are unsupported"
            ))
        ));
    }

    /// Pins the complete packaged advice for the current PVM proof fixture.
    #[test]
    fn packaged_advice_matches_current_fixture() {
        use miden_core::{crypto::hash::Blake3_256, serde::Serializable};

        let root: [Felt; 4] = include_str!("../../tests/fixtures/pvm_eidos_v1_0.root")
            .split_ascii_whitespace()
            .map(|value| Felt::new_unchecked(value.parse().unwrap()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let proof = PrecompileProof {
            proof: SerializedStarkProof::new(
                include_bytes!("../../tests/fixtures/pvm_eidos_v1_0.bin").to_vec(),
                HashFunction::Eidos,
            ),
            roots: vec![Word::new(root)],
        };
        let verifier_root = Word::new([21, 22, 23, 24].map(Felt::new_unchecked));
        let inputs = PvmRecursiveVerifierInputs::for_request(verifier_root, &proof).unwrap();
        let claim = DeferredClaim::new(Word::new(root));

        assert!(inputs.advice().stack().is_empty());
        assert_eq!(inputs.claim_commitment(), claim.commitment());
        let key = proof_request_key(verifier_root, claim.commitment());
        assert!(inputs.advice().map().contains_key(&key));
        // Preserve every store entry while making HashMap iteration order irrelevant.
        let mut nodes: Vec<_> = inputs
            .advice()
            .store()
            .inner_nodes()
            .map(|node| (node.value, node.left, node.right))
            .collect();
        nodes.sort_unstable();
        let mut bytes = inputs.advice().map().to_bytes();
        bytes.extend(nodes.to_bytes());
        bytes.extend(inputs.claim_commitment().to_bytes());
        let digest: [u8; 32] = Blake3_256::hash(&bytes).into();
        assert_eq!(
            digest,
            [
                68, 220, 227, 129, 1, 133, 189, 47, 91, 104, 157, 248, 236, 145, 30, 40, 69, 169,
                0, 244, 88, 177, 6, 144, 122, 169, 231, 42, 11, 158, 35, 198
            ],
            "packaged PVM advice differs from the current fixture's encoding",
        );
    }
}
