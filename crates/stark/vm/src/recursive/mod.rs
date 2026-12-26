//! Building the advice a MASM recursive verifier consumes to verify a Miden VM proof.
//!
//! `exec.vm::verify_proof` reads a STARK proof from the advice provider in a fixed
//! order. This module is the producer side of that ABI: it selects the VM component of an
//! [`ExecutionProof`] and packages it against its [`ExecutionClaim`] into the advice-stack stream,
//! the Merkle store, and the advice-map entries the verifier consumes. Its authenticated
//! precompile root is part of the VM statement; a completed precompile STARK is not verified here.
//!
//! Before calling `vm::verify_proof`, the consumer places this proof stream on top of the advice
//! stack:
//!
//!   proof parameters (stark_params, fri_grinding) -> layout tag ->
//!   authenticated precompile root -> Miden AIR heights -> main commit -> auxiliary PoW witness ->
//!   aux commit -> aux finals -> composition PoW witness -> quotient commit -> OOD PoW witness ->
//!   deep alpha -> OOD evals -> DEEP PoW witness -> FRI rounds -> FRI remainder ->
//!   query PoW witness
//!
//! [`RecursiveVerifierInputs::for_request`] stores this stream in the advice map under the verifier
//! and claim commitments. The consumer fetches it before calling `vm::verify_proof`. The consumer
//! also supplies the claim commitment; the advice map stores its 40-felt preimage under that
//! commitment, and `vm::verify_proof` authenticates the preimage before using it. The advice map
//! stores the flattened kernel procedure digests under the kernel commitment as well. Query rows,
//! the Merkle store, and the ACE circuit are content-addressed too.

use alloc::{
    string::{String, ToString},
    vec,
};

use miden_air::vm::{MIDEN_AIR_COUNT, MidenMultiAir, config};
use miden_air_definitions::vm::PublicInputs;
use miden_core::{
    Felt, Word,
    advice::AdviceInputs,
    deferred::TRUE_DIGEST,
    field::QuadFelt,
    program::ExecutionClaim,
    proof::{ExecutionProof, HashFunction, MAX_STARK_PROOF_BYTES},
};
use miden_stark::{
    PreprocessedValidationError, VerifierInstance, VerifierLimits,
    air::Statement,
    proof::{ProofHeader, StarkProof},
    recursive::advice::{AdviceError, build_request_advice, packed_proof_parameters},
    verifier::VerifierError as CryptoVerifierError,
};

use crate::setup::config::eidos_config;

// TYPES
// ================================================================================================

/// The And8 lookup trace is the verifier-fixed full byte-pair table.
const AND8_LOOKUP_LOG_HEIGHT: u8 = 16;

/// Request-packaged inputs for MASM recursive verification.
///
/// Pass [`Self::claim_commitment`] on the operand stack. The consumer derives the request key,
/// fetches the proof stream from the advice map, and then invokes `exec.vm::verify_proof`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RecursiveVerifierInputs {
    advice: AdviceInputs,
    claim_commitment: Word,
}

impl RecursiveVerifierInputs {
    /// Builds a proof package addressed by the verifier and claim commitments.
    ///
    /// The VM component must be an Eidos proof. Blinded proofs require an empty
    /// deferred root (`TRUE_DIGEST`). Use an ordinary proof for deferred execution.
    ///
    /// # Errors
    ///
    /// Returns an error if the proof cannot be converted into verifier advice.
    pub fn for_request(
        verifier_root: Word,
        proof: &ExecutionProof,
        claim: &ExecutionClaim,
    ) -> Result<Self, RecursiveVerifierInputsError> {
        let vm = proof.vm();
        let stark = &vm.proof;
        if stark.hash_fn() != HashFunction::Eidos {
            return Err(RecursiveVerifierInputsError::UnsupportedHashFunction(stark.hash_fn()));
        }
        if stark.bytes().len() > MAX_STARK_PROOF_BYTES {
            return Err(RecursiveVerifierInputsError::ProofTooLarge {
                size: stark.bytes().len(),
                max: MAX_STARK_PROOF_BYTES,
            });
        }
        let header = ProofHeader::read(stark.bytes())
            .map_err(|e| RecursiveVerifierInputsError::ProofDeserialization(e.to_string()))?;
        // Check VM-specific restrictions before allocating the transcript.
        if header.params().mode.is_blinded() && vm.precompile_root != TRUE_DIGEST {
            return Err(RecursiveVerifierInputsError::InvalidProofShape(
                "blinded proofs require an empty deferred root",
            ));
        }
        let params = packed_proof_parameters(header.params())?;
        let preprocessed = config::eidos_preprocessed_commitment(header.params().log_blowup)
            .ok_or(AdviceError::UnsupportedParameters)?;
        let proof = header
            .decode(&VerifierLimits::Recursive, MIDEN_AIR_COUNT)
            .map_err(|e| RecursiveVerifierInputsError::ProofDeserialization(e.to_string()))?;

        let inputs = PublicInputs::new(
            claim.to_program_info(),
            *claim.stack_inputs(),
            *claim.stack_outputs(),
            vm.precompile_root,
        );
        let (public_values, aux_inputs) = inputs.to_air_inputs();
        let statement = Statement::<Felt, QuadFelt, _>::new(
            MidenMultiAir::new(),
            vec![(0, public_values)],
            aux_inputs,
        )
        .map_err(|e| RecursiveVerifierInputsError::StatementAssembly(e.to_string()))?;
        let config = eidos_config(config::RELATION_DIGEST);
        let verifier = VerifierInstance::new(&config, &statement, Some(preprocessed.into()))?;
        let (stark, _) = StarkProof::from_data(&verifier, &proof, &VerifierLimits::Recursive)?;

        if stark.all_aux_values.len() != MIDEN_AIR_COUNT {
            return Err(RecursiveVerifierInputsError::InvalidProofShape(
                "unexpected number of aux-final groups",
            ));
        }
        let &[core, chiplets, eidos, and8] = stark.log_trace_heights() else {
            return Err(RecursiveVerifierInputsError::InvalidProofShape(
                "unexpected number of AIR log heights",
            ));
        };
        if and8 != AND8_LOOKUP_LOG_HEIGHT {
            return Err(RecursiveVerifierInputsError::InvalidProofShape(
                "unexpected And8Lookup log height",
            ));
        }
        // MASM fixes And8's height and derives the commitment order for both layouts.
        let mut stream = params.to_vec();
        stream.push(Felt::from_u8(proof.params().mode.layout_tag()));
        stream.extend_from_slice(vm.precompile_root.as_elements());
        stream.extend([core, chiplets, eidos].map(Felt::from_u8));

        // One circuit serves every proof order. MASM authenticates its instructions, the
        // claim preimage and the kernel procedure list against their respective commitments.
        #[cfg(feature = "std")]
        let circuit = crate::setup::ace::shared_recursive_circuit();
        #[cfg(not(feature = "std"))]
        let circuit = crate::setup::ace::compiled_recursive_circuit();
        let claim_commitment = claim.commitment();
        let kernel = claim.kernel();
        let advice = build_request_advice(
            verifier_root,
            claim_commitment,
            &stark,
            stream,
            [
                (circuit.commitment, circuit.instructions.as_slice()),
                (claim_commitment, claim.to_elements().as_slice()),
                (kernel.commitment(), Word::words_as_elements(kernel.proc_hashes())),
            ],
        )?;
        Ok(Self { advice, claim_commitment })
    }

    /// Returns the VM advice inputs.
    pub fn advice(&self) -> &AdviceInputs {
        &self.advice
    }

    /// Returns the execution claim commitment.
    pub fn claim_commitment(&self) -> Word {
        self.claim_commitment
    }

    /// Consumes these inputs into their VM advice and claim commitment.
    pub fn into_parts(self) -> (AdviceInputs, Word) {
        (self.advice, self.claim_commitment)
    }
}

/// Errors returned while building the advice for recursive verification.
#[derive(Debug, thiserror::Error)]
pub enum RecursiveVerifierInputsError {
    #[error("proof deserialization error: {0}")]
    ProofDeserialization(String),
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    #[error("invalid proof shape: {0}")]
    InvalidProofShape(&'static str),
    /// The supplied FRI schedule exceeds the recursive verifier's encoding capacity.
    #[error(transparent)]
    InvalidGrindingSchedule(AdviceError),
    #[error("statement assembly error: {0}")]
    StatementAssembly(String),
    #[error("preprocessed-trace validation failed: {0}")]
    Preprocessed(#[from] PreprocessedValidationError),
    #[error("recursive verification supports only Eidos proofs, got {0:?}")]
    UnsupportedHashFunction(HashFunction),
    #[error("transcript error: {0}")]
    Transcript(#[from] CryptoVerifierError),
}

impl From<AdviceError> for RecursiveVerifierInputsError {
    fn from(error: AdviceError) -> Self {
        match error {
            AdviceError::UnsupportedGrinding { .. } => Self::InvalidGrindingSchedule(error),
            _ => Self::InvalidProofShape(error.message()),
        }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use miden_core::{
        program::{KernelDescriptor, ProgramInfo, StackInputs, StackOutputs, proof_request_key},
        proof::{PrecompileStatus, StarkProof as CoreStarkProof, VmProof},
    };

    use super::*;

    fn empty_claim() -> ExecutionClaim {
        ExecutionClaim::from_program_info(
            ProgramInfo::new(Word::default(), KernelDescriptor::default()),
            StackInputs::default(),
            StackOutputs::default(),
        )
    }

    fn proof_with(bytes: Vec<u8>, hash_fn: HashFunction) -> ExecutionProof {
        ExecutionProof::new(
            VmProof {
                proof: CoreStarkProof::new(bytes, hash_fn),
                precompile_root: Word::default(),
            },
            PrecompileStatus::Empty,
        )
    }

    /// The top-level entry rejects non-Eidos proofs up front, before touching the proof bytes.
    #[test]
    fn recursive_verifier_inputs_reject_non_eidos_proofs() {
        let proof = proof_with(Vec::new(), HashFunction::Blake3_256);

        let err = RecursiveVerifierInputs::for_request(Word::default(), &proof, &empty_claim())
            .expect_err("a Blake3 proof must be rejected");
        assert!(matches!(
            err,
            RecursiveVerifierInputsError::UnsupportedHashFunction(HashFunction::Blake3_256)
        ));
    }

    #[test]
    fn proof_deserialization_rejects_unknown_versions_and_layouts() {
        use miden_core::serde::Deserializable;

        let proof =
            VmProof::read_from_bytes(include_bytes!("../../tests/fixtures/vm_eidos_v1_0.bin"))
                .unwrap();
        for (offset, tag) in [(0, 0), (0, 1), (0, 2), (0, u8::MAX), (1, 1), (1, 3), (1, u8::MAX)] {
            let mut bytes = proof.proof.bytes().to_vec();
            bytes[offset] = tag;
            assert!(matches!(
                RecursiveVerifierInputs::for_request(
                    Word::default(),
                    &proof_with(bytes, HashFunction::Eidos),
                    &empty_claim(),
                ),
                Err(RecursiveVerifierInputsError::ProofDeserialization(_))
            ));
        }
    }

    #[test]
    fn recursive_verifier_inputs_reject_oversized_proofs() {
        let size = MAX_STARK_PROOF_BYTES + 1;
        let proof = proof_with(vec![0; size], HashFunction::Eidos);

        let err = RecursiveVerifierInputs::for_request(Word::default(), &proof, &empty_claim())
            .expect_err("oversized proof must be rejected");
        assert!(matches!(
            err,
            RecursiveVerifierInputsError::ProofTooLarge {
                size: actual,
                max: MAX_STARK_PROOF_BYTES,
            } if actual == size
        ));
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
            RecursiveVerifierInputs::for_request(
                Word::default(),
                &proof_with(bytes, HashFunction::Eidos),
                &empty_claim(),
            )
        };
        for (b, q) in [(2, 27), (7, 27), (3, 6), (3, 151)] {
            assert!(
                matches!(parse(b,q,4), Err(RecursiveVerifierInputsError::InvalidProofShape(msg)) if msg == AdviceError::UnsupportedParameters.message())
            );
        }
        assert!(matches!(
            parse(3, 27, 0x8c),
            Err(RecursiveVerifierInputsError::InvalidGrindingSchedule(
                AdviceError::UnsupportedGrinding { provided: 12, .. }
            ))
        ));
        assert!(matches!(
            parse(3, 27, 4),
            Err(RecursiveVerifierInputsError::ProofDeserialization(_))
        ));
    }

    #[test]
    fn blinded_header_with_deferred_work_is_rejected_before_the_body() {
        let header = vec![3, 2, 3, 2, 7, 29, 0, 0, 0, 0, 0, 0, 12, 17, 4, 16, 0, 0, 0, 4];
        let vm = VmProof {
            proof: CoreStarkProof::new(header, HashFunction::Eidos),
            precompile_root: Word::new([Felt::new_unchecked(1); 4]),
        };
        let proof = ExecutionProof::new(vm, PrecompileStatus::Empty);
        assert!(matches!(
            RecursiveVerifierInputs::for_request(Word::default(), &proof, &empty_claim()),
            Err(RecursiveVerifierInputsError::InvalidProofShape(
                "blinded proofs require an empty deferred root"
            ))
        ));
    }

    /// Pins the complete packaged advice from a fixed, independently verified VM proof.
    #[test]
    fn packaged_advice_matches_current_fixture() {
        use miden_core::{
            crypto::hash::Blake3_256,
            serde::{Deserializable, Serializable},
        };

        let vm = VmProof::read_from_bytes(include_bytes!("../../tests/fixtures/vm_eidos_v1_0.bin"))
            .expect("valid VM proof fixture encoding");
        let program_root =
            Word::read_from_bytes(include_bytes!("../../tests/fixtures/vm_eidos_v1_0.program"))
                .expect("valid fixture program root");
        let claim = ExecutionClaim::new(
            program_root,
            KernelDescriptor::default(),
            StackInputs::default(),
            StackOutputs::default(),
        );
        crate::verifier::verify(&claim, &vm).expect("pinned VM proof must verify");
        let proof = ExecutionProof::new(vm, PrecompileStatus::Empty);
        let verifier_root = Word::new([21, 22, 23, 24].map(Felt::new_unchecked));
        let inputs = RecursiveVerifierInputs::for_request(verifier_root, &proof, &claim).unwrap();

        assert!(inputs.advice().stack().is_empty());
        assert_eq!(inputs.claim_commitment(), claim.commitment());
        let key = proof_request_key(verifier_root, claim.commitment());
        assert!(inputs.advice().map().contains_key(&key));
        // AdviceMap is ordered; MerkleStore uses HashMap under std, so sort its complete
        // contents before hashing. The map includes the unchanged serialized proof stream.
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
                139, 230, 166, 142, 194, 195, 143, 180, 245, 66, 181, 186, 169, 55, 83, 13, 108,
                70, 159, 183, 77, 124, 167, 116, 73, 238, 130, 209, 171, 115, 37, 82
            ],
        );
    }
}
