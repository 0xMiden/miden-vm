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
    field::QuadFelt,
    program::ExecutionClaim,
    proof::{ExecutionProof, HashFunction, MAX_STARK_PROOF_BYTES},
};
use miden_serde_utils::deserialize_schema_exact;
use miden_stark::{
    PreprocessedValidationError, StarkConfig, VerifierInstance,
    air::Statement,
    config::protocol_challenger,
    grinding::GrindingSchedule,
    pcs::PcsParams,
    proof::{ProofLayout, StarkProof, StarkProofData},
    recursive::advice::{
        AdviceError, MerkleAdvice, append_proof_payload, build_merkle_advice, package_for_request,
        packed_proof_parameters,
    },
    verifier::VerifierError as CryptoVerifierError,
};
use serde_wincode::{SerdeCompat, wincode};

use crate::setup::config::{eidos_config, pcs_params_for_layout};

// TYPES
// ================================================================================================

type Challenge = QuadFelt;
type RecursiveConfig = miden_stark::config::EidosConfig;
type RecursiveLmcs = <RecursiveConfig as StarkConfig<Felt, Challenge>>::Lmcs;
type RecursiveProofData =
    StarkProofData<Felt, <RecursiveLmcs as miden_stark::lmcs::Lmcs>::Commitment>;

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
        Ok(build_verifier_inputs(proof, claim, None, config::grinding())?
            .into_request_package(verifier_root))
    }

    /// Builds the same request as [`Self::for_request`] for an Eidos proof made with `params`
    /// and `grinding`.
    ///
    /// # Errors
    ///
    /// Returns an error if the verifier does not support the PCS parameters, the explicit FRI
    /// schedule exceeds 11 entries, or the proof cannot be converted into verifier advice.
    #[cfg(feature = "testing")]
    pub fn for_request_with_parameters(
        verifier_root: Word,
        proof: &ExecutionProof,
        claim: &ExecutionClaim,
        params: PcsParams,
        grinding: GrindingSchedule,
    ) -> Result<Self, RecursiveVerifierInputsError> {
        Ok(build_verifier_inputs(proof, claim, Some(params), grinding)?
            .into_request_package(verifier_root))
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

    /// Moves the proof stream into the advice map under
    /// `proof_request_key(verifier_root, claim_commitment)`, leaving the advice stack empty.
    fn into_request_package(mut self, verifier_root: Word) -> Self {
        self.advice = package_for_request(verifier_root, self.claim_commitment, self.advice);
        self
    }
}

/// Builds the raw advice consumed by `vm::verify_proof` before request packaging.
fn build_verifier_inputs(
    proof: &ExecutionProof,
    claim: &ExecutionClaim,
    params: Option<PcsParams>,
    grinding: GrindingSchedule,
) -> Result<RecursiveVerifierInputs, RecursiveVerifierInputsError> {
    let vm = proof.vm();
    let stark = &vm.proof;
    if stark.hash_fn() != HashFunction::Eidos {
        return Err(RecursiveVerifierInputsError::UnsupportedHashFunction(stark.hash_fn()));
    }
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        vm.precompile_root,
    );

    let claim_commitment = claim.commitment();
    let mut inputs =
        build_from_proof_bytes(stark.bytes(), &pub_inputs, claim_commitment, params, grinding)?;

    // The MASM verifier authenticates this preimage against the caller-provided commitment.
    inputs.advice = core::mem::take(&mut inputs.advice)
        .with_map([(claim_commitment, claim.to_elements().to_vec())]);

    let kernel = claim.kernel();
    // The MASM verifier derives the procedure count from the value length.
    let kernel_witness = Word::words_as_elements(kernel.proc_hashes()).to_vec();
    inputs.advice =
        core::mem::take(&mut inputs.advice).with_map([(kernel.commitment(), kernel_witness)]);

    Ok(inputs)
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

// ADVICE CONSTRUCTION
// ================================================================================================

fn build_from_proof_bytes(
    proof_bytes: &[u8],
    pub_inputs: &PublicInputs,
    claim_commitment: Word,
    params: Option<PcsParams>,
    grinding: GrindingSchedule,
) -> Result<RecursiveVerifierInputs, RecursiveVerifierInputsError> {
    if proof_bytes.len() > MAX_STARK_PROOF_BYTES {
        return Err(RecursiveVerifierInputsError::ProofTooLarge {
            size: proof_bytes.len(),
            max: MAX_STARK_PROOF_BYTES,
        });
    }
    // Custom parameters are known before parsing. The deployed preset depends on the proof layout.
    let (proof, params, proof_parameters) = if let Some(params) = params {
        let packed = packed_proof_parameters(&params, &grinding)?;
        (deserialize_proof(proof_bytes)?, params, packed)
    } else {
        let proof = deserialize_proof(proof_bytes)?;
        let params = pcs_params_for_layout(proof.layout());
        (proof, params, packed_proof_parameters(&params, &grinding)?)
    };
    if proof.is_blinded() && pub_inputs.deferred_root() != miden_core::deferred::TRUE_DIGEST {
        return Err(RecursiveVerifierInputsError::InvalidProofShape(
            "blinded proofs require an empty deferred root",
        ));
    }
    let preprocessed_commitment = config::eidos_preprocessed_commitment(params.log_blowup())
        .ok_or(AdviceError::UnsupportedParameters)?;
    let config = eidos_config(params, grinding, config::RELATION_DIGEST);

    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();
    let challenger = protocol_challenger(&config);

    let statement = Statement::<Felt, Challenge, _>::new(
        MidenMultiAir::new(),
        vec![(0, public_values)],
        aux_inputs,
    )
    .map_err(|e| RecursiveVerifierInputsError::StatementAssembly(e.to_string()))?;
    let verifier_instance =
        VerifierInstance::new(&config, &statement, Some(preprocessed_commitment.into()))?;

    let (stark, _digest) = StarkProof::from_data(&verifier_instance, &proof, challenger)?;

    build_advice(proof_parameters, &stark, proof.layout(), pub_inputs, claim_commitment)
}

/// Deserializes a wincode-encoded Eidos STARK proof, bounding preallocation and rejecting
/// trailing bytes.
fn deserialize_proof(
    proof_bytes: &[u8],
) -> Result<RecursiveProofData, RecursiveVerifierInputsError> {
    let encoding_config = wincode::config::Configuration::default()
        .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
    deserialize_schema_exact::<SerdeCompat<RecursiveProofData>, _>(proof_bytes, encoding_config)
        .map_err(|e| RecursiveVerifierInputsError::ProofDeserialization(e.to_string()))
}

/// Packs the parsed STARK transcript into the advice-stack stream, Merkle store, and advice map.
fn build_advice(
    proof_parameters: [Felt; 2],
    stark: &StarkProof<Challenge, RecursiveLmcs>,
    layout: ProofLayout,
    pub_inputs: &PublicInputs,
    claim_commitment: Word,
) -> Result<RecursiveVerifierInputs, RecursiveVerifierInputsError> {
    if stark.all_aux_values.len() != MIDEN_AIR_COUNT {
        return Err(RecursiveVerifierInputsError::InvalidProofShape(
            "unexpected number of aux-final groups",
        ));
    }

    // This stream contains the verifier inputs derived from the proof. The claim preimage and
    // kernel witness live in the advice map and are authenticated by the verifier against
    // commitments supplied by the consumer.
    //
    // The section order below mirrors the consumption-order list in the module doc; both are
    // pinned against the MASM verifier by the stark e2e differential tests.

    let mut advice_stack = proof_parameters.to_vec();
    advice_stack.push(Felt::from_u8(layout.into()));

    // Final deferred root, loaded by `public_inputs::stage_boundary_inputs`.
    advice_stack.extend_from_slice(pub_inputs.deferred_root().as_ref());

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
    advice_stack.extend([core, chiplets, eidos].map(Felt::from_u8));

    append_proof_payload(&mut advice_stack, stark)?;

    let (store, advice_map) = build_merkle_data(stark)?;

    let advice = AdviceInputs::default()
        .with_stack(advice_stack.into())
        .with_map(advice_map)
        .with_merkle_store(store);

    Ok(RecursiveVerifierInputs { advice, claim_commitment })
}

// MERKLE DATA
// ================================================================================================

/// Build the Merkle store and advice map from the DEEP and FRI opening proofs.
///
/// Each opening proof becomes a `PartialMerkleTree` (for the store) and `leaf_hash -> leaf_data`
/// entries (for the advice map). The verifier fetches authentication paths with `mtree_get` and
/// leaf data with `adv.push_mapval`.
fn build_merkle_data(
    stark: &StarkProof<Challenge, RecursiveLmcs>,
) -> Result<MerkleAdvice, RecursiveVerifierInputsError> {
    let (store, mut advice_map) = build_merkle_advice(stark)?;

    // One canonical circuit serves every proof order; the verifier authenticates it against the
    // pinned circuit digest.
    #[cfg(feature = "std")]
    {
        let circuit = crate::setup::ace::shared_recursive_circuit();
        advice_map.push((circuit.commitment, circuit.instructions.clone()));
    }
    #[cfg(not(feature = "std"))]
    {
        let circuit = crate::setup::ace::compiled_recursive_circuit();
        advice_map.push((circuit.commitment, circuit.instructions));
    }

    Ok((store, advice_map))
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use miden_core::{
        crypto::merkle::{InnerNodeInfo, MerkleStore},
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
    fn proof_deserialization_rejects_unknown_layouts() {
        use miden_core::serde::Deserializable;

        let proof =
            VmProof::read_from_bytes(include_bytes!("../../tests/fixtures/vm_eidos_v1_0.bin"))
                .unwrap();
        let mut bytes = proof.proof.bytes().to_vec();
        for tag in [1, 3, u8::MAX] {
            bytes[0] = tag;
            assert!(matches!(
                deserialize_proof(&bytes),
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

    /// Unsupported proof parameters are rejected before the proof bytes are parsed.
    #[test]
    fn parameter_validation_precedes_proof_deserialization() {
        use miden_stark::{
            grinding::{FoldingGrinding, PcsGrinding},
            pcs::PcsParams,
        };

        let malformed = proof_with(vec![0xff; 8], HashFunction::Eidos);
        let claim = empty_claim();
        let inputs =
            |params, grinding| build_verifier_inputs(&malformed, &claim, Some(params), grinding);
        let (preset, grinding) = (config::pcs_params(), config::grinding());
        let (b, q) = (preset.log_blowup(), preset.num_queries());

        for (log_blowup, num_queries) in [(2, q), (7, q), (b, 6), (b, 151)] {
            let params = PcsParams::new(
                log_blowup,
                preset.log_folding_arity(),
                preset.log_final_degree(),
                num_queries,
            )
            .unwrap();
            assert!(matches!(
                inputs(params, grinding),
                Err(RecursiveVerifierInputsError::InvalidProofShape(msg))
                    if msg == AdviceError::UnsupportedParameters.message()
            ));
        }
        let folds = FoldingGrinding::per_round(&[0; 12]).unwrap();
        let too_many_folds = GrindingSchedule::from_pcs(PcsGrinding::new(0, folds, 0).unwrap());
        assert!(matches!(
            inputs(preset, too_many_folds),
            Err(RecursiveVerifierInputsError::InvalidGrindingSchedule(
                AdviceError::UnsupportedGrinding { provided: 12, .. }
            ))
        ));
        assert!(matches!(
            inputs(preset, grinding),
            Err(RecursiveVerifierInputsError::ProofDeserialization(_))
        ));
    }

    /// Request packaging is a pure repackaging: the proof stream moves — unchanged and in
    /// order — into the advice map under `proof_request_key(verifier_root, claim_commitment)`, and
    /// everything else is untouched.
    #[test]
    fn request_package_uses_proof_request_key() {
        let proof_stream: Vec<Felt> = (1..=8u64).map(Felt::new_unchecked).collect();
        let claim_commitment = Word::from([11u64, 12, 13, 14].map(Felt::new_unchecked));
        let verifier_root = Word::from([21u64, 22, 23, 24].map(Felt::new_unchecked));
        let query_entry = (
            Word::from([31u64, 32, 33, 34].map(Felt::new_unchecked)),
            vec![Felt::new_unchecked(7)],
        );
        let merkle_node = InnerNodeInfo {
            value: Word::from([41u64, 42, 43, 44].map(Felt::new_unchecked)),
            left: Word::from([51u64, 52, 53, 54].map(Felt::new_unchecked)),
            right: Word::from([61u64, 62, 63, 64].map(Felt::new_unchecked)),
        };
        let store: MerkleStore = [merkle_node].into_iter().collect();

        let advice = AdviceInputs::default()
            .with_stack(proof_stream.clone().into())
            .with_map([query_entry.clone()])
            .with_merkle_store(store.clone());
        let inputs = RecursiveVerifierInputs { advice, claim_commitment };

        let package = inputs.into_request_package(verifier_root);

        assert!(package.advice().stack().is_empty(), "the proof must leave the advice stack");
        assert_eq!(package.claim_commitment(), claim_commitment);
        assert_eq!(package.advice().store(), &store);
        assert_eq!(package.advice().map().len(), 2, "existing entries stay, proof entry added");
        assert_eq!(package.advice().map().get(&query_entry.0).unwrap().as_ref(), query_entry.1);
        assert_eq!(
            package
                .advice()
                .map()
                .get(&proof_request_key(verifier_root, claim_commitment))
                .unwrap()
                .as_ref(),
            proof_stream
        );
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
        let inputs = RecursiveVerifierInputs::for_request(
            Word::new([21, 22, 23, 24].map(Felt::new_unchecked)),
            &proof,
            &claim,
        )
        .unwrap();

        assert!(inputs.advice().stack().is_empty());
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
