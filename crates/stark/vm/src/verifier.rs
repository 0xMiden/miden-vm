//! Native verification of a VM STARK against an explicit execution claim.
use alloc::vec;

use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::PublicInputs;
use miden_core::{
    Felt,
    field::QuadFelt,
    program::ExecutionClaim,
    proof::{HashFunction, MAX_STARK_PROOF_BYTES, VmProof},
};
use miden_serde_utils::deserialize_schema_exact;
use miden_stark::{
    PreprocessedValidationError, StarkConfig, VerifierInstance,
    air::Statement,
    config::{blake3_256_config, keccak_config, protocol_challenger},
    lmcs::Lmcs,
    proof::StarkProofData,
    security::ProofSecurityParameters,
    verifier::VerifierError,
};
use serde::de::DeserializeOwned;
use serde_wincode::{SerdeCompat, wincode};

use crate::{security, setup::config::eidos_config};

type PreprocessedCommitment<SC> = <<SC as StarkConfig<Felt, QuadFelt>>::Lmcs as Lmcs>::Commitment;

/// Rejects oversized VM STARK payloads before any cryptographic work.
pub fn preflight(proof: &VmProof) -> Result<(), VerificationError> {
    let size = proof.proof.bytes().len();
    if size > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES });
    }
    Ok(())
}

/// Verifies the VM STARK against `claim` and returns authenticated security parameters.
///
/// The proof binds the execution to `proof.precompile_root`, which commits to the deferred
/// computations requested during that execution. Those computations require separate verification.
/// Application verification coordinates those deferred checks and applies acceptance policy.
pub fn verify(
    claim: &ExecutionClaim,
    proof: &VmProof,
) -> Result<ProofSecurityParameters, VerificationError> {
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        proof.precompile_root,
    );
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();

    let stark = &proof.proof;
    let proof_bytes = stark.bytes();
    // The first byte selects a candidate preset. The shared header reader validates the
    // layout against that preset, and verification binds both to the transcript.
    let pcs_params = if stark.hash_fn() == HashFunction::Eidos
        && proof_bytes.first().is_some_and(|&tag| tag != 0)
    {
        config::zk_pcs_params()
    } else {
        config::pcs_params()
    };
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    match stark.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(pcs_params, config::grinding(), config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &public_values,
                &aux_inputs,
                proof_bytes,
                proof.precompile_root,
                config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(pcs_params, config::grinding(), config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &public_values,
                &aux_inputs,
                proof_bytes,
                proof.precompile_root,
                config::EIDOS_PREPROCESSED_COMMITMENT.into(),
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(pcs_params, config::grinding(), config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &public_values,
                &aux_inputs,
                proof_bytes,
                proof.precompile_root,
                config::KECCAK_PREPROCESSED_COMMITMENT.into(),
            )
        },
    }
}

/// Verifies a multi-AIR STARK proof and derives its security parameters from the configuration.
///
/// Pre-seeds the challenger with protocol parameters, AIR public values, and statement
/// `aux_inputs` (program hash, final deferred root, and kernel-procedure digests). Then
/// delegates to the lifted multi-AIR verifier.
fn verify_stark_proof<SC>(
    config: &SC,
    hash_fn: HashFunction,
    num_kernel_procedures: u32,
    public_values: &[Felt],
    aux_inputs: &[Felt],
    proof_bytes: &[u8],
    precompile_root: miden_core::Word,
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<ProofSecurityParameters, VerificationError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    PreprocessedCommitment<SC>: DeserializeOwned,
{
    if proof_bytes.len() > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge {
            size: proof_bytes.len(),
            max: MAX_STARK_PROOF_BYTES,
        });
    }

    let proof_encoding_config = wincode::config::Configuration::default()
        .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
    let proof = deserialize_schema_exact::<SerdeCompat<StarkProofData<Felt, QuadFelt, SC>>, _>(
        proof_bytes,
        proof_encoding_config,
    )?;

    if proof.is_blinded() && precompile_root != miden_core::deferred::TRUE_DIGEST {
        return Err(VerificationError::BlindedPrecompiles);
    }

    let challenger = protocol_challenger(config);

    // `air_inputs` are the public values read by the AIRs (stack i/o); `aux_inputs` are the
    // statement inputs read during observation/boundary correction. The lifted verifier absorbs
    // both into Fiat-Shamir internally, and derives the multi-AIR ordering deterministically
    // from the proof's per-AIR trace heights.
    let statement = Statement::<Felt, QuadFelt, _>::new(
        MidenMultiAir::new(),
        vec![(0, public_values.to_vec())],
        aux_inputs.to_vec(),
    )
    .map_err(|error| VerificationError::Verifier(VerifierError::from(error)))?;

    VerifierInstance::new(config, &statement, Some(preprocessed_commitment))?
        .verify(&proof, challenger)?;

    let mut parameters = security::proof_security_parameters(
        config.pcs(),
        config.grinding(),
        u32::from(proof.log_capacity()),
        num_kernel_procedures,
        config.lmcs().alignment(),
        hash_fn,
    );
    parameters.blinded = proof.is_blinded();
    Ok(parameters)
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("blinded VM proofs require an empty deferred precompile obligation")]
    BlindedPrecompiles,
    #[error("failed to deserialize proof: {0}")]
    Deserialization(#[from] wincode::error::ReadError),
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
}
