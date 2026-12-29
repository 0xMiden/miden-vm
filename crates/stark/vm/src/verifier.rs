//! Native verification of a VM STARK against an explicit execution claim.
use alloc::vec;

use miden_air::vm::{MIDEN_AIR_COUNT, MidenMultiAir, config};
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
    proof::{HeaderError, ProofHeader, StarkProofData},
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

/// Checks whether the header declares the default parameters for its layout.
/// Only successful verification authenticates the declaration.
pub fn uses_default_parameters(proof: &VmProof) -> Result<bool, VerificationError> {
    let header = read_header(proof)?;
    Ok(header.parameters == config::default_parameters(header.layout))
}

/// Verifies a VM STARK with the default parameters for its layout against `claim`.
///
/// The proof binds the execution to `proof.precompile_root`, which commits to the deferred
/// computations requested during that execution. Those computations require separate verification.
/// Application verification coordinates those deferred checks and applies acceptance policy.
pub fn verify(
    claim: &ExecutionClaim,
    proof: &VmProof,
) -> Result<ProofSecurityParameters, VerificationError> {
    if !uses_default_parameters(proof)? {
        return Err(HeaderError::Unsupported.into());
    }
    verify_with_parameters(claim, proof)
}

/// Verifies a VM STARK using the parameters in its header.
///
/// The caller must check the returned security parameters and discharge any deferred
/// precompile obligation described in [`verify`].
pub fn verify_with_parameters(
    claim: &ExecutionClaim,
    proof: &VmProof,
) -> Result<ProofSecurityParameters, VerificationError> {
    let header = read_header(proof)?;
    let stark = &proof.proof;
    let (pcs_params, grinding) = header.parameters.resolve(header.layout);
    let proof_bytes = header.body;

    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        proof.precompile_root,
    );
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();

    // `air_inputs` are the public values read by the AIRs (stack i/o). `aux_inputs` are the
    // statement inputs read during observation/boundary correction. The lifted verifier absorbs
    // both into Fiat-Shamir internally, and derives the multi-AIR ordering deterministically
    // from the proof's per-AIR trace heights, AIR degrees and PCS parameters.
    let statement = Statement::new(MidenMultiAir::new(), vec![(0, public_values)], aux_inputs)
        .map_err(VerifierError::from)?;
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    match stark.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(pcs_params, grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                proof_bytes,
                config::blake3_preprocessed_commitment(pcs_params.log_blowup())
                    .ok_or(HeaderError::Unsupported)?
                    .into(),
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(pcs_params, grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                proof_bytes,
                config::eidos_preprocessed_commitment(pcs_params.log_blowup())
                    .ok_or(HeaderError::Unsupported)?
                    .into(),
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(pcs_params, grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                proof_bytes,
                config::keccak_preprocessed_commitment(pcs_params.log_blowup())
                    .ok_or(HeaderError::Unsupported)?
                    .into(),
            )
        },
    }
}

fn read_header(proof: &VmProof) -> Result<ProofHeader<'_>, VerificationError> {
    preflight(proof)?;
    let stark = &proof.proof;
    ProofHeader::read(stark, MIDEN_AIR_COUNT).map_err(|err| match err {
        HeaderError::InvalidLayout => VerificationError::InvalidLayout,
        HeaderError::TrailingBytes => wincode::error::ReadError::TrailingBytes.into(),
        err => VerificationError::Parameters(err),
    })
}

/// Verifies the VM STARK and derives its security parameters from the authenticated
/// trace capacity, blinding mode and verifier configuration.
///
/// Pre-seeds the challenger with protocol parameters. The lifted multi-AIR verifier then
/// absorbs the AIR public values and statement `aux_inputs` (program hash, final deferred
/// root, and kernel-procedure digests).
fn verify_stark_proof<SC>(
    config: &SC,
    hash_fn: HashFunction,
    num_kernel_procedures: u32,
    statement: &Statement<Felt, QuadFelt, MidenMultiAir>,
    proof_bytes: &[u8],
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<ProofSecurityParameters, VerificationError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    PreprocessedCommitment<SC>: DeserializeOwned,
{
    let proof_encoding_config = wincode::config::Configuration::default()
        .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
    let proof = deserialize_schema_exact::<SerdeCompat<StarkProofData<Felt, QuadFelt, SC>>, _>(
        proof_bytes,
        proof_encoding_config,
    )?;

    let challenger = protocol_challenger(config);

    let (_, log_capacity) =
        VerifierInstance::new(config, statement, Some(preprocessed_commitment))?
            .verify_with_log_capacity(&proof, challenger)?;

    Ok(security::proof_security_parameters(
        config.pcs(),
        config.grinding(),
        u32::from(log_capacity),
        num_kernel_procedures,
        config.lmcs().alignment(),
        hash_fn,
    ))
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error(transparent)]
    Parameters(#[from] HeaderError),
    #[error("missing or unsupported VM STARK proof layout")]
    InvalidLayout,
    #[error("failed to deserialize proof: {0}")]
    Deserialization(#[from] wincode::error::ReadError),
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
}
