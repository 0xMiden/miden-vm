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
use miden_stark::{
    PreprocessedValidationError, StarkConfig, VerifierInstance, VerifierLimits,
    air::Statement,
    config::{blake3_256_config, keccak_config},
    lmcs::Lmcs,
    proof::{ProofDecodingError, ProofHeader},
    security::ProofSecurityParameters,
    verifier::VerifierError,
};
use serde::de::DeserializeOwned;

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
    preflight(proof)?;
    let header = ProofHeader::read(proof.proof.bytes())?;
    let preset = if header.params().mode.is_blinded() {
        config::zk_params()
    } else {
        config::default_params()
    };
    verify_header(claim, proof, header, &VerifierLimits::Exact(preset))
}

/// Verify under explicit resource limits. The caller must check the returned security level.
pub fn verify_with_limits(
    claim: &ExecutionClaim,
    proof: &VmProof,
    limits: &VerifierLimits,
) -> Result<ProofSecurityParameters, VerificationError> {
    preflight(proof)?;
    verify_header(claim, proof, ProofHeader::read(proof.proof.bytes())?, limits)
}

fn verify_header(
    claim: &ExecutionClaim,
    proof: &VmProof,
    header: ProofHeader<'_>,
    limits: &VerifierLimits,
) -> Result<ProofSecurityParameters, VerificationError> {
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        proof.precompile_root,
    );
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();

    let stark = &proof.proof;
    let params = *header.params();
    let pcs_params = limits.check::<Felt>(&params).map_err(VerifierError::from)?;
    if (stark.hash_fn() != HashFunction::Eidos
        && (params.log_blowup != config::LOG_BLOWUP || matches!(limits, VerifierLimits::Recursive)))
        || (matches!(limits, VerifierLimits::Recursive)
            && params.mode.is_blinded()
            && proof.precompile_root != miden_core::deferred::TRUE_DIGEST)
    {
        return Err(VerificationError::UnsupportedProtocol);
    }

    // `air_inputs` are the public values read by the AIRs (stack i/o). `aux_inputs` are the
    // statement inputs read during observation/boundary correction. The lifted verifier absorbs
    // both into Fiat-Shamir internally, and derives the multi-AIR ordering deterministically
    // from the proof's per-AIR trace heights, AIR degrees and PCS parameters.
    let statement = Statement::new(MidenMultiAir::new(), vec![(0, public_values)], aux_inputs)
        .map_err(VerifierError::from)?;
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    match stark.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(pcs_params, params.grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                header,
                limits,
                config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(pcs_params, params.grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                header,
                limits,
                config::eidos_preprocessed_commitment(params.log_blowup)
                    .ok_or(VerificationError::UnsupportedProtocol)?
                    .into(),
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(pcs_params, params.grinding, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                stark.hash_fn(),
                num_kernel_procedures,
                &statement,
                header,
                limits,
                config::KECCAK_PREPROCESSED_COMMITMENT.into(),
            )
        },
    }
}

/// Verifies the VM STARK and derives its security parameters from the authenticated encoded
/// height, blinding mode, and configuration used to verify it.
///
/// The STARK binds the protocol parameters and trusted setup root, then
/// absorbs the AIR public values and statement `aux_inputs` (program hash, final deferred
/// root, and kernel-procedure digests).
fn verify_stark_proof<SC>(
    config: &SC,
    hash_fn: HashFunction,
    num_kernel_procedures: u32,
    statement: &Statement<Felt, QuadFelt, MidenMultiAir>,
    header: ProofHeader<'_>,
    limits: &VerifierLimits,
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<ProofSecurityParameters, VerificationError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    PreprocessedCommitment<SC>: DeserializeOwned,
{
    let proof = header.decode(limits, statement.airs().len())?;
    let (_, verified) = VerifierInstance::new(config, statement, Some(preprocessed_commitment))?
        .with_limits(*limits)
        .verify(&proof)?;

    Ok(security::proof_security_parameters(
        &verified,
        num_kernel_procedures,
        config.lmcs().alignment(),
        hash_fn,
    ))
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("unsupported VM STARK protocol or preprocessing commitment")]
    UnsupportedProtocol,
    #[error("failed to deserialize proof: {0}")]
    Deserialization(#[from] ProofDecodingError),
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
}
