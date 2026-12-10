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
    config::{blake3_256_config, keccak_config, observe_protocol_params},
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
    preflight(proof)?;
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        proof.precompile_root,
    );
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();

    let stark = &proof.proof;
    let proof_bytes = stark.bytes();
    // The tag only selects a candidate preset. Verification binds the layout, capacity and
    // protocol parameters to the transcript before we return any security information.
    let pcs_params = match proof_bytes.first() {
        Some(0) => config::pcs_params(),
        Some(2) => config::zk_pcs_params(),
        _ => return Err(VerificationError::InvalidLayout),
    };

    // `air_inputs` are the public values read by the AIRs (stack i/o). `aux_inputs` are the
    // statement inputs read during observation/boundary correction. The lifted verifier absorbs
    // both into Fiat-Shamir internally, and derives the multi-AIR ordering deterministically
    // from the proof's per-AIR trace heights, AIR degrees and PCS parameters.
    let statement = Statement::new(MidenMultiAir::new(), vec![(0, public_values)], aux_inputs)
        .map_err(VerifierError::from)?;
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    match stark.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &statement,
                proof_bytes,
                config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &statement,
                proof_bytes,
                config::EIDOS_PREPROCESSED_COMMITMENT.into(),
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &statement,
                proof_bytes,
                config::KECCAK_PREPROCESSED_COMMITMENT.into(),
            )
        },
    }
    .map(|(log_capacity, alignment, blinded)| {
        let mut params = security::proof_security_parameters(
            &pcs_params,
            log_capacity,
            num_kernel_procedures,
            alignment,
            stark.hash_fn(),
        );
        params.blinded = blinded;
        params
    })
}

/// Verifies a multi-AIR STARK proof for the Miden VM statement, returning the authenticated
/// log₂ encoded height, the LMCS's column alignment and the blinding mode for grading.
///
/// Pre-seeds the challenger with protocol parameters. The lifted multi-AIR verifier then
/// absorbs the AIR public values and statement `aux_inputs` (program hash, final deferred
/// root, and kernel-procedure digests).
fn verify_stark_proof<SC>(
    config: &SC,
    statement: &Statement<Felt, QuadFelt, MidenMultiAir>,
    proof_bytes: &[u8],
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<(u32, usize, bool), VerificationError>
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

    let mut challenger = config.challenger();
    observe_protocol_params(config.pcs(), &mut challenger);

    VerifierInstance::new(config, statement, Some(preprocessed_commitment))?
        .verify(&proof, challenger)?;

    Ok((u32::from(proof.log_capacity()), config.lmcs().alignment(), proof.is_blinded()))
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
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
