use alloc::{string::ToString, vec, vec::Vec};

use ::serde::Serialize;
use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::VmTrace;
use miden_core::{
    Felt,
    field::QuadFelt,
    proof::{HashFunction, VmProof},
};
use miden_stark::{
    Preprocessed, ProvingConfig, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config, observe_protocol_params},
    lmcs::Lmcs,
    proof::{StarkOutput, StarkProofData},
};
use serde_wincode::{SerdeCompat, wincode};
use tracing::instrument;

use crate::setup::config::eidos_config;
#[cfg(feature = "std")]
use crate::setup::preprocessed::cached_preprocessed_setup;

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
pub enum ProvingError {
    #[error("blinded VM proofs require Eidos")]
    UnsupportedBlindingHash,
    #[error("blinded VM proofs require an empty deferred precompile obligation")]
    BlindedPrecompiles,
    #[error(transparent)]
    Instance(#[from] miden_stark::air::InstanceError),
    #[error(transparent)]
    Setup(#[from] miden_stark::DomainError),
    #[error(transparent)]
    Stark(#[from] miden_stark::ProverError),
    #[error("failed to serialize VM STARK proof: {0}")]
    Serialization(alloc::string::String),
}

/// Proves a completed VM trace using the selected commitment hash.
///
/// `hash_lde_blocks` hashes completed blocks during the final trace LDE when supported by the
/// commitment scheme. It changes scheduling while preserving commitments and proof bytes.
#[tracing::instrument(target = "miden::vm::prove", level = "trace", name = "prove_vm", skip_all)]
pub fn prove(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
) -> Result<VmProof, ProvingError> {
    prove_vm(trace, hash_fn, hash_lde_blocks, None)
}

/// Proves a completed VM trace with the native Eidos blinded layout.
pub fn prove_zk(trace: VmTrace, rng: &mut dyn rand::CryptoRng) -> Result<VmProof, ProvingError> {
    prove_vm(trace, HashFunction::Eidos, false, Some(rng))
}

fn prove_vm(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
    rng: Option<&mut dyn rand::CryptoRng>,
) -> Result<VmProof, ProvingError> {
    let precompile_root = trace.precompile_root();
    if rng.is_some() && precompile_root != miden_core::deferred::TRUE_DIGEST {
        return Err(ProvingError::BlindedPrecompiles);
    }
    let trace_len_summary = trace.trace_len_summary();
    let params = config::pcs_params();
    tracing::event!(
        target: "miden::vm::prove",
        tracing::Level::TRACE,
        "Generated execution traces: core={}, chiplets={}, eidos_compression={}, and8={}, padded={}, \
             estimated_prover_memory_bytes={:?}",
        trace_len_summary.core_rows(),
        trace_len_summary.chiplets_rows(),
        trace_len_summary.eidos_compression_rows(),
        trace_len_summary.byte_pair_lookup_rows(),
        trace_len_summary.padded_trace_len(),
        crate::memory::budget_for(u64::MAX, hash_fn, rng.is_some()).prover_peak_bytes(&trace_len_summary.padded_heights())
    );

    let (public_values, aux_inputs) = trace.public_inputs().to_air_inputs();
    let (core, chiplets, eidos_compression, and8) = trace.into_air_matrices();
    let statement = Statement::new(
        MidenMultiAir::new(),
        vec![(0, public_values.to_vec())],
        aux_inputs.to_vec(),
    )?;
    let witness = ProverStatement::new(statement, vec![core, chiplets, eidos_compression, and8])?;

    let proof_bytes = match hash_fn {
        HashFunction::Blake3_256 => {
            let mut config = blake3_256_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, &config, witness)
        },
        HashFunction::Keccak => {
            let mut config = keccak_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, &config, witness)
        },
        HashFunction::Eidos => {
            let mut config = eidos_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            match rng {
                Some(rng) => {
                    let log_h = crate::setup::config::log_h(&params);
                    prove_stark(&config, config.with_zk(log_h, rng), witness)
                },
                None => prove_stark(&config, &config, witness),
            }
        },
    }?;

    let proof = miden_core::proof::StarkProof::new(proof_bytes, hash_fn);
    Ok(VmProof { proof, precompile_root })
}

// STARK PROOF GENERATION
// ================================================================================================

/// Generates a multi-AIR STARK proof for the Miden trace set and public values.
///
/// Pre-seeds the challenger with the protocol parameters, the AIR public values, and the
/// statement `aux_inputs` (program hash, final deferred root, and the concatenated kernel-procedure
/// digests). Then delegates to the lifted multi-AIR prover.
#[instrument(target = "miden::vm::prove", level = "trace", name = "prove_stark", skip_all)]
fn prove_stark<'a, SC>(
    config: &'a SC,
    proving_config: impl ProvingConfig<'a, Felt, SC>,
    prover_statement: ProverStatement<Felt, QuadFelt, MidenMultiAir>,
) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    <SC::Lmcs as Lmcs>::Commitment: Serialize,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync,
{
    let mut challenger = config.challenger();
    observe_protocol_params(config.pcs(), &mut challenger);

    #[cfg(feature = "std")]
    let preprocessed_arc = cached_preprocessed_setup(prover_statement.statement(), config)?;
    #[cfg(feature = "std")]
    let preprocessed = preprocessed_arc.as_deref();
    #[cfg(not(feature = "std"))]
    let preprocessed_owned = Preprocessed::build(prover_statement.statement().airs(), config)?;
    #[cfg(not(feature = "std"))]
    let preprocessed = preprocessed_owned.as_ref();

    let (output, _statement): (StarkOutput<Felt, QuadFelt, SC>, _) =
        miden_stark::prove(proving_config, prover_statement, preprocessed, challenger)?;

    let proof_encoding_config = wincode::config::Configuration::default();
    let proof_bytes =
        <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<_>>::serialize(
            &output.proof,
            proof_encoding_config,
        )
        .map_err(|e| ProvingError::Serialization(e.to_string()))?;
    Ok(proof_bytes)
}
