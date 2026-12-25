use alloc::{vec, vec::Vec};

use ::serde::Serialize;
use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::VmTrace;
use miden_core::{
    Felt,
    field::QuadFelt,
    proof::{HashFunction, VmProof},
};
use miden_stark::{
    Preprocessed, ProverError, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config, protocol_challenger},
    grinding::GrindingSchedule,
    lmcs::Lmcs,
    proof::StarkProofData,
};
use rand::CryptoRng;
use serde_wincode::{SerdeCompat, wincode};
use tracing::instrument;

use crate::setup::config::eidos_config;
#[cfg(feature = "std")]
use crate::setup::preprocessed::cached_preprocessed_setup;

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
pub enum ProvingError {
    #[error(transparent)]
    Prover(#[from] ProverError),
    #[error("failed to serialize VM STARK proof: {0}")]
    Serialization(#[from] wincode::error::WriteError),
}

/// Proves a completed VM trace using the selected commitment hash.
///
/// `hash_lde_blocks` hashes completed blocks during the final trace LDE when supported by the
/// commitment scheme. It changes scheduling while preserving commitments and proof bytes.
pub fn prove(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
) -> Result<VmProof, ProvingError> {
    prove_vm(trace, hash_fn, hash_lde_blocks, config::grinding(), None)
}

/// Proves a completed VM trace using fresh private randomness for masks and leaf salts.
///
/// Use a securely seeded RNG and never reuse randomness across proofs. In addition
/// to public inputs and trace heights, the verifier learns each AIR's normalized
/// LogUp sum at the sampled lookup challenges. These sums can reveal witness information.
///
/// # Panics
///
/// Building the auxiliary trace panics if an active lookup has a zero denominator.
/// Whether this occurs can depend on the witness.
pub fn prove_zk(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
    rng: &mut dyn CryptoRng,
) -> Result<VmProof, ProvingError> {
    prove_vm(trace, hash_fn, hash_lde_blocks, config::grinding(), Some(rng))
}

/// Proves a completed VM trace with Eidos commitments and a custom grinding schedule.
/// Pass an RNG to use the blinded layout.
#[cfg(feature = "testing")]
pub fn prove_with_grinding(
    trace: VmTrace,
    grinding: GrindingSchedule,
    rng: Option<&mut dyn CryptoRng>,
) -> Result<VmProof, ProvingError> {
    prove_vm(trace, HashFunction::Eidos, false, grinding, rng)
}

#[instrument(target = "miden::vm::prove", level = "trace", skip_all)]
fn prove_vm(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
    grinding: GrindingSchedule,
    rng: Option<&mut dyn CryptoRng>,
) -> Result<VmProof, ProvingError> {
    let trace_len_summary = trace.trace_len_summary();
    let params = if rng.is_some() {
        config::zk_pcs_params()
    } else {
        config::pcs_params()
    };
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
        crate::memory::prover_peak_bytes(&trace_len_summary.padded_heights(), &params)
    );

    let precompile_root = trace.precompile_root();
    let (public_values, aux_inputs) = trace.public_inputs().to_air_inputs();
    let (core_matrix, chiplets_matrix, eidos_compression_matrix, and8_matrix) =
        trace.into_air_matrices();

    // `air_inputs` are the public values read by the AIRs (stack i/o). `aux_inputs` are the
    // statement inputs read during observation/boundary correction.
    let statement = Statement::new(MidenMultiAir::new(), vec![(0, public_values)], aux_inputs)
        .map_err(ProverError::from)?;
    let witness = ProverStatement::new(
        statement,
        vec![core_matrix, chiplets_matrix, eidos_compression_matrix, and8_matrix],
    )
    .map_err(ProverError::from)?;

    let proof_bytes = match hash_fn {
        HashFunction::Blake3_256 => {
            let mut config = blake3_256_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, witness, rng)
        },
        HashFunction::Keccak => {
            let mut config = keccak_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, witness, rng)
        },
        HashFunction::Eidos => {
            let mut config = eidos_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, witness, rng)
        },
    }?;

    let proof = miden_core::proof::StarkProof::new(proof_bytes, hash_fn);
    Ok(VmProof { proof, precompile_root })
}

// STARK PROOF GENERATION
// ================================================================================================

/// Generates a multi-AIR STARK proof for the Miden trace set and public values.
///
/// Pre-seeds the challenger with the protocol parameters. The lifted multi-AIR prover
/// then absorbs the AIR public values and the statement `aux_inputs` (program hash, final
/// deferred root, and the concatenated kernel-procedure digests).
///
/// Both layouts reuse the unsalted public And8 setup. Only private commitments consume salts.
#[instrument(target = "miden::vm::prove", level = "trace", skip_all)]
fn prove_stark<SC>(
    config: &SC,
    witness: ProverStatement<Felt, QuadFelt, MidenMultiAir>,
    rng: Option<&mut dyn CryptoRng>,
) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    <SC::Lmcs as Lmcs>::Commitment: Serialize,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync,
{
    let challenger = protocol_challenger(config);

    #[cfg(feature = "std")]
    let setup = cached_preprocessed_setup(config);
    #[cfg(feature = "std")]
    let setup = setup.as_deref();
    #[cfg(not(feature = "std"))]
    let setup = Preprocessed::build(&MidenMultiAir::new(), config);
    #[cfg(not(feature = "std"))]
    let setup = setup.as_ref();

    let (output, _) = match rng {
        Some(rng) => miden_stark::prove_zk(config, witness, setup, challenger, rng),
        None => miden_stark::prove(config, witness, setup, challenger),
    }?;
    let bytes = <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<
        _,
    >>::serialize(&output.proof, wincode::config::Configuration::default())?;
    Ok(bytes)
}
