use alloc::{vec, vec::Vec};

use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::VmTrace;
use miden_core::{
    Felt,
    field::QuadFelt,
    proof::{HashFunction, VmProof},
};
use miden_stark::{
    Preprocessed, ProtocolParams, ProverError, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config},
    lmcs::Lmcs,
    pcs::PcsParams,
};
use rand::CryptoRng;
use serde_wincode::wincode;
use tracing::instrument;

use crate::setup::{config::eidos_config, preprocessed};

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
pub enum ProvingError {
    #[error(transparent)]
    Prover(#[from] ProverError),
    #[error("failed to serialize VM STARK proof: {0}")]
    Serialization(#[from] wincode::error::WriteError),
    #[error(transparent)]
    Parameters(#[from] miden_stark::pcs::PcsParamsError),
    #[error("unsupported VM STARK hash and blowup combination")]
    UnsupportedSetup,
    #[error("proof mode does not match the selected proving method")]
    ModeMismatch,
    #[error("VM prover memory estimate overflow")]
    MemoryEstimateOverflow,
}

/// How to commit the VM traces. Scheduling remains local to the prover.
pub enum ProvingStrategy<'a> {
    /// Commit ordinary traces after the LDE completes.
    Eager,
    /// Hash completed blocks during the final ordinary LDE when supported by the backend.
    HashLdeBlocks,
    /// Blind the traces with fresh private randomness for masks and leaf salts.
    Blinded(&'a mut dyn CryptoRng),
}

impl ProvingStrategy<'_> {
    /// Select the commitment schedule for an ordinary proof.
    pub const fn ordinary(hash_lde_blocks: bool) -> Self {
        if hash_lde_blocks {
            Self::HashLdeBlocks
        } else {
            Self::Eager
        }
    }

    /// Whether this strategy requires a blinded protocol and trace budget.
    pub const fn is_blinded(&self) -> bool {
        matches!(self, Self::Blinded(_))
    }
}

/// Proves a completed VM trace with the selected commitment hash and the deployed PCS parameters
/// and grinding schedule.
///
/// `hash_lde_blocks` hashes completed blocks during the final trace LDE when supported by the
/// commitment scheme. It changes scheduling while preserving commitments and proof bytes.
pub fn prove(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
) -> Result<VmProof, ProvingError> {
    prove_with_parameters(
        trace,
        hash_fn,
        &config::default_params(),
        ProvingStrategy::ordinary(hash_lde_blocks),
    )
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
    rng: &mut dyn CryptoRng,
) -> Result<VmProof, ProvingError> {
    prove_with_parameters(trace, hash_fn, &config::zk_params(), ProvingStrategy::Blinded(rng))
}

/// Check protocol geometry and the availability of trusted setup before building traces.
pub fn validate_params(
    protocol: &ProtocolParams,
    hash: HashFunction,
) -> Result<PcsParams, ProvingError> {
    let pcs = protocol.validate::<Felt>()?;
    if config::eidos_preprocessed_commitment(protocol.log_blowup).is_none()
        || (hash != HashFunction::Eidos && protocol.log_blowup != config::LOG_BLOWUP)
    {
        return Err(ProvingError::UnsupportedSetup);
    }
    Ok(pcs)
}

/// Prove a completed trace with explicit protocol choices. The caller admits the trace
/// against its memory budget. The selected strategy must agree with the protocol mode.
#[instrument(target = "miden::vm::prove", level = "trace", skip_all)]
pub fn prove_with_parameters(
    trace: VmTrace,
    hash_fn: HashFunction,
    protocol: &ProtocolParams,
    strategy: ProvingStrategy<'_>,
) -> Result<VmProof, ProvingError> {
    let params = validate_params(protocol, hash_fn)?;
    if protocol.mode.is_blinded() != strategy.is_blinded() {
        return Err(ProvingError::ModeMismatch);
    }
    let trace_len_summary = trace.trace_len_summary();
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
            let config = blake3_256_config(config::RELATION_DIGEST);
            prove_stark(&config, protocol, witness, strategy)
        },
        HashFunction::Keccak => {
            let config = keccak_config(config::RELATION_DIGEST);
            prove_stark(&config, protocol, witness, strategy)
        },
        HashFunction::Eidos => {
            let config = eidos_config(config::RELATION_DIGEST);
            prove_stark(&config, protocol, witness, strategy)
        },
    }?;

    let proof = miden_core::proof::StarkProof::new(proof_bytes, hash_fn);
    Ok(VmProof { proof, precompile_root })
}

// STARK PROOF GENERATION
// ================================================================================================

/// Generates a multi-AIR STARK proof for the Miden trace set and public values.
///
/// The STARK binds the protocol parameters and trusted setup root, then absorbs the AIR public
/// values and the statement `aux_inputs` (program hash, final deferred root, and the concatenated
/// kernel-procedure digests).
///
/// Both layouts reuse the unsalted public And8 setup. Only private commitments consume salts.
#[instrument(target = "miden::vm::prove", level = "trace", skip_all)]
fn prove_stark<SC>(
    config: &SC,
    protocol: &ProtocolParams,
    witness: ProverStatement<Felt, QuadFelt, MidenMultiAir>,
    strategy: ProvingStrategy<'_>,
) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    <SC::Lmcs as Lmcs>::Commitment: miden_stark::proof::WireCommitment,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    witness.check_lde_domain(protocol.log_blowup).map_err(ProverError::from)?;
    let preprocessed =
        preprocessed::setup(config, protocol.log_blowup).map_err(ProverError::from)?;
    let setup = Some(&*preprocessed);

    let (output, _) = match strategy {
        ProvingStrategy::Eager => miden_stark::prove(config, protocol, witness, setup),
        ProvingStrategy::HashLdeBlocks => {
            miden_stark::prover::prove_with_block_hashing(config, protocol, witness, setup)
        },
        ProvingStrategy::Blinded(rng) => {
            miden_stark::prove_zk(config, protocol, witness, setup, rng)
        },
    }?;
    let bytes = output.proof.to_bytes()?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use miden_air::vm::{AIRS, NUM_PUBLIC_VALUES};
    use miden_air_definitions::vm::trace::{
        MIN_TRACE_LEN, and8_lookup::LOG_AND8_LOOKUP_TRACE_HEIGHT,
    };
    use miden_core::{field::TwoAdicField, utils::RowMajorMatrix};
    use miden_stark::{DomainError, air::BaseAir};

    use super::*;

    #[test]
    fn trace_lde_order_is_checked_before_the_setup() {
        // Both LDEs exceed the limit. Their different heights identify which check ran first.
        let bound = Felt::TWO_ADICITY.min((usize::BITS - 1) as usize);
        let log_core_height = LOG_AND8_LOOKUP_TRACE_HEIGHT + 1;
        let log_blowup = bound as u8 + 1 - LOG_AND8_LOOKUP_TRACE_HEIGHT;
        let params = ProtocolParams { log_blowup, ..config::default_params() };
        let config = eidos_config(config::RELATION_DIGEST);
        let zeros = |air: usize, height: usize| {
            let width = BaseAir::<Felt>::width(&AIRS[air]);
            RowMajorMatrix::new(vec![Felt::ZERO; width * height], width)
        };

        let statement = Statement::new(
            MidenMultiAir::new(),
            vec![(0, vec![Felt::ZERO; NUM_PUBLIC_VALUES])],
            vec![],
        )
        .unwrap();
        let witness = ProverStatement::new(
            statement,
            vec![
                zeros(0, 1 << log_core_height),
                zeros(1, MIN_TRACE_LEN),
                zeros(2, MIN_TRACE_LEN),
                zeros(3, 1 << LOG_AND8_LOOKUP_TRACE_HEIGHT),
            ],
        )
        .unwrap();
        let error = prove_stark(&config, &params, witness, ProvingStrategy::Eager)
            .expect_err("the LDE of the core trace exceeds the field's two-adicity");

        let expected = DomainError::LdeOrderTooLarge { log_lde_order: bound + 2, bound };
        assert!(matches!(error, ProvingError::Prover(ProverError::Domain(err)) if err == expected));
    }
}
