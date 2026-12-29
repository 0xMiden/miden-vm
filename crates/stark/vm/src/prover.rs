use alloc::{vec, vec::Vec};

use ::serde::Serialize;
use miden_air::vm::{MIDEN_AIR_COUNT, MidenMultiAir, config};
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
    pcs::PcsParams,
    proof::{HeaderError, ProofLayout, StarkParameters, StarkProofData, encode_proof_parameters},
};
use rand::CryptoRng;
use serde_wincode::{SerdeCompat, wincode};
use tracing::instrument;

use crate::{
    memory::{self, ProvingBudget},
    setup::{config::eidos_config, preprocessed},
};

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
pub enum ProvingError {
    #[error(transparent)]
    Parameters(#[from] HeaderError),
    #[error(transparent)]
    Prover(#[from] ProverError),
    #[error("failed to serialize VM STARK proof: {0}")]
    Serialization(#[from] wincode::error::WriteError),
    #[cfg(feature = "testing")]
    #[error("VM prover memory estimate overflow")]
    MemoryEstimateOverflow,
    #[cfg(feature = "testing")]
    #[error("estimated VM prover memory of {bytes} bytes exceeds the limit of {limit} bytes")]
    MemoryBudgetExceeded { bytes: u64, limit: u64 },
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
    VmProver::new(config::default_parameters(ProofLayout::Ordinary), None).prove(
        trace,
        hash_fn,
        hash_lde_blocks,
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
    hash_lde_blocks: bool,
    rng: &mut dyn CryptoRng,
) -> Result<VmProof, ProvingError> {
    VmProver::new(config::default_parameters(ProofLayout::Blinded), Some(rng)).prove(
        trace,
        hash_fn,
        hash_lde_blocks,
    )
}

/// Proves one VM trace with the same parameters used to budget its construction.
pub struct VmProver<'a> {
    pcs: PcsParams,
    grinding: GrindingSchedule,
    rng: Option<&'a mut dyn CryptoRng>,
}

impl<'a> VmProver<'a> {
    /// Configures the VM proof and its trace budget.
    /// A fresh, securely seeded RNG selects the blinded layout described in [`prove_zk`].
    pub fn new(parameters: StarkParameters, rng: Option<&'a mut dyn CryptoRng>) -> Self {
        let layout = if rng.is_some() {
            ProofLayout::Blinded
        } else {
            ProofLayout::Ordinary
        };
        let (pcs, grinding) = parameters.resolve(layout);
        Self { pcs, grinding, rng }
    }

    /// Returns the budget to use when building the trace.
    pub fn trace_budget(&self, limit_bytes: u64) -> ProvingBudget<MIDEN_AIR_COUNT> {
        memory::budget_for_pcs(limit_bytes, &self.pcs)
    }

    /// Proves the completed trace with the configured parameters.
    ///
    /// For blinded proofs the privacy limitations and panic conditions of [`prove_zk`] apply.
    pub fn prove(
        self,
        trace: VmTrace,
        hash_fn: HashFunction,
        hash_lde_blocks: bool,
    ) -> Result<VmProof, ProvingError> {
        prove_vm(trace, hash_fn, hash_lde_blocks, self.pcs, self.grinding, self.rng)
    }
}

/// Proves a completed VM trace with Eidos commitments and the supplied PCS parameters and
/// grinding schedule. Supply a fresh, securely seeded RNG for blinded proofs and `None` for
/// ordinary proofs.
///
/// # Errors
///
/// Returns an error if the estimated peak memory at `params` exceeds
/// [the default VM budget](crate::memory::DEFAULT_MAX_PROVER_MEMORY_BYTES), the estimate
/// overflows, the parameters cannot be encoded in the proof header, or proving fails.
#[cfg(feature = "testing")]
pub fn prove_with_parameters(
    trace: VmTrace,
    params: PcsParams,
    grinding: GrindingSchedule,
    rng: Option<&mut dyn CryptoRng>,
) -> Result<VmProof, ProvingError> {
    check_proving_budget(&trace.trace_len_summary().padded_heights(), params)?;
    prove_vm(trace, HashFunction::Eidos, false, params, grinding, rng)
}

#[cfg(feature = "testing")]
fn check_proving_budget(
    heights: &[usize; MIDEN_AIR_COUNT],
    params: PcsParams,
) -> Result<(), ProvingError> {
    use crate::memory::{DEFAULT_MAX_PROVER_MEMORY_BYTES, prover_peak_bytes};

    let bytes = prover_peak_bytes(heights, &params).ok_or(ProvingError::MemoryEstimateOverflow)?;
    if bytes > DEFAULT_MAX_PROVER_MEMORY_BYTES {
        return Err(ProvingError::MemoryBudgetExceeded {
            bytes,
            limit: DEFAULT_MAX_PROVER_MEMORY_BYTES,
        });
    }
    Ok(())
}

#[instrument(target = "miden::vm::prove", level = "trace", skip_all)]
fn prove_vm(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
    params: PcsParams,
    grinding: GrindingSchedule,
    rng: Option<&mut dyn CryptoRng>,
) -> Result<VmProof, ProvingError> {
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
        memory::prover_peak_bytes(&trace_len_summary.padded_heights(), &params)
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

    let body = miden_core::proof::StarkProof::new(proof_bytes, hash_fn);
    let proof = encode_proof_parameters(body, &params, &grinding)?;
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
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    let challenger = protocol_challenger(config);

    witness.check_lde_domain(config.pcs().log_blowup()).map_err(ProverError::from)?;
    let preprocessed = preprocessed::setup(config).map_err(ProverError::from)?;
    let setup = Some(&*preprocessed);

    let (output, _) = match rng {
        Some(rng) => miden_stark::prove_zk(config, witness, setup, challenger, rng),
        None => miden_stark::prove(config, witness, setup, challenger),
    }?;
    let bytes = <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<
        _,
    >>::serialize(&output.proof, wincode::config::Configuration::default())?;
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

    #[cfg(feature = "testing")]
    #[test]
    fn proving_budget_uses_the_selected_blowup() {
        let params = |log_blowup| PcsParams::new(log_blowup, 2, 7, 27).unwrap();
        // The same padded traces fit at blowup 8 but exceed 64 GiB at blowup 64.
        let heights = [1 << 18, 1 << 17, 1 << 19, 1 << 16];
        check_proving_budget(&heights, params(3)).unwrap();
        let error = check_proving_budget(&heights, params(6)).unwrap_err();
        assert!(matches!(error, ProvingError::MemoryBudgetExceeded { .. }));
        let error = check_proving_budget(&heights, params(u64::BITS as u8)).unwrap_err();
        assert!(matches!(error, ProvingError::MemoryEstimateOverflow));
    }

    #[test]
    fn trace_lde_order_is_checked_before_the_setup() {
        // Both LDEs exceed the limit. Their different heights identify which check ran first.
        let bound = Felt::TWO_ADICITY.min((usize::BITS - 1) as usize);
        let log_core_height = LOG_AND8_LOOKUP_TRACE_HEIGHT + 1;
        let log_blowup = bound as u8 + 1 - LOG_AND8_LOOKUP_TRACE_HEIGHT;
        let preset = config::pcs_params();
        let params = PcsParams::new(
            log_blowup,
            preset.log_folding_arity(),
            preset.log_final_degree(),
            preset.num_queries(),
        )
        .expect("valid PCS parameters");
        let config = eidos_config(params, config::grinding(), config::RELATION_DIGEST);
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
        let error = prove_stark(&config, witness, None)
            .expect_err("the LDE of the core trace exceeds the field's two-adicity");

        let expected = DomainError::LdeOrderTooLarge { log_lde_order: bound + 2, bound };
        assert!(matches!(error, ProvingError::Prover(ProverError::Domain(err)) if err == expected));
    }
}
