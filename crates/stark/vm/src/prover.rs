use alloc::{string::ToString, vec, vec::Vec};

use ::serde::Serialize;
use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::VmTrace;
use miden_core::{
    Felt,
    field::QuadFelt,
    proof::{HashFunction, VmProof},
    utils::RowMajorMatrix,
};
use miden_stark::{
    Preprocessed, ProverInstance, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config, protocol_challenger},
    grinding::GrindingSchedule,
    lmcs::Lmcs,
    pcs::PcsParams,
    proof::{StarkOutput, StarkProofData},
};
use serde_wincode::{SerdeCompat, wincode};
use tracing::instrument;

use crate::setup::{config::eidos_config, preprocessed};

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ProvingError(pub(crate) alloc::string::String);

/// Proves a completed VM trace with the selected commitment hash and the deployed PCS parameters
/// and grinding schedule.
///
/// `hash_lde_blocks` hashes completed blocks during the final trace LDE when supported by the
/// commitment scheme. It changes scheduling while preserving commitments and proof bytes.
#[tracing::instrument(target = "miden::vm::prove", level = "trace", name = "prove_vm", skip_all)]
pub fn prove(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
) -> Result<VmProof, ProvingError> {
    prove_trace(trace, hash_fn, hash_lde_blocks, config::pcs_params(), config::grinding())
}

/// Proves a completed VM trace with Eidos commitments and the supplied PCS parameters and
/// grinding schedule.
///
/// # Errors
///
/// Returns an error if the estimated peak memory at `params` exceeds
/// [the default VM budget](crate::memory::DEFAULT_MAX_PROVER_MEMORY_BYTES), the estimate
/// overflows, or proving fails.
#[cfg(feature = "testing")]
pub fn prove_with_parameters(
    trace: VmTrace,
    params: PcsParams,
    grinding: GrindingSchedule,
) -> Result<VmProof, ProvingError> {
    check_proving_budget(&trace.trace_len_summary().padded_heights(), params)?;
    prove_trace(trace, HashFunction::Eidos, false, params, grinding)
}

#[cfg(feature = "testing")]
fn check_proving_budget(
    heights: &[usize; miden_air::vm::MIDEN_AIR_COUNT],
    params: PcsParams,
) -> Result<(), ProvingError> {
    use crate::memory::{DEFAULT_MAX_PROVER_MEMORY_BYTES, prover_peak_bytes};

    let bytes = prover_peak_bytes(heights, &params)
        .ok_or_else(|| ProvingError("VM prover memory estimate overflow".into()))?;
    if bytes > DEFAULT_MAX_PROVER_MEMORY_BYTES {
        return Err(ProvingError(alloc::format!(
            "estimated VM prover memory of {bytes} bytes exceeds the limit of \
             {DEFAULT_MAX_PROVER_MEMORY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn prove_trace(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
    params: PcsParams,
    grinding: GrindingSchedule,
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
        crate::memory::prover_peak_bytes(&trace_len_summary.padded_heights(), &params)
    );

    let precompile_root = trace.precompile_root();
    let (public_values, aux_inputs) = trace.public_inputs().to_air_inputs();
    let (core_matrix, chiplets_matrix, eidos_compression_matrix, and8_matrix) =
        trace.into_air_matrices();

    let proof_bytes = match hash_fn {
        HashFunction::Blake3_256 => {
            let mut config = blake3_256_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(
                &config,
                core_matrix,
                chiplets_matrix,
                eidos_compression_matrix,
                and8_matrix,
                &public_values,
                &aux_inputs,
            )
        },
        HashFunction::Keccak => {
            let mut config = keccak_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(
                &config,
                core_matrix,
                chiplets_matrix,
                eidos_compression_matrix,
                and8_matrix,
                &public_values,
                &aux_inputs,
            )
        },
        HashFunction::Eidos => {
            let mut config = eidos_config(params, grinding, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(
                &config,
                core_matrix,
                chiplets_matrix,
                eidos_compression_matrix,
                and8_matrix,
                &public_values,
                &aux_inputs,
            )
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
pub(crate) fn prove_stark<SC>(
    config: &SC,
    core_trace: RowMajorMatrix<Felt>,
    chiplets_trace: RowMajorMatrix<Felt>,
    eidos_compression_trace: RowMajorMatrix<Felt>,
    and8_trace: RowMajorMatrix<Felt>,
    public_values: &[Felt],
    aux_inputs: &[Felt],
) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    <SC::Lmcs as Lmcs>::Commitment: Serialize,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    let challenger = protocol_challenger(config);

    // `air_inputs` are the public values read by the AIRs (stack i/o); `aux_inputs` are the
    // statement inputs read during observation/boundary correction.
    let statement = Statement::new(
        MidenMultiAir::new(),
        vec![(0, public_values.to_vec())],
        aux_inputs.to_vec(),
    )
    .map_err(|e| ProvingError(e.to_string()))?;
    let prover_statement = ProverStatement::new(
        statement,
        vec![core_trace, chiplets_trace, eidos_compression_trace, and8_trace],
    )
    .map_err(|e| ProvingError(e.to_string()))?;

    prover_statement
        .check_lde_domain(config.pcs().log_blowup())
        .map_err(|e| ProvingError(e.to_string()))?;
    let preprocessed = preprocessed::setup(prover_statement.statement(), config)
        .map_err(|e| ProvingError(e.to_string()))?;

    let (output, _statement): (StarkOutput<Felt, QuadFelt, SC>, _) =
        ProverInstance::new(config, prover_statement, Some(&preprocessed))
            .map_err(|e| ProvingError(e.to_string()))?
            .prove(challenger)
            .map_err(|e| ProvingError(e.to_string()))?;

    let proof_encoding_config = wincode::config::Configuration::default();
    let proof_bytes =
        <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<_>>::serialize(
            &output.proof,
            proof_encoding_config,
        )
        .map_err(|e| ProvingError(e.to_string()))?;
    Ok(proof_bytes)
}

#[cfg(test)]
mod tests {
    use miden_air::vm::{AIRS, NUM_PUBLIC_VALUES};
    use miden_air_definitions::vm::trace::{
        MIN_TRACE_LEN, and8_lookup::LOG_AND8_LOOKUP_TRACE_HEIGHT,
    };
    use miden_core::field::TwoAdicField;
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
        assert!(error.to_string().contains("exceeds the limit"), "{error}");
        let error = check_proving_budget(&heights, params(u64::BITS as u8)).unwrap_err();
        assert!(error.to_string().contains("overflow"), "{error}");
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

        let error = prove_stark(
            &config,
            zeros(0, 1 << log_core_height),
            zeros(1, MIN_TRACE_LEN),
            zeros(2, MIN_TRACE_LEN),
            zeros(3, 1 << LOG_AND8_LOOKUP_TRACE_HEIGHT),
            &[Felt::ZERO; NUM_PUBLIC_VALUES],
            &[],
        )
        .expect_err("the LDE of the core trace exceeds the field's two-adicity");

        let expected = DomainError::LdeOrderTooLarge { log_lde_order: bound + 2, bound };
        assert_eq!(error.to_string(), expected.to_string());
    }
}
