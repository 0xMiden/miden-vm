//! Synthetic VM descriptors and native reports for recursive-verifier tests.
use miden_air::vm::{
    config,
    security::{AIR_SHAPE, COMMITMENT_ALIGNMENT, FIXED_LOOKUP_ERROR_TERMS},
};
use miden_core::proof::HashFunction;
use miden_stark::security::{
    CHALLENGE_FIELD_BITS, InstanceShape, ProofSecurityParameters, ProtocolParams, SecurityReport,
    protocol_params,
};

/// Computes the native level for a synthetic MVM descriptor using Eidos, zero auxiliary,
/// composition, and OOD difficulties, and one difficulty for all FRI folds. Tests compare this
/// result with the MASM estimator on such descriptors; [`super::proof_security_parameters`]
/// covers other grinding schedules.
pub fn conjectured_security_level(
    num_queries: u32,
    query_pow_bits: u32,
    deep_pow_bits: u32,
    folding_pow_bits: u8,
    log_max_height: u32,
    num_kernel_procedures: u32,
) -> u32 {
    let protocol = ProtocolParams {
        num_queries,
        query_pow_bits,
        deep_pow_bits,
        folding_grinding: miden_stark::grinding::FoldingGrinding::uniform(folding_pow_bits),
        ..protocol_params(&config::pcs_params(), &config::grinding())
    };
    super::mvm_security_parameters_from_protocol(
        protocol,
        log_max_height,
        num_kernel_procedures,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
    .conjectured_security_level()
}

/// Computes the native conjectured report for a synthetic descriptor with the fixed VM AIR shape.
///
/// `hash_fn` selects the collision bound and sampling support. The DEEP count keeps the Eidos
/// alignment. Use [`super::proof_security_parameters`] to vary the commitment alignment.
pub fn security_report(
    params: &ProtocolParams,
    log_max_height: u32,
    hash_fn: HashFunction,
    num_kernel_procedures: u32,
) -> SecurityReport {
    fixed_air_parameters(params, log_max_height, hash_fn, num_kernel_procedures)
        .conjectured_security_report()
}

pub(super) fn fixed_air_parameters(
    params: &ProtocolParams,
    log_max_height: u32,
    hash_fn: HashFunction,
    num_kernel_procedures: u32,
) -> ProofSecurityParameters {
    let instance = InstanceShape {
        log_max_height,
        field_bits: CHALLENGE_FIELD_BITS,
        collision_resistance: hash_fn.collision_resistance(),
    };
    ProofSecurityParameters {
        protocol_params: *params,
        instance_shape: instance,
        hash_fn,
        air_shape: AIR_SHAPE,
        num_ood_points: super::NUM_OOD_POINTS,
        num_lookup_boundary_terms: FIXED_LOOKUP_ERROR_TERMS + num_kernel_procedures,
    }
}
