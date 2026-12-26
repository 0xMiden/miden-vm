//! Canonical STARK parameters and protocol version of the precompile relation.

use miden_stark::{ProofMode, ProtocolParams, grinding::FoldingGrinding};
pub use miden_stark::{grinding::GrindingSchedule, pcs::PcsParams};
pub const LOG_BLOWUP: u8 = 3;
pub const LOG_FOLDING_ARITY: u8 = 2;
/// Protocol version included in the PVM relation digest.
///
/// The circuit digest binds the generated circuit, but not external multi-AIR assertions such as
/// `ChipletMultiAir::eval_external`. Changes to those semantics require a protocol-version bump.
/// The Miden VM and PVM use distinct protocol versions.
pub const PROTOCOL_ID: u64 = 4;

/// The default protocol for the precompile relation.
pub const fn default_params() -> ProtocolParams {
    ProtocolParams {
        log_blowup: LOG_BLOWUP,
        log_folding_arity: LOG_FOLDING_ARITY,
        log_final_degree: 7,
        num_queries: 27,
        mode: ProofMode::Clear,
        grinding: GrindingSchedule {
            deep: 12,
            folding: FoldingGrinding::uniform(4),
            query: 17,
            ..GrindingSchedule::NONE
        },
    }
}

/// Checked PCS geometry for the default precompile protocol.
pub fn precompile_pcs_params() -> PcsParams {
    default_params()
        .validate::<miden_core::Felt>()
        .expect("valid precompile preset")
}

/// Default precompile grinding schedule.
pub const fn precompile_grinding() -> GrindingSchedule {
    default_params().grinding
}

#[cfg(test)]
mod tests {
    /// A reusable preset must admit full FRI folds at every trace height, so no proof height
    /// fails validation in production.
    #[test]
    fn pcs_preset_supports_every_trace_height() {
        assert!(super::precompile_pcs_params().supports_every_trace_height());
    }
}
