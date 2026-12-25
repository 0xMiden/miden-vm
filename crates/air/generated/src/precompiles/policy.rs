//! Canonical STARK parameters and protocol version of the precompile relation.

use miden_stark::grinding::FoldingGrinding;
pub use miden_stark::{grinding::GrindingSchedule, pcs::PcsParams};
pub const LOG_BLOWUP: u8 = 3;
pub const LOG_FOLDING_ARITY: u8 = 2;
/// Protocol version included in the PVM relation digest.
///
/// The circuit digest binds the generated circuit, but not external multi-AIR assertions such as
/// `ChipletMultiAir::eval_external`. Changes to those semantics require a protocol-version bump.
/// The Miden VM and PVM use distinct protocol versions.
pub const PROTOCOL_ID: u64 = 4;
pub fn precompile_pcs_params() -> PcsParams {
    PcsParams::new(
        LOG_BLOWUP, // must be >= log_quotient_degree
        LOG_FOLDING_ARITY,
        7,  // log_final_degree
        27, // num_queries
    )
    .expect("invalid precompile PCS parameters")
}

/// Canonical grinding schedule of the precompile relation.
///
/// It grinds only before the PCS challenges, with one difficulty for every FRI fold.
pub fn precompile_grinding() -> GrindingSchedule {
    GrindingSchedule {
        deep: 12,
        folding: FoldingGrinding::uniform(4),
        query: 17,
        ..GrindingSchedule::NONE
    }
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
