//! Canonical STARK parameters and protocol version of the precompile relation.

pub use miden_stark::{grinding::GrindingSchedule, pcs::PcsParams, proof::LOG_FOLDING_ARITY};
use miden_stark::{
    grinding::{FoldingGrinding, PcsGrinding},
    proof::{ProofLayout, StarkParameters},
};

pub const LOG_BLOWUP: u8 = 3;

/// Protocol version included in the PVM relation digest.
///
/// The circuit digest binds the generated circuit, but not external multi-AIR assertions such as
/// `ChipletMultiAir::eval_external`. Changes to those semantics require a protocol-version bump.
/// The Miden VM and PVM use distinct protocol versions.
pub const PROTOCOL_ID: u64 = 4;

/// Default STARK parameters for a precompile batch.
pub fn default_parameters() -> StarkParameters {
    StarkParameters::new(LOG_BLOWUP, 27, precompile_grinding())
        .expect("valid default precompile parameters")
}

/// Default PCS parameters for the precompile relation.
pub fn precompile_pcs_params() -> PcsParams {
    default_parameters().resolve(ProofLayout::Ordinary).0
}

/// Canonical grinding schedule of the precompile relation.
///
/// It grinds only before the PCS challenges, with one difficulty for every FRI fold.
pub fn precompile_grinding() -> GrindingSchedule {
    let pcs = PcsGrinding::new(
        12, // deep_pow_bits
        FoldingGrinding::uniform(4),
        17, // query_pow_bits
    )
    .expect("invalid precompile grinding schedule");
    GrindingSchedule::from_pcs(pcs)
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
