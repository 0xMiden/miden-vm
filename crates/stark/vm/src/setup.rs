//! Concrete VM configuration and setup policy.

pub mod ace;
#[cfg(any(test, feature = "prover"))]
pub(crate) mod preprocessed;

pub mod config {
    use miden_core::program::domain::STARK_TRANSCRIPT;
    pub use miden_stark::{
        config::{EidosConfig, RelationDigest},
        grinding::GrindingSchedule,
        pcs::PcsParams,
    };

    /// Creates the Eidos configuration bound to the VM transcript domain.
    pub fn eidos_config(relation_digest: RelationDigest) -> EidosConfig {
        miden_stark::config::eidos_config(relation_digest, STARK_TRANSCRIPT)
    }
}
