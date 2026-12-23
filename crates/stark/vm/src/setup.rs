//! Concrete VM configuration and setup policy.

pub mod ace;
#[cfg(any(test, feature = "prover"))]
pub(crate) mod preprocessed;

pub mod config {
    use miden_core::program::domain::STARK_TRANSCRIPT;
    use miden_stark::proof::ProofLayout;
    pub use miden_stark::{
        config::{EidosConfig, RelationDigest},
        grinding::GrindingSchedule,
        pcs::PcsParams,
    };

    /// Native verification and recursive advice replay the same PCS preset.
    pub(crate) fn pcs_params_for_layout(layout: ProofLayout) -> PcsParams {
        use miden_air::vm::config;

        match layout {
            ProofLayout::Ordinary => config::pcs_params(),
            ProofLayout::Blinded => config::zk_pcs_params(),
        }
    }

    /// Creates the Eidos configuration bound to the VM transcript domain.
    pub fn eidos_config(
        params: PcsParams,
        grinding: GrindingSchedule,
        relation_digest: RelationDigest,
    ) -> EidosConfig {
        miden_stark::config::eidos_config(params, grinding, relation_digest, STARK_TRANSCRIPT)
    }
}
