//! PVM STARK configuration.
//!
//! The Eidos factory supplies the PVM transcript domain. Generic factories and transcript
//! observation live in [`miden_stark::config`]; immutable PCS policy lives in
//! [`miden_air::precompiles::policy`].

use miden_core::{Felt, program::domain::STARK_TRANSCRIPT};
#[cfg(all(test, feature = "prover"))]
use miden_crypto::hash::eidos::MidenEidosChallenger;
#[cfg(all(test, feature = "prover"))]
use miden_stark::StarkConfig;
pub use miden_stark::{
    config::{EidosConfig, RelationDigest},
    grinding::GrindingSchedule,
    pcs::PcsParams,
};

/// Relation digest binding the canonical PVM ACE circuit into the Fiat-Shamir transcript.
///
/// The accepted value is pinned in [`miden_air::precompiles::protocol::PINS`].
pub(crate) const PRECOMPILE_RELATION_DIGEST: RelationDigest = {
    let [d0, d1, d2, d3] = miden_air::precompiles::PVM_RELATION_DIGEST;
    [
        Felt::new_unchecked(d0),
        Felt::new_unchecked(d1),
        Felt::new_unchecked(d2),
        Felt::new_unchecked(d3),
    ]
};

/// Default commitment hash for precompile proofs.
#[cfg(all(test, feature = "prover"))]
pub(crate) const DEFAULT_HASH_FUNCTION: miden_core::proof::HashFunction =
    miden_core::proof::HashFunction::Eidos;

/// Creates the Eidos configuration with the PVM transcript domain.
pub fn eidos_config(relation_digest: RelationDigest) -> EidosConfig {
    miden_stark::config::eidos_config(relation_digest, STARK_TRANSCRIPT)
}

// TEST CONFIG
// ================================================================================================

/// Creates a fresh challenger for the Eidos test configuration.
#[cfg(all(test, feature = "prover"))]
pub(crate) fn test_challenger() -> MidenEidosChallenger {
    eidos_config(PRECOMPILE_RELATION_DIGEST).challenger()
}
