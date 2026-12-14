//! Test-side snapshot of the recursive verifier's accepted security-parameter envelope.
//!
//! Behavioral boundary tests pin these values to the MASM validators. Estimator tests consume the
//! same constants, so changing the verifier envelope requires one explicit review of both sides.

use miden_core::{Felt, Word, chiplets::hasher, program::domain::SECURITY_DESCRIPTOR};

/// Commits the v1 descriptor in canonical memory order independently of the MASM encoder.
pub(crate) fn descriptor_commitment(fields: [u64; 12], layout: u64) -> Word {
    let mut preimage = [Felt::ZERO; 13];
    preimage[..12].copy_from_slice(&fields.map(Felt::new_unchecked));
    preimage[12] = Felt::new_unchecked(layout);
    hasher::hash_elements_in_domain(&preimage, SECURITY_DESCRIPTOR)
}

pub(crate) const NUM_QUERIES_MIN: u64 = 7;
pub(crate) const NUM_QUERIES_MAX: u64 = 150;
pub(crate) const POW_BITS_MAX: u64 = 31;

// Every MVM AIR has this lower bound, so it is also the smallest possible maximum height.
pub(crate) const MVM_LOG_HEIGHT_MIN: u64 = 6;
// The fixed BytePairLut AIR makes this the smallest possible PVM maximum height.
pub(crate) const PVM_LOG_HEIGHT_MIN: u64 = 16;
// Common inclusive upper bound for every AIR and for the descriptor's maximum height.
pub(crate) const LOG_HEIGHT_MAX: u64 = 29;
