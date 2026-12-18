//! Test-side snapshot of the recursive verifier's accepted security-parameter envelope.
//!
//! Behavioral boundary tests pin these values to the MASM validators. Estimator tests consume the
//! same constants, so changing the verifier envelope requires one explicit review of both sides.

use miden_core::{Felt, Word, chiplets::hasher, program::domain::SECURITY_DESCRIPTOR};

/// Builds a raw v2 descriptor for estimator fixtures, including values outside the range
/// accepted by the native verifier. Both recursive verifiers currently use uniform grinding.
pub(crate) fn descriptor_entry(fields: [u64; 12], layout: u64) -> (Word, Vec<Felt>) {
    let mut record = [0; 32];
    record[..4].copy_from_slice(&fields[8..]);
    record[4..8].copy_from_slice(&[3, 7, 4, 0]);
    record[8] = fields[0]; // auxiliary (lookup) grinding
    if layout == 2 {
        record[12] = 16; // extra coefficients at the 128-coefficient cap, after the empty schedule
        record[13] = 4; // salt elements per private leaf
    }
    record[24..31].copy_from_slice(&fields[1..8]);
    record[31] = layout;
    let preimage = record.map(Felt::new_unchecked);
    (
        hasher::hash_elements_in_domain(&preimage, SECURITY_DESCRIPTOR),
        preimage.to_vec(),
    )
}

/// Runs the same digest and advice-map interface a verifier caller uses.
pub(crate) fn estimator_test(
    source: &str,
    fields: [u64; 12],
    layout: u64,
    caller: &[u64],
) -> miden_utils_testing::Test {
    let (digest, preimage) = descriptor_entry(fields, layout);
    let mut inputs = <[u64; 4]>::from(digest).to_vec();
    inputs.extend_from_slice(caller);
    let mut test = build_test!(source, &inputs);
    test.advice_inputs = test.advice_inputs.with_map([(digest, preimage)]);
    test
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
