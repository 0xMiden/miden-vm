//! Test-side snapshot of the recursive verifier's accepted security-parameter envelope.
//!
//! Behavioral boundary tests pin these values to the MASM validators. Estimator tests consume the
//! same constants, so changing the verifier envelope requires one explicit review of both sides.

use miden_stark::security::ProofSecurityParameters;

/// The layout occupies the byte above the maximum log height in the stack descriptor.
pub(crate) fn packed_height(height: u64, layout: u64) -> u64 {
    height + (layout << 8)
}

/// Expected stack order for verified proofs and synthetic estimator inputs. The arithmetic
/// sweep includes query counts below the recursive verifier's minimum.
pub(crate) fn raw_estimator_inputs(parameters: &ProofSecurityParameters) -> [u64; 12] {
    let protocol = &parameters.protocol_params;
    let air = &parameters.air_shape;
    let lookup = air.lookup.unwrap();
    let layout = if protocol.mode.is_blinded() { 2 } else { 0 };
    [
        protocol.lookup_pow_bits.into(),
        air.num_composed_constraints.into(),
        air.max_constraint_degree.into(),
        air.num_deep_terms.unwrap().into(),
        lookup.max_message_width.into(),
        parameters.num_lookup_boundary_terms.into(),
        lookup.fractions_per_row.into(),
        packed_height(parameters.instance_shape.log_max_height.into(), layout),
        protocol.num_queries.into(),
        protocol.query_pow_bits.into(),
        protocol.deep_pow_bits.into(),
        protocol.folding_grinding.uniform_bits().unwrap() as u64,
    ]
}

pub(crate) const NUM_QUERIES_MIN: u64 = 7;
pub(crate) const NUM_QUERIES_MAX: u64 = 150;
pub(crate) const POW_BITS_MAX: u64 = 31;

// Every MVM AIR has this lower bound, so it is also the smallest possible maximum height.
pub(crate) const MVM_LOG_HEIGHT_MIN: u64 = 6;
// The fixed BytePairLut AIR makes this the smallest possible PVM maximum height.
pub(crate) const PVM_LOG_HEIGHT_MIN: u64 = 16;
// Ordinary VM and PVM proofs allow log heights up to 29. Blinded VM proofs stop at 28.
pub(crate) const LOG_HEIGHT_MAX: u64 = 29;
