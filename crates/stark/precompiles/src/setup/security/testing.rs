//! Native Eidos reports and MASM comparison constants.
use miden_air::precompiles::policy::{LOG_BLOWUP, LOG_FOLDING_ARITY};
#[cfg(test)]
use miden_air_definitions::shared::geometry::DEEP_CHALLENGES;
use miden_core::proof::HashFunction;
use miden_stark::security::{
    CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, EIDOS_CHALLENGE_SAMPLE_BITS, InstanceShape,
    LookupShape, ProofSecurityParameters, ProtocolParams, SecurityReport, fixed,
};

use super::AIR_SHAPE;

/// Lookup shape generated from the authored AIR metadata.
pub const LOOKUP_SHAPE: LookupShape = match AIR_SHAPE.lookup {
    Some(shape) => shape,
    None => panic!("canonical AIR has lookup arguments"),
};

// SECURITY MODEL CONSTANTS
// ================================================================================================
//
// The MASM recursive estimator consumes the raw AIR shape. Tests in
// `crates/lib/core/tests/stark/security.rs` compare it with the native calculation over the ranges
// accepted by the recursive verifiers. `derived_security_constants_match_snapshot` checks the
// native constants independently.

/// Fractional bits in the fixed-point representation shared with the MASM estimator.
pub const FIXED_POINT_FRACTIONAL_BITS: u32 = fixed::FRACTIONAL_BITS;

/// Fixed-point representation of one, shared with the MASM estimator.
pub const FIXED_POINT_ONE: u64 = fixed::ONE;

/// Conjectured security contributed per FRI query, in fixed point.
pub const BITS_PER_QUERY: u64 = fixed::bits_per_query(LOG_BLOWUP as u32);

/// Upper bound on every reported level, in fixed point.
pub const SECURITY_CAP: u64 = deployed_instance(0).cap();

/// Q16 loss for the lookup round's error coefficient.
#[cfg(test)]
pub(crate) const LOOKUP_COEFFICIENT: u64 = fixed::log_loss(
    (LOOKUP_SHAPE.max_message_width as u64 + 2) * LOOKUP_SHAPE.fractions_per_row as u64,
);

/// Q16 loss for the constraint-composition round's error coefficient.
#[cfg(test)]
pub(crate) const COMPOSITION_COEFFICIENT: u64 =
    fixed::log_loss(AIR_SHAPE.num_composed_constraints as u64);

/// Q16 upper bound on the log2 of the height-independent OOD coefficient.
///
/// For two opening points, trace height `H`, maximum constraint degree `d` and `c`
/// quotient chunks, the OOD degree bound is
/// `max(d * (H + 1) + H - 1, (c + 1) * H + 1)`.
/// Here `d >= 2` and `c <= d`, so the first term dominates. For `H >= d - 1` it is
/// at most `(d + 2) * H`. This leaves the factor `d + 2` after accounting for height.
#[cfg(test)]
pub(crate) const OOD_COEFFICIENT: u64 =
    fixed::log_loss(AIR_SHAPE.max_constraint_degree as u64 + AIR_SHAPE.max_combo as u64);

/// Q16 upper bound on `log2((W - 1) + (P - 1))` for `W` columns opened at `P` points.
#[cfg(test)]
pub(crate) const DEEP_COEFFICIENT: u64 = fixed::log_loss(match AIR_SHAPE.num_deep_terms {
    Some(terms) => (terms - DEEP_CHALLENGES) as u64,
    None => panic!("canonical AIR has DEEP terms"),
});

/// Q16 upper bound on `log2(r - 1)` for an arity-`r` fold.
pub(crate) const FOLDING_COEFFICIENT: u64 = fixed::log_loss((1 << LOG_FOLDING_ARITY) - 1);

/// Lookup grinding applied before the lookup challenges are sampled.
///
/// The deployed preset does not grind before the auxiliary challenges, which include the lookup
/// challenges, and the recursive verifier accepts only zero difficulty there.
pub const LOOKUP_POW_BITS: u32 = 0;

/// The Eidos challenge-support bound less the lookup round's coefficient, in fixed point.
#[cfg(test)]
pub(crate) const LOOKUP_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - LOOKUP_COEFFICIENT;

/// The Eidos challenge-support bound less the constraint-composition round's coefficient, in
/// fixed point.
#[cfg(test)]
pub(crate) const COMPOSITION_TERM: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - COMPOSITION_COEFFICIENT;

/// The Eidos challenge-support bound less the out-of-domain round's coefficient, in fixed
/// point.
#[cfg(test)]
pub(crate) const OOD_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - OOD_COEFFICIENT;

/// The Eidos challenge-support bound less the DEEP round's coefficient, in fixed point.
#[cfg(test)]
pub(crate) const DEEP_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - DEEP_COEFFICIENT;

/// At parent trace height `H`, the fold scores at least `FOLDING_BASE - log2(H)`
/// bits before grinding, with both terms in Q16. For blowup factor `b`, the bound
/// follows from `b * H + 1 <= (b + 1) * H`. Its whole-bit floor suffices to show
/// that the fold cannot score below lookup.
pub const FOLDING_BASE: u64 =
    EIDOS_CHALLENGE_SAMPLE_BITS - FOLDING_COEFFICIENT - fixed::log_loss((1 << LOG_BLOWUP) + 1);

/// `log2(e)`, rounded up, in Q16 fixed point.
pub const LOG2_E: u64 = fixed::LOG2_E;

/// The instance shape of a deployed PVM proof at the given maximum AIR log height.
const fn deployed_instance(log_max_height: u32) -> InstanceShape {
    InstanceShape {
        log_max_height,
        field_bits: CHALLENGE_FIELD_BITS,
        collision_resistance: COLLISION_RESISTANCE,
    }
}

/// Computes an Eidos chiplet-stack proof's conjectured security level, per protocol round.
///
/// `log_max_height` is the largest chiplet trace height bound by the proof transcript. The lookup
/// term includes the additional fractions added by the fixed `UintVal` and `EcGroup`
/// boundary messages.
///
/// The recursive verifier admits only 7..=150 queries, 0..=31 query/DEEP/folding grinding bits,
/// fixed zero lookup grinding, and a maximum log trace height in `16..=29`. This native function
/// also accepts configurations outside that domain; such inputs are not part of the recursive
/// estimator's contract.
pub fn security_report(params: &ProtocolParams, log_max_height: u32) -> SecurityReport {
    fixed_air_parameters(params, log_max_height).conjectured_security_report()
}

pub(super) fn fixed_air_parameters(
    params: &ProtocolParams,
    log_max_height: u32,
) -> ProofSecurityParameters {
    ProofSecurityParameters {
        protocol_params: *params,
        instance_shape: deployed_instance(log_max_height),
        hash_fn: HashFunction::Eidos,
        air_shape: AIR_SHAPE,
        num_ood_points: super::NUM_OOD_POINTS,
        num_lookup_boundary_terms: super::FIXED_LOOKUP_ERROR_TERMS,
    }
}
