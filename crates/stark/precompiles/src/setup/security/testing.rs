//! Native Eidos reports and MASM comparison constants.
#[cfg(test)]
use miden_air_definitions::shared::geometry::DEEP_CHALLENGES;
use miden_core::proof::HashFunction;
use miden_stark::security::{
    CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, InstanceShape, LookupShape,
    ProofSecurityParameters, ProtocolParams, SecurityReport,
};
#[cfg(test)]
use miden_stark::security::{EIDOS_CHALLENGE_SAMPLE_BITS, fixed};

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
// native constants independently. Constants that do not depend on the relation, such as the
// fixed-point format, the security cap, the FRI query rate and the folding base, are in
// `miden_stark::security`.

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

/// Lookup grinding applied before the lookup challenges are sampled.
///
/// The deployed preset does not grind before the auxiliary challenges, which include the lookup
/// challenges.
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
/// `params` can carry grinding before every challenge and an explicit fold schedule, as the
/// recursive verifier accepts. The verifier admits log blowups 3..=6, 7..=150 queries,
/// difficulties of at most 31 bits, explicit schedules that cover every fold, and at log blowup
/// `b` a maximum log trace height from 16 through `32 - b`.
/// This native function also accepts values outside that domain, which are not part of the MASM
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
