//! Independent Eidos security references and MASM comparison constants.
use miden_core::proof::HashFunction;
#[cfg(test)]
use miden_stark::security::EIDOS_CHALLENGE_SAMPLE_BITS;
use miden_stark::security::{
    CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, InstanceShape, LOG2_E, LookupShape, ProtocolParams,
    SecurityReport, SecurityTerm, security_report_with_hash,
};
use p3_security::budget::report::LOOKUP_LABEL;
#[cfg(test)]
use p3_security::fixed;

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

/// Q16 upper bound on the log2 of the lookup round's error coefficient.
#[cfg(test)]
pub(crate) const LOOKUP_COEFFICIENT: u64 = fixed::ceil_log2(
    (LOOKUP_SHAPE.max_message_width as u64 + 2) * LOOKUP_SHAPE.fractions_per_row as u64,
);

/// Q16 upper bound on the log2 of the constraint-composition round's error coefficient.
#[cfg(test)]
pub(crate) const COMPOSITION_COEFFICIENT: u64 =
    fixed::ceil_log2(AIR_SHAPE.num_composed_constraints as u64);

/// Q16 upper bound on the log2 of the out-of-domain round's error coefficient.
///
/// The round's error size is `max(d * (H + combo - 1) + (H - 1), (c + 1) * H + combo - 1)` for a
/// trace height `H`, maximum constraint degree `d`, out-of-domain point count `combo`, and
/// quotient chunk count `c <= d`. At `combo = 2` that is at most `(d + 1) * H + (d - 1)`, which
/// `(d + 2) * H` bounds for every trace height at or above `d - 1`. Dividing out `H` leaves this
/// height-independent coefficient, so `OOD_BASE - log_max_height` stays a lower bound on the
/// round.
#[cfg(test)]
pub(crate) const OOD_COEFFICIENT: u64 =
    fixed::ceil_log2(AIR_SHAPE.max_constraint_degree as u64 + AIR_SHAPE.max_combo as u64);

/// Q16 upper bound on the log2 of the DEEP round's error coefficient.
#[cfg(test)]
pub(crate) const DEEP_COEFFICIENT: u64 = fixed::ceil_log2(match AIR_SHAPE.num_deep_terms {
    Some(n) => n as u64,
    None => 0,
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

/// Upper bound on `log2(1 + boundary / (fractions_per_row · 2^log_max_height))`, in fixed point,
/// via `log2(1 + x) <= x · log2(e)`.
///
/// The generic lookup bound counts `fractions_per_row * 2^log_max_height` terms. The PVM boundary
/// also adds one lookup fraction for every fixed `UintVal` and `EcGroup` message, for a total
/// of [`super::FIXED_LOOKUP_ERROR_TERMS`] additional terms per proof. These terms are not
/// included in the production AIR shape's per-row count, so their contribution is accounted for
/// separately. Both divisions round up, which keeps the correction conservative.
fn fixed_boundary_correction(log_max_height: u32) -> u64 {
    let numerator = u64::from(super::FIXED_LOOKUP_ERROR_TERMS) * LOG2_E;
    numerator
        .div_ceil(LOOKUP_SHAPE.fractions_per_row as u64)
        .div_ceil(1u64 << log_max_height)
}

/// Applies the contribution from the fixed `UintVal` and `EcGroup` boundary messages to the lookup
/// term.
fn apply_fixed_boundary_correction(report: SecurityReport, log_max_height: u32) -> SecurityReport {
    let correction = fixed_boundary_correction(log_max_height);
    let terms = (*report.terms()).map(|term| {
        if term.label == LOOKUP_LABEL {
            SecurityTerm::new(term.label, term.bits.saturating_sub(correction))
        } else {
            term
        }
    });
    SecurityReport::new(terms)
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
    let instance = deployed_instance(log_max_height);
    let report = security_report_with_hash(params, &instance, &AIR_SHAPE, HashFunction::Eidos);
    apply_fixed_boundary_correction(report, log_max_height)
}
