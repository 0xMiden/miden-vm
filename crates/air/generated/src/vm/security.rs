//! Generated security geometry and constants for the production Miden VM relation.
//!
//! The AIR shape entering the security calculation is stored in [`AIR_SHAPE`], allowing the MASM
//! estimator to use it without evaluating the AIRs symbolically. Runtime security reporting lives
//! in the VM STARK backend. Independent comparison checks use
//! `miden_air_definitions::compiler::vm::derive_air_shape`.

use miden_air_definitions::shared::geometry::DEEP_CHALLENGES;
use miden_core::proof::HashFunction;
/// Types describing the generated AIR and lookup shapes.
pub use miden_stark::security::{AirShape, LookupShape};
use miden_stark::security::{
    CHALLENGE_FIELD_BITS, EIDOS_CHALLENGE_SAMPLE_BITS, InstanceShape, fixed,
};

use crate::vm::config;

/// Column alignment of the commitment scheme, in base field elements.
///
/// The commitment sponge absorbs whole rates, so a committed matrix is padded up to a multiple of
/// the rate.
pub const COMMITMENT_ALIGNMENT: usize = config::SPONGE_RATE;

/// Shape of the Miden VM multi-AIR statement used by the security estimator.
///
/// This is stored rather than derived during verification. `air_shape_matches_symbolic` checks it
/// against the shape obtained by symbolically evaluating the AIRs.
pub const AIR_SHAPE: AirShape = include!(concat!(env!("OUT_DIR"), "/air_shape.rs"));

/// Lookup shape generated from the authored AIR metadata.
pub const LOOKUP_SHAPE: LookupShape = match AIR_SHAPE.lookup {
    Some(shape) => shape,
    None => panic!("canonical AIR has lookup arguments"),
};

/// Raw `(preprocessed, main, auxiliary)` widths of each AIR, compiled from the AIR definitions.
pub const RAW_WIDTHS: &[(usize, usize, usize)] =
    &include!(concat!(env!("OUT_DIR"), "/raw_widths.rs"));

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
pub const BITS_PER_QUERY: u64 = fixed::bits_per_query(config::LOG_BLOWUP as u32);

/// Collision resistance of the canonical Eidos commitment hash, in whole bits.
///
/// Eidos exposes a 252-bit packed digest, so birthday collisions cost 126 bits.
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();

/// Upper bound on every reported level, in fixed point.
pub const SECURITY_CAP: u64 = deployed_instance(0).cap();

/// Q16 loss for the lookup round's error coefficient.
pub(crate) const LOOKUP_COEFFICIENT: u64 = fixed::log_loss(
    (LOOKUP_SHAPE.max_message_width as u64 + 2) * LOOKUP_SHAPE.fractions_per_row as u64,
);

/// Q16 loss for the constraint-composition round's error coefficient.
pub(crate) const COMPOSITION_COEFFICIENT: u64 =
    fixed::log_loss(AIR_SHAPE.num_composed_constraints as u64);

/// Q16 upper bound on the log2 of the height-independent OOD coefficient.
///
/// For two opening points, trace height `H`, maximum constraint degree `d` and `c`
/// quotient chunks, the OOD degree bound is
/// `max(d * (H + 1) + H - 1, (c + 1) * H + 1)`.
/// Here `d >= 2` and `c <= d`, so the first term dominates. For `H >= d - 1` it is
/// at most `(d + 2) * H`. This leaves the factor `d + 2` after accounting for height.
pub const OOD_COEFFICIENT: u64 =
    fixed::log_loss(AIR_SHAPE.max_constraint_degree as u64 + AIR_SHAPE.max_combo as u64);

/// Q16 upper bound on `log2((W - 1) + (P - 1))` for `W` columns opened at `P` points.
pub(crate) const DEEP_COEFFICIENT: u64 = fixed::log_loss(match AIR_SHAPE.num_deep_terms {
    Some(terms) => (terms - DEEP_CHALLENGES) as u64,
    None => panic!("canonical AIR has DEEP terms"),
});

/// Q16 upper bound on `log2(r - 1)` for an arity-`r` fold.
pub const FOLDING_COEFFICIENT: u64 = fixed::log_loss((1 << config::LOG_FOLDING_ARITY) - 1);

/// Grinding applied before the out-of-domain point is sampled.
///
/// The deployed preset does not grind before the OOD point, and the recursive verifier accepts only
/// zero difficulty there.
pub const OOD_POW_BITS: u32 = 0;

/// Lookup grinding applied before the lookup challenges are sampled.
///
/// The deployed preset does not grind before the auxiliary challenges, which include the lookup
/// challenges, and the recursive verifier accepts only zero difficulty there.
pub const LOOKUP_POW_BITS: u32 = 0;

/// The Eidos challenge-support bound less the lookup round's coefficient, in fixed point.
pub const LOOKUP_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - LOOKUP_COEFFICIENT;

/// The Eidos challenge-support bound less the constraint-composition round's coefficient, in
/// fixed point.
pub const COMPOSITION_TERM: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - COMPOSITION_COEFFICIENT;

/// The Eidos challenge-support bound less the out-of-domain round's coefficient, in fixed
/// point.
pub const OOD_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - OOD_COEFFICIENT;

/// The Eidos challenge-support bound less the DEEP round's coefficient, in fixed point.
pub const DEEP_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS - DEEP_COEFFICIENT;

/// At parent trace height `H`, the fold scores at least `FOLDING_BASE - log2(H)`
/// bits before grinding, with both terms in Q16. For blowup factor `b`, the bound
/// follows from `b * H + 1 <= (b + 1) * H`. Its whole-bit floor suffices to show
/// that the fold cannot score below lookup.
pub const FOLDING_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS
    - FOLDING_COEFFICIENT
    - fixed::log_loss((1 << config::LOG_BLOWUP) + 1);

/// The instance shape of a deployed Miden VM proof at the given maximum AIR log height.
const fn deployed_instance(log_max_height: u32) -> InstanceShape {
    InstanceShape {
        log_max_height,
        field_bits: CHALLENGE_FIELD_BITS,
        collision_resistance: COLLISION_RESISTANCE,
    }
}

/// `log2(e)`, rounded up, in fixed point. Matches the common MASM estimator's `LOG2_E_FP`.
pub const LOG2_E: u64 = fixed::LOG2_E;

/// Number of lookup fractions `emit_core_boundary` emits unconditionally: the block-hash seed and
/// the two log-deferred-root terminals.
pub const CORE_BOUNDARY_LOOKUP_TERMS: u32 = 3;

/// Number of lookup fractions contributed by the fixed boundary messages.
pub const FIXED_LOOKUP_ERROR_TERMS: u32 = CORE_BOUNDARY_LOOKUP_TERMS;
