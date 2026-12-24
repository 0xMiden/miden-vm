//! Q16 arithmetic for the conjectured estimator and the AIR constants used by MASM.
//!
//! The order of truncation is part of the verifier's acceptance policy. The analytic
//! proven estimator uses separate upper and lower bounds at higher precision.

use super::{CHALLENGE_FIELD_BITS, arithmetic};

/// Fractional bits in a security score.
pub const FRACTIONAL_BITS: u32 = 16;
/// One bit in Q16 units.
pub const ONE: u64 = 1 << FRACTIONAL_BITS;
/// The ceiling of `2^16 * log2(e)`.
pub const LOG2_E: u64 = 94_549;

/// Converts whole bits to Q16 units.
pub const fn from_bits(bits: u32) -> u64 {
    (bits as u64) << FRACTIONAL_BITS
}

pub(super) const fn to_bits(value: u64) -> u32 {
    (value >> FRACTIONAL_BITS) as u32
}

/// The logarithm used for coefficient losses in the conjectured verifier.
///
/// A non-power of two costs one Q16 unit above the truncated logarithm. The mantissa
/// truncations can put this value below the mathematical ceiling, as for 14917.
///
/// # Panics
/// Panics if the coefficient is zero.
pub const fn log_loss(coefficient: u64) -> u64 {
    truncated_log(coefficient) + (!coefficient.is_power_of_two()) as u64
}

/// Conjectured Q16 rate of one FRI query at the given log blowup.
///
/// For blowup `2^b` and field size `2^F`, the random-words correction subtracts
/// `log2((F + log2(e) + b) / F)` from `b`. The two logarithms use the same input
/// scale, so the Q16 scale cancels in their difference. This uses the approximation
/// in Section 1.5, equation (5) of
/// <https://opencryptology.org/2025/2010/versions/20260915T125246Z.pdf>.
pub const fn bits_per_query(log_blowup: u32) -> u64 {
    let b = from_bits(log_blowup);
    query_rate(b, b)
}

/// For a nonintegral log inverse rate, round down the positive term and up
/// inside the logarithm that is subtracted from it.
pub(super) const fn query_rate(lower: u64, upper: u64) -> u64 {
    let loss =
        log_loss(CHALLENGE_FIELD_BITS + LOG2_E + upper) - truncated_log(CHALLENGE_FIELD_BITS);
    lower.saturating_sub(loss)
}

pub(super) const fn truncated_log(x: u64) -> u64 {
    arithmetic::truncated_log::<FRACTIONAL_BITS, 32>(x)
}
