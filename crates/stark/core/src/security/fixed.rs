//! Q16 arithmetic for reported scores and the AIR constants used by MASM.

use super::{
    CHALLENGE_FIELD_BITS,
    arithmetic::{SCALE, lower_log, upper_log},
};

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

/// Upper bound on `log2(coefficient)` in Q16 units.
///
/// # Panics
/// Panics if the coefficient is zero.
pub const fn log_loss(coefficient: u64) -> u64 {
    (upper_log(coefficient) as u64).div_ceil(SCALE as u64)
}

pub(super) const fn log_lower(value: u64) -> u64 {
    lower_log(value) as u64 / SCALE as u64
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

/// `lower` and `upper` bracket `log2(n/K)` in Q16 units, where `n` is the LDE size
/// and `K` is the coefficient bound. The correction grows with this logarithm,
/// so subtract its value at the upper endpoint from the lower endpoint.
pub(super) const fn query_rate(lower: u64, upper: u64) -> u64 {
    let loss = log_loss(CHALLENGE_FIELD_BITS + LOG2_E + upper) - log_lower(CHALLENGE_FIELD_BITS);
    lower.saturating_sub(loss)
}
