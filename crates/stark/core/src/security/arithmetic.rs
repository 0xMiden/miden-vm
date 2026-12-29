//! Directed binary logarithms and query bounds.
//!
//! Each Q26 logarithm contributes at most two units of rounding error. The list-decoding
//! bound for each FRI fold uses at most six such terms, counting `log2(2m + 1)` three times.
//! The error is at most 12 of the 1024 Q26 units in one Q16 unit. Query repetitions multiply
//! the error, so we use Q50 above 255 draws and round the total to Q16.

const PRECISION: u32 = 26;
pub(super) const ONE: i64 = 1 << PRECISION;

/// Q26 units per Q16 unit.
pub(super) const SCALE: i64 = ONE / super::fixed::ONE as i64;

/// A lower bound on `log2(x)` in working units.
pub(super) const fn lower_log(x: u64) -> i64 {
    log_bounds::<PRECISION, 31>(x).0 as i64
}

/// An upper bound on `log2(x)` in working units.
pub(super) const fn upper_log(x: u64) -> i64 {
    log_bounds::<PRECISION, 31>(x).1 as i64
}

/// Round a positive count up to a 63-bit mantissa before taking its upper logarithm.
/// A carry to bit 63 still fits in u64. Rounding powers of two exactly keeps
/// the bound monotone when the shift changes.
pub(super) fn count_loss(count: u128) -> i64 {
    let shift = count.ilog2().saturating_sub(62);
    let high = count.div_ceil(1u128 << shift);
    i64::from(shift) * ONE + upper_log(high as u64)
}

/// Agreement threshold used to bound the probability of passing a uniform FRI query
/// when the word falls short of the required agreement.
#[derive(Clone, Copy)]
pub(super) enum Agreement {
    /// Integer threshold over a power of two, including the unique-decoding fraction.
    Dyadic { numerator: u64, log_denominator: u32 },
    /// Square root of a rational agreement bound for list decoding.
    SquareRoot { numerator: u64, denominator: u64 },
}

impl Agreement {
    /// Q16 lower bound on the bits from all queries, before grinding.
    pub(super) fn query_bits(self, queries: u32) -> u64 {
        // Two approximate logs cost at most four working units per query. The total error
        // stays below one Q16 unit since 4 * 255 < 2^10 and 4 * u32::MAX < 2^34.
        if queries <= 255 {
            (u64::from(queries) * self.rate_q26()) >> (PRECISION - 16)
        } else {
            let product = u128::from(queries) * u128::from(self.rate::<50, 63>());
            // The rate is at most 32 bits and the query count fits in a u32.
            (product >> 34) as u64
        }
    }

    /// Bits per query before rounding the total for a batch of at most 255 queries.
    pub(super) fn rate_q26(self) -> u64 {
        self.rate::<PRECISION, 31>()
    }

    fn rate<const K: u32, const P: u32>(self) -> u64 {
        match self {
            Self::Dyadic { numerator, log_denominator } => {
                (u64::from(log_denominator) << K) - log_bounds::<K, P>(numerator).1
            },
            Self::SquareRoot { numerator, denominator } => {
                let lower = log_bounds::<K, P>(denominator).0;
                let upper = log_bounds::<K, P>(numerator).1;
                lower.saturating_sub(upper) / 2
            },
        }
    }
}

/// Bracket `2^K * log2(x)` for positive `x` by extracting one fractional bit per square.
///
/// The normalized mantissa stays in `[1, 2)`. Each truncation loses less than `2^(1-P)`
/// in its logarithm. After the i-th square this error has weight `2^-i` in the original
/// log, including weight one at normalization. Their sum is below `2^(2-P)`. The final
/// unextracted fraction costs less than `2^-K` more, so two output units suffice when
/// `P >= K + 2`. Adding just one can underestimate the loss. Cap at the next exponent
/// to preserve monotonicity across powers of two.
const fn log_bounds<const K: u32, const P: u32>(x: u64) -> (u64, u64) {
    let lower = truncated_log::<K, P>(x);
    let upper = if x.is_power_of_two() {
        lower
    } else {
        let next = (x.ilog2() as u64 + 1) << K;
        if lower + 2 < next { lower + 2 } else { next }
    };
    (lower, upper)
}

/// Extract K fractional bits with a P-bit fractional mantissa.
const fn truncated_log<const K: u32, const P: u32>(x: u64) -> u64 {
    const {
        assert!(P == 31 || P == 63);
        assert!(P >= K + 2);
    }
    let exponent = x.ilog2();
    let mut lower = exponent as u64;
    if x.is_power_of_two() {
        return lower << K;
    }
    let mut z = if exponent > P {
        x >> (exponent - P)
    } else {
        x << (P - exponent)
    };
    let mut i = 0;
    while i < K {
        // With a Q31 mantissa even the largest square fits in a Goldilocks element.
        let square = if P == 31 {
            (z * z) as u128
        } else {
            (z as u128) * (z as u128)
        };
        let bit = (square >> (2 * P + 1)) as u32;
        z = (square >> (P + bit)) as u64;
        lower = 2 * lower + bit as u64;
        i += 1;
    }
    lower
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brackets_cover_octave_boundaries_and_truncation() {
        // 2^908635 < 14917^65536 < 2^908636. A truncated Q16 log plus one falls short.
        assert_eq!(log_bounds::<PRECISION, 31>(14917), (930_442_239, 930_442_241));
        for e in 1..64 {
            let power = 1u64 << e;
            let exact = i64::from(e) * ONE;
            assert_eq!((lower_log(power), upper_log(power)), (exact, exact));
            assert!(upper_log(power - 1) <= exact);
            assert!(lower_log(power + 1) >= exact);
        }
        assert_eq!(upper_log(u64::MAX), 64 * ONE);
    }

    #[test]
    fn query_product_uses_the_precision_for_the_full_query_count() {
        let unique = Agreement::Dyadic {
            numerator: (9 << 16) + 2,
            log_denominator: 20,
        };
        let list = Agreement::SquareRoot { numerator: 49, denominator: 36 * 8 };
        // At 255 queries the directed list result is one Q16 unit below the exact floor.
        assert_eq!(list.query_bits(255), 21_350_968);
        assert_eq!(list.query_bits(256), 21_434_698);
        assert_eq!(unique.query_bits(255), 13_871_865);
        assert_eq!(unique.query_bits(256), 13_926_265);
        assert_eq!(unique.query_bits(u32::MAX), 233_643_963_873_275);
        assert_eq!(list.query_bits(u32::MAX), 359_614_563_365_951);
    }
}
