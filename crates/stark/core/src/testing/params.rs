//! Shared constants and parameter sets for tests and benchmarks.
//!
//! Centralizes magic numbers so they can be tuned in one place and
//! referenced consistently across unit tests, criterion benches, and
//! profiling binaries.

use crate::pcs::{
    fri::{FriParams, fold::FriFold},
    params::PcsParams,
};

// =============================================================================
// FRI fold arities
// =============================================================================

pub const FRI_FOLD_ARITY_2: FriFold = FriFold { log_arity: 1 };
pub const FRI_FOLD_ARITY_4: FriFold = FriFold { log_arity: 2 };
pub const FRI_FOLD_ARITY_8: FriFold = FriFold { log_arity: 3 };

// =============================================================================
// Seeds
// =============================================================================

/// Standard seed for reproducible tests and benchmarks.
pub const TEST_SEED: u64 = 2025;

// =============================================================================
// Benchmark matrix shapes
// =============================================================================

/// Standard log heights for benchmarking: 2^16, 2^18, 2^20 leaves.
pub const LOG_HEIGHTS: &[u8] = &[16, 18, 20];

/// Standard relative specs for benchmark matrix groups.
///
/// Each inner slice is a separate commitment group.
/// Tuple format: `(offset_from_max, width)` where `log_height = log_max_height - offset`.
///
/// This gives realistic matrix configurations similar to STARK traces:
/// - Group 0: Main trace columns at various heights
/// - Group 1: Auxiliary/permutation columns
/// - Group 2: Quotient polynomial chunks
pub const RELATIVE_SPECS: &[&[(usize, usize)]] =
    &[&[(4, 10), (2, 100), (0, 50)], &[(4, 8), (2, 20), (0, 20)], &[(0, 16)]];

/// Label for benchmark group names indicating parallelism mode.
pub const PARALLEL_STR: &str = if cfg!(feature = "concurrent") {
    "parallel"
} else {
    "single"
};

// =============================================================================
// PCS parameter sets
// =============================================================================

/// Blinded mode for test cases with a known positive coefficient count.
#[cfg(test)]
pub(crate) fn blinded_mode(extra: u32, salt_width: u8) -> crate::ProofMode {
    crate::ProofMode::Blinded {
        extra_final_coefficients: core::num::NonZeroU32::new(extra).unwrap(),
        salt_width,
    }
}

/// PCS parameters for unit tests (fast, minimal security).
///
/// `log_blowup = 3` supports AIRs with symbolic degree up to 9
/// (`log_quotient_degree = 3`).
pub const TEST_PCS_PARAMS: PcsParams = PcsParams {
    log_blowup: 3,
    fri: FriParams {
        mode: crate::ProofMode::Clear,
        fold: FRI_FOLD_ARITY_4,
        log_final_degree: 2,
    },
    num_queries: 2,
};

/// PCS parameters for benchmarks (realistic security, zero PoW).
pub const BENCH_PCS_PARAMS: PcsParams = PcsParams {
    log_blowup: 2,
    fri: FriParams {
        mode: crate::ProofMode::Clear,
        fold: FRI_FOLD_ARITY_4,
        log_final_degree: 8,
    },
    num_queries: 30,
};

/// PCS parameters for quotient commit benchmarks (lower blowup, single query).
pub const QC_PCS_PARAMS: PcsParams = PcsParams {
    log_blowup: 1,
    fri: FriParams {
        mode: crate::ProofMode::Clear,
        fold: FRI_FOLD_ARITY_4,
        log_final_degree: 0,
    },
    num_queries: 1,
};

/// Constraint degree used in quotient commit benchmarks (matches KeccakAir).
pub const QC_CONSTRAINT_DEGREE: usize = 2;

#[cfg(test)]
pub(crate) fn test_limits() -> crate::VerifierLimits {
    crate::VerifierLimits::Native(crate::NativeLimits {
        max_salt_width: u8::MAX,
        ..Default::default()
    })
}

#[cfg(test)]
pub(crate) fn test_params() -> crate::ProtocolParams {
    crate::ProtocolParams::from_pcs(&TEST_PCS_PARAMS, &crate::grinding::GrindingSchedule::NONE)
}
