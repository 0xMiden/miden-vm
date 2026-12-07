//! Shared constants and PCS parameters for tests.

use crate::pcs::{
    deep::DeepParams,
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

/// Standard seed for reproducible tests.
pub const TEST_SEED: u64 = 2025;

// =============================================================================
// PCS parameter sets
// =============================================================================

/// PCS parameters for unit tests (fast, minimal security).
///
/// `log_blowup = 3` supports AIRs with symbolic degree up to 9
/// (`log_quotient_degree = 3`).
pub const TEST_PCS_PARAMS: PcsParams = PcsParams {
    log_blowup: 3,
    deep: DeepParams { deep_pow_bits: 0 },
    fri: FriParams {
        fold: FRI_FOLD_ARITY_4,
        log_final_degree: 2,
        folding_pow_bits: 0,
    },
    num_queries: 2,
    query_pow_bits: 0,
};
