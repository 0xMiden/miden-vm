//! Benchmark configuration constants and settings
//!
//! This module contains all configuration constants used across benchmark modules
//! to ensure consistency and make it easy to adjust benchmark parameters.

use std::time::Duration;

// === Core Configuration ===
/// Default measurement time for most benchmarks
pub const DEFAULT_MEASUREMENT_TIME: Duration = Duration::from_secs(20);

/// Sample size for statistical significance
pub const DEFAULT_SAMPLE_SIZE: usize = 100;

// === Hash Function Configuration ===
/// Element counts for sequential hashing tests
/// Focused on the key benchmark size (100 elements) with a few representative sizes
pub const HASH_ELEMENT_COUNTS: &[usize] = &[
    1,    // Single element (minimal case)
    100,  // Primary benchmark target - typical use case
    1000, // Larger scale test
];

// === Encryption Configuration ===
// Plaintext sizes in bytes
pub const DATA_SIZES: &[usize] = &[16, 64, 256, 1024, 4096, 16384, 65536, 262144];

// Plaintext sizes in field elements
pub const FELT_SIZES: &[usize] = &[
    4,     // 32 bytes equivalent
    16,    // 128 bytes equivalent
    64,    // 512 bytes equivalent
    256,   // 2KB equivalent
    1024,  // 8KB equivalent
    4096,  // 32KB equivalent
    16384, // 128KB equivalent
];
