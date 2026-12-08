// Shared Criterion benchmark macros.

#[macro_export]
macro_rules! benchmark_hash_merge {
    ($func_name:ident, $hasher_name:literal, $closure:expr) => {
        fn $func_name(c: &mut Criterion) {
            c.bench_function(concat!("hash-", $hasher_name, "-merge"), |b| $closure(b));
        }
    };
}

// Creates a benchmark for hash felt operations with automatic throughput
//
// # Usage
// ```no_run
// benchmark_hash_felt!(
//     hash_eidos_elements,
//     "eidos",
//     &[1, 2, 4, 8, 16, 32, 64, 128],
//     |b, count| {
//         let elements = generate_felt_array_sequential(count);
//         b.iter(|| Eidos::hash_elements(black_box(&elements)))
//     },
//     |count| Some(criterion::Throughput::Elements(count as u64))
// );
// ```
#[macro_export]
macro_rules! benchmark_hash_felt {
    ($func_name:ident, $hasher_name:literal, $counts:expr, $closure:expr, $throughput:expr) => {
        fn $func_name(c: &mut Criterion) {
            let mut group = c.benchmark_group(concat!("hash-", $hasher_name, "-felt"));
            group.sample_size(10);

            for count_ref in $counts {
                let count = *count_ref;
                let throughput_result = $throughput(count);
                if let Some(ref t) = throughput_result {
                    group.throughput(t.clone());
                }
                group.bench_with_input(
                    criterion::BenchmarkId::new("hash_elements", count),
                    &count,
                    |b: &mut criterion::Bencher, &count_param: &usize| $closure(b, count_param),
                );
            }

            group.finish();
        }
    };
}

// Creates a benchmark with multiple test cases
//
// # Usage
// ```no_run
// benchmark_multi!(my_bench, "operation", &[1, 2, 3], |b, &value| {
//     // benchmark logic with value
// });
// ```
#[macro_export]
macro_rules! benchmark_multi {
    ($func_name:ident, $operation:literal, $test_cases:expr, $closure:expr) => {
        fn $func_name(c: &mut Criterion) {
            let mut group = c.benchmark_group(concat!("bench-", $operation));

            for &test_case in $test_cases {
                group.bench_with_input(
                    criterion::BenchmarkId::new($operation, test_case),
                    &test_case,
                    |b, test_case| $closure(b, test_case),
                );
            }

            group.finish();
        }
    };
}

// Creates a benchmark with setup and teardown that uses setup data
//
// # Usage
// ```no_run
// benchmark_with_setup_data!(my_bench, measurement_time, sample_size, group_name, setup_closure, |b, data| { ... });
// ```
#[macro_export]
macro_rules! benchmark_with_setup_data {
    (
        $func_name:ident,
        $measurement_time:expr,
        $sample_size:expr,
        $group_name:literal,
        $setup:expr,
        $closure:expr $(,)?
    ) => {
        fn $func_name(c: &mut Criterion) {
            let mut group = c.benchmark_group($group_name);
            group.measurement_time($measurement_time);
            group.sample_size($sample_size);

            let setup_data = $setup();

            group.bench_function("benchmark", |b| $closure(b, &setup_data));

            group.finish();
        }
    };
}

// Creates a benchmark with setup but ignores setup data
//
// # Usage
// ```no_run
// benchmark_with_setup!(my_bench, measurement_time, sample_size, group_name, setup_closure, |b| { ... });
// ```
#[macro_export]
macro_rules! benchmark_with_setup {
    (
        $func_name:ident,
        $measurement_time:expr,
        $sample_size:expr,
        $group_name:literal,
        $setup:expr,
        $closure:expr $(,)?
    ) => {
        fn $func_name(c: &mut Criterion) {
            let mut group = c.benchmark_group($group_name);
            group.measurement_time($measurement_time);
            group.sample_size($sample_size);

            let _setup_data = $setup();

            group.bench_function("benchmark", |b| $closure(b));

            group.finish();
        }
    };
}

// Creates a benchmark for batch operations
//
// # Usage
// ```no_run
// benchmark_batch!(
//     batch_operation,
//     SIZES,
//     |b, size| {
//         // batch logic with size
//     },
//     |size| Some(criterion::Throughput::Elements(size as u64))
// );
// ```
#[macro_export]
macro_rules! benchmark_batch {
    ($func_name:ident, $sizes:expr, $closure:expr, $throughput:expr) => {
        fn $func_name(c: &mut Criterion) {
            let mut group = c.benchmark_group(concat!("batch-", stringify!($func_name)));
            group.measurement_time($crate::common::config::DEFAULT_MEASUREMENT_TIME);
            group.sample_size($crate::common::config::DEFAULT_SAMPLE_SIZE);

            for size_ref in $sizes {
                let size = *size_ref;
                group.bench_with_input(
                    criterion::BenchmarkId::new("batch", size),
                    &size,
                    |b, &size| $closure(b, size),
                );

                let throughput = $throughput(size);
                if let Some(ref t) = throughput {
                    group.throughput(t.clone());
                }
            }

            group.finish();
        }
    };
}

/// Generates comprehensive AEAD benchmarks for bytes operations.
///
/// This macro creates encryption and decryption benchmarks with consistent data generation and
/// throughput measurement.
///
/// # Arguments
/// * `$aead_module` - The AEAD module name
/// * `$group_prefix` - Human-readable prefix for benchmark group names
/// * `$bytes_fn` - The name of the benchmark function to generate for bytes
/// * `$group_ident` - The identifier for the criterion group
///
/// # Generated benchmarks
/// - `$bytes_fn` - Function containing byte array encryption/decryption benchmarks
/// - `$group_ident` - Criterion group for the benchmarks
#[macro_export]
macro_rules! benchmark_aead_bytes {
    ($aead_module:ident, $group_prefix:expr, $bytes_fn:ident, $group_ident:ident) => {
        /// Benchmark AEAD operations on byte arrays
        fn $bytes_fn(c: &mut Criterion) {
            use miden_crypto::aead::$aead_module::{Nonce, SecretKey};
            use rand::SeedableRng;
            use rand_chacha::ChaCha20Rng;

            let group_name = format!("{} - Byte Arrays", $group_prefix);
            let mut group = c.benchmark_group(&group_name);
            let mut rng = ChaCha20Rng::seed_from_u64(42);

            let key = SecretKey::with_rng(&mut rng);
            let associated_data = generate_byte_array_sequential(8);

            for &size in DATA_SIZES {
                let data = generate_byte_array_random(size);
                group.throughput(Throughput::Bytes(size as u64));

                // Encryption benchmark
                group.bench_with_input(BenchmarkId::new("encrypt", size), &data, |b, data| {
                    b.iter_batched(
                        || Nonce::with_rng(&mut rng),
                        |nonce| {
                            black_box(
                                key.encrypt_bytes_with_nonce(
                                    black_box(data),
                                    black_box(&associated_data),
                                    black_box(nonce),
                                )
                                .unwrap(),
                            );
                        },
                        criterion::BatchSize::SmallInput,
                    );
                });

                // Pre-encrypt data for decryption benchmark
                let nonce = Nonce::with_rng(&mut rng);
                let encrypted = key
                    .encrypt_bytes_with_nonce(&data, &associated_data, nonce.clone())
                    .unwrap();

                // Decryption benchmark
                group.bench_with_input(
                    BenchmarkId::new("decrypt", size),
                    &encrypted,
                    |b, encrypted| {
                        b.iter(|| {
                            black_box(
                                key.decrypt_bytes_with_associated_data(
                                    black_box(encrypted),
                                    &associated_data,
                                )
                                .unwrap(),
                            )
                        });
                    },
                );
            }

            group.finish();
        }

        criterion_group!($group_ident, $bytes_fn);
    };
}

/// Generates comprehensive AEAD benchmarks for field elements.
///
/// This macro creates encryption and decryption benchmarks with consistent data generation and
/// throughput measurement.
///
/// # Arguments
/// * `$aead_module` - The AEAD module name
/// * `$group_prefix` - Human-readable prefix for benchmark group names
/// * `$felts_fn` - The name of the benchmark function to generate for Felts
/// * `$group_ident` - The identifier for the criterion group
///
/// # Generated benchmarks
/// - `$felts_fn` - Function containing Felt array encryption/decryption benchmarks
/// - `$group_ident` - Criterion group for the benchmarks
#[macro_export]
macro_rules! benchmark_aead_field {
    ($aead_module:ident, $group_prefix:expr, $felts_fn:ident, $group_ident:ident) => {
        /// Benchmark AEAD operations on field elements
        fn $felts_fn(c: &mut Criterion) {
            use miden_crypto::aead::$aead_module::{Nonce, SecretKey};
            use rand::SeedableRng;
            use rand_chacha::ChaCha20Rng;

            let group_name = format!("{} - Field Elements", $group_prefix);
            let mut group = c.benchmark_group(&group_name);
            let mut rng = ChaCha20Rng::seed_from_u64(42);

            // Setup common test data
            let key = SecretKey::with_rng(&mut rng);
            let associated_data: Vec<Felt> = generate_felt_array_sequential(8);

            for &size in FELT_SIZES {
                let data: Vec<Felt> = generate_felt_array_random(size);
                group.throughput(Throughput::Elements(size as u64));

                // Encryption benchmark
                group.bench_with_input(BenchmarkId::new("encrypt", size), &data, |b, data| {
                    b.iter_batched(
                        || Nonce::with_rng(&mut rng),
                        |nonce| {
                            black_box(
                                key.encrypt_elements_with_nonce(
                                    black_box(data),
                                    black_box(&associated_data),
                                    black_box(nonce),
                                )
                                .unwrap(),
                            );
                        },
                        criterion::BatchSize::SmallInput,
                    );
                });

                // Pre-encrypt data for decryption benchmark
                let nonce = Nonce::with_rng(&mut rng);
                let encrypted = key
                    .encrypt_elements_with_nonce(&data, &associated_data, nonce.clone())
                    .unwrap();

                // Decryption benchmark
                group.bench_with_input(
                    BenchmarkId::new("decrypt", size),
                    &encrypted,
                    |b, encrypted| {
                        b.iter(|| {
                            black_box(
                                key.decrypt_elements_with_associated_data(
                                    black_box(encrypted),
                                    &associated_data,
                                )
                                .unwrap(),
                            )
                        });
                    },
                );
            }

            group.finish();
        }

        criterion_group!($group_ident, $felts_fn);
    };
}
