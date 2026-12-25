//! Unified STARK prove/verify profiling binary.
//!
//! Proves and verifies a set of AIR instances, printing a configuration summary,
//! proof size, and total time. Trace specifications are passed as positional
//! arguments; all parameters have sensible defaults.
//!
//! `--mode lifted` (the default) runs the lifted STARK prover of `miden-stark`, and `--mode batch`
//! runs Plonky3's batch-STARK. Under the lifted prover, the Eidos profile starts its transcript
//! with `protocol_challenger`, as Miden proofs do. The Keccak and Blake3 profiles start from
//! their test challengers, without that preamble.
//!
//! By default the output is concise (config header + proof size + total time).
//! Pass `-v` for the full hierarchical tracing tree, or set `RUST_LOG` for
//! fine-grained control.
//!
//! ```bash
//! # Quick run with defaults (blake3:15 keccak:18):
//! cargo run -p miden-bench --features concurrent --release
//!
//! # Custom traces:
//! cargo run -p miden-bench --features concurrent --release -- keccak:15 keccak:18 keccak:19
//!
//! # Full tracing tree:
//! cargo run -p miden-bench --features concurrent --release -- -v keccak:15
//!
//! # Dummy degree-9 AIRs with configurable widths (auto log_blowup=3):
//! cargo run -p miden-bench --features concurrent --release -- miden:18:51 miden:19:20
//!
//! # Batch-STARK comparison:
//! cargo run -p miden-bench --features concurrent --release -- \
//!   -m batch -H blake3 keccak:15 keccak:18
//! ```

mod batch;
mod cli;
mod lifted;

use std::{fmt, time::Instant};

use clap::{CommandFactory, Parser, error::ErrorKind};
use miden_core::Felt as MidenFelt;
use miden_stark::{
    GenericStarkConfig, StarkConfig,
    config::{eidos_config, protocol_challenger},
    grinding::{FoldingGrinding, GrindingSchedule},
    pcs::PcsParams,
    testing::{
        airs::{
            blake3::generate_blake3_trace, keccak::generate_keccak_trace,
            miden::generate_dummy_trace,
        },
        configs::{
            Felt, QuadFelt, goldilocks_blake3 as blake3, goldilocks_blake3_192 as blake3_192,
            goldilocks_keccak as keccak,
        },
    },
};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use rand::{RngExt, SeedableRng, rngs::SmallRng};
use tracing::trace_span;
use tracing_subscriber::{Layer, Registry, layer::SubscriberExt, util::SubscriberInitExt};

use crate::cli::{AirType, Cli, HashFn, Mode, TraceSpec};

const KECCAK_ROWS_PER_HASH: usize = 24;

// ════════════════════════════════════════════════════════════════════════════��══
// Run result
// ═══════════════════════════════════════════════════════════════════════════════

/// Captured output from a single prove/verify invocation.
pub(crate) struct RunResult {
    pub(crate) proof_size_bytes: usize,
    /// Number of field elements in the proof (lifted only, 0 for batch).
    pub(crate) field_elems: usize,
    /// Number of commitments in the proof (lifted only, 0 for batch).
    pub(crate) commitments: usize,
}

impl fmt::Display for RunResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proof size: {}", format_bytes(self.proof_size_bytes))?;
        if self.field_elems > 0 || self.commitments > 0 {
            write!(f, " ({} field elems, {} commitments)", self.field_elems, self.commitments,)?;
        }
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Configuration summary
// ═══════════════════════════════════════════════════════════════════════════════

fn print_config(cli: &Cli, specs: &[TraceSpec], traces: &[RowMajorMatrix<Felt>], log_blowup: u8) {
    let mode = match cli.mode {
        Mode::Lifted => "lifted",
        Mode::Batch => "batch",
    };
    eprintln!("{:<20} {mode}", "mode:");
    eprintln!("{:<20} {}", "hash:", cli.hash);
    eprintln!("{:<20} {}", "seed:", cli.seed);
    for (i, (spec, trace)) in specs.iter().zip(traces).enumerate() {
        let label = if i == 0 { "traces:" } else { "" };
        eprintln!(
            "{:<20} {}:{} (width={}, {})",
            label,
            spec.air_type,
            spec.log_height,
            trace.width(),
            trace_row_summary(spec, trace.height()),
        );
    }
    eprintln!("{:<20} {}", "log_blowup:", log_blowup);
    eprintln!("{:<20} {}", "log_folding_arity:", cli.log_folding_arity);
    eprintln!("{:<20} {}", "log_final_degree:", cli.log_final_degree);
    eprintln!("{:<20} {}", "num_queries:", cli.num_queries);
    eprintln!("{:<20} {}", "deep_pow_bits:", cli.deep_pow_bits);
    eprintln!("{:<20} {}", "folding_pow_bits:", cli.folding_pow_bits);
    eprintln!("{:<20} {}", "query_pow_bits:", cli.query_pow_bits);
    eprintln!();
}

// ═══════════════════════════════════════════════════════════════════════════════
// Trace generation (shared between modes)
// ═══════════════════════════════════════════════════════════════════════════════

fn generate_traces(specs: &[TraceSpec], rng: &mut SmallRng) -> Vec<RowMajorMatrix<Felt>> {
    specs
        .iter()
        .map(|spec| {
            trace_span!(target: "miden::bench", "generate trace", air = %spec.air_type, log_height = spec.log_height)
                .in_scope(|| match spec.air_type {
                    AirType::Keccak => {
                        let n = keccak_hash_count(spec.log_height);
                        let inputs: Vec<[u64; 25]> = (0..n).map(|_| rng.random()).collect();
                        generate_keccak_trace(inputs)
                    },
                    AirType::Blake3 => {
                        let n = 1usize << spec.log_height;
                        let inputs: Vec<[u32; 24]> = (0..n).map(|_| rng.random()).collect();
                        generate_blake3_trace(inputs)
                    },
                    AirType::Miden => generate_dummy_trace(spec.width, spec.log_height, rng),
                })
        })
        .collect()
}

// ═══════════════════════════════════════════════════════════════════════════════
// Main
// ═══════════════════════════════════════════════════════════════════════════════

fn main() {
    let cli = Cli::parse();
    assert!(
        !matches!(cli.mode, Mode::Batch) || cli.hash != HashFn::Eidos,
        "batch mode requires --hash keccak, blake3, or blake3-192",
    );

    // Apply defaults.
    let mut specs = if cli.traces.is_empty() {
        vec![
            TraceSpec {
                air_type: AirType::Blake3,
                log_height: 15,
                width: 0,
                num_aux_cols: 0,
            },
            TraceSpec {
                air_type: AirType::Keccak,
                log_height: 18,
                width: 0,
                num_aux_cols: 0,
            },
        ]
    } else {
        cli.traces.clone()
    };

    // Sort by ascending height for deterministic output.
    specs.sort_by_key(|s| s.log_height);

    let has_miden = specs.iter().any(|s| s.air_type == AirType::Miden);
    let log_blowup = cli.log_blowup.unwrap_or(if has_miden { 3 } else { 1 });
    let pcs =
        PcsParams::new(log_blowup, cli.log_folding_arity, cli.log_final_degree, cli.num_queries)
            .unwrap_or_else(|err| {
                Cli::command().error(ErrorKind::ValueValidation, err.to_string()).exit()
            });
    let grinding = GrindingSchedule {
        deep: cli.deep_pow_bits,
        folding: FoldingGrinding::uniform(cli.folding_pow_bits),
        query: cli.query_pow_bits,
        ..GrindingSchedule::NONE
    };
    grinding.validate_field::<Felt>().unwrap_or_else(|err| {
        Cli::command().error(ErrorKind::ValueValidation, err.to_string()).exit()
    });

    // Set up tracing subscriber (quiet by default, -v for full tree).
    init_tracing(cli.verbose);

    let mut rng = SmallRng::seed_from_u64(cli.seed);
    let traces = generate_traces(&specs, &mut rng);

    // Print configuration summary.
    print_config(&cli, &specs, &traces, log_blowup);

    type Dft = p3_dft::Radix2DitParallel<Felt>;

    // Convert field representations before timing the native Eidos prover.
    let (traces, native_traces) = if cli.hash == HashFn::Eidos {
        let native = traces
            .into_iter()
            .map(|matrix| {
                RowMajorMatrix::new(
                    matrix.values.into_iter().map(MidenFelt::from).collect(),
                    matrix.width,
                )
            })
            .collect::<Vec<_>>();
        (Vec::new(), Some(native))
    } else {
        (traces, None)
    };

    // Run prove/verify.
    let start = Instant::now();
    let result = match cli.mode {
        Mode::Lifted => match cli.hash {
            HashFn::Eidos => {
                let config = eidos_config(
                    pcs,
                    grinding,
                    [MidenFelt::ZERO; 4],
                    miden_core::program::domain::STARK_TRANSCRIPT,
                );
                lifted::run_lifted(
                    &config,
                    protocol_challenger,
                    &specs,
                    native_traces.expect("native Eidos traces"),
                    &cli,
                )
            },
            HashFn::Keccak => {
                let config = GenericStarkConfig::<Felt, QuadFelt, _, _, _>::new(
                    pcs,
                    grinding,
                    keccak::test_lmcs(),
                    Dft::default(),
                    keccak::test_challenger(),
                );
                lifted::run_lifted(&config, StarkConfig::challenger, &specs, traces, &cli)
            },
            HashFn::Blake3 => {
                let config = GenericStarkConfig::<Felt, QuadFelt, _, _, _>::new(
                    pcs,
                    grinding,
                    blake3::test_lmcs(),
                    Dft::default(),
                    blake3::test_challenger(),
                );
                lifted::run_lifted(&config, StarkConfig::challenger, &specs, traces, &cli)
            },
            HashFn::Blake3_192 => {
                let config = GenericStarkConfig::<Felt, QuadFelt, _, _, _>::new(
                    pcs,
                    grinding,
                    blake3_192::test_lmcs(),
                    Dft::default(),
                    blake3_192::test_challenger(),
                );
                lifted::run_lifted(&config, StarkConfig::challenger, &specs, traces, &cli)
            },
        },
        Mode::Batch => match cli.hash {
            HashFn::Eidos => unreachable!("Eidos requires lifted mode"),
            HashFn::Keccak => batch::run_batch_keccak(&specs, &traces, log_blowup, &cli),
            HashFn::Blake3 => batch::run_batch_blake3(&specs, &traces, log_blowup, &cli),
            HashFn::Blake3_192 => batch::run_batch_blake3_192(&specs, &traces, log_blowup, &cli),
        },
    };
    let elapsed = start.elapsed();

    println!("{result}");
    println!("total time: {:.3} s", elapsed.as_secs_f64());
}

// ═══════════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════════

fn init_tracing(verbose: bool) {
    let default_filter = if verbose {
        "debug,miden::vm=trace,miden::bench=trace"
    } else {
        "warn"
    };

    let env_filter = match std::env::var("RUST_LOG") {
        Ok(value) => tracing_subscriber::EnvFilter::try_new(value).expect("invalid RUST_LOG"),
        Err(std::env::VarError::NotPresent) => tracing_subscriber::EnvFilter::new(default_filter),
        Err(error) => panic!("invalid RUST_LOG: {error}"),
    };

    Registry::default()
        .with(tracing_forest::ForestLayer::default().with_filter(env_filter))
        .init();
}

fn keccak_hash_count(log_height: u8) -> usize {
    (1usize << log_height) / KECCAK_ROWS_PER_HASH
}

fn trace_row_summary(spec: &TraceSpec, trace_height: usize) -> String {
    if spec.air_type == AirType::Keccak {
        let hashes = keccak_hash_count(spec.log_height);
        let active_rows = hashes * KECCAK_ROWS_PER_HASH;
        format!(
            "2^{} = {trace_height} padded rows, {hashes} hashes = {active_rows} active rows",
            spec.log_height,
        )
    } else {
        format!("2^{} = {trace_height} rows", spec.log_height)
    }
}

pub(crate) fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_trace_summary_reports_active_rows_separately_from_padded_rows() {
        let spec = TraceSpec {
            air_type: AirType::Keccak,
            log_height: 18,
            width: 0,
            num_aux_cols: 0,
        };

        assert_eq!(
            trace_row_summary(&spec, 262_144),
            "2^18 = 262144 padded rows, 10922 hashes = 262128 active rows",
        );
    }

    #[test]
    fn non_keccak_trace_summary_keeps_power_of_two_rows() {
        let spec = TraceSpec {
            air_type: AirType::Blake3,
            log_height: 19,
            width: 0,
            num_aux_cols: 0,
        };

        assert_eq!(trace_row_summary(&spec, 524_288), "2^19 = 524288 rows");
    }
}
