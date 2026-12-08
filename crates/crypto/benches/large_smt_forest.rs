//! Persistent large SMT forest reads, lineage creation, and updates.

mod common;

use std::hint;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use miden_crypto::{
    Map,
    merkle::smt::{
        ForestPersistentBackend, LargeSmtForest, LineageId, PersistentBackendConfig,
        SmtForestUpdateBatch, SmtUpdateBatch, TreeId,
    },
};

use crate::common::{
    config::{DEFAULT_MEASUREMENT_TIME, DEFAULT_SAMPLE_SIZE},
    data::{generate_smt_entries_sequential, generate_test_keys_sequential},
};

// CONSTANTS
// ================================================================================================

/// The number of entries to modify in an arbitrary batch of updates.
const BATCH_SIZE: usize = 10_000;

/// The number of trees we update in a single whole-forest batch.
const TREES_PER_BATCH: usize = 50;

// SETUP FUNCTIONALITY
// ================================================================================================

// Drop the database before removing its directory.
struct ForestSetup {
    forest: LargeSmtForest<ForestPersistentBackend>,
    _dir: tempfile::TempDir,
}

impl ForestSetup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backend =
            ForestPersistentBackend::load(PersistentBackendConfig::new(dir.path()).unwrap())
                .unwrap();
        let forest = LargeSmtForest::new(backend).unwrap();
        Self { forest, _dir: dir }
    }
}

/// Start with each key as its own value. Sequential updates use the same keys with values
/// offset by four, so even a batch contained entirely in the initial tree changes every pair.
fn generate_initial_batch(count: usize) -> SmtUpdateBatch {
    SmtUpdateBatch::from(generate_test_keys_sequential(count).into_iter().map(|key| (key, key)))
}

fn generate_tree_update_batch(count: usize) -> SmtUpdateBatch {
    SmtUpdateBatch::from(generate_smt_entries_sequential(count).into_iter())
}

/// Divide the requested number of writes evenly among lineages.
fn generate_forest_update_batch(lineages: &[LineageId], count: usize) -> SmtForestUpdateBatch {
    assert!(count.is_multiple_of(lineages.len()));
    let mut updates = SmtForestUpdateBatch::empty();
    for lineage in lineages {
        *updates.operations(*lineage) = generate_tree_update_batch(count / lineages.len());
    }
    updates
}

/// Generates `count` lineage identifiers.
fn generate_lineages(count: usize) -> Vec<LineageId> {
    let mut lineages = Vec::new();
    for _ in 0..count {
        lineages.push(LineageId::new(rand::random()));
    }
    lineages
}

// FOREST WITH PERSISTENT BACKEND
// ================================================================================================

fn bench_read<T>(c: &mut Criterion, name: &str, mut read: impl FnMut() -> T) {
    let mut group = c.benchmark_group(format!("large_smt_forest_persistent_{name}"));
    group.measurement_time(DEFAULT_MEASUREMENT_TIME);
    group.sample_size(DEFAULT_SAMPLE_SIZE);
    group.bench_function("benchmark", |b| b.iter(&mut read));
    group.finish();
}

fn bench_reads(c: &mut Criterion) {
    let mut setup = ForestSetup::new();
    let lineage = LineageId::new([0x42; 32]);
    let tree = TreeId::new(lineage, 0);
    let keys = generate_test_keys_sequential(10);
    setup
        .forest
        .add_lineage(lineage, 0, generate_initial_batch(BATCH_SIZE))
        .unwrap();

    // Read the same version before and after it moves into the forest's history.
    for historical in [false, true] {
        let (lookup, scan) = if historical {
            let updates = generate_tree_update_batch(BATCH_SIZE);
            let latest = setup.forest.update_tree(lineage, 1, updates).unwrap();
            assert_eq!(latest.version(), 1);
            ("historical_tree", "historical_tree")
        } else {
            ("full_tree", "current_tree")
        };

        bench_read(c, &format!("open_{lookup}"), || {
            for key in &keys {
                hint::black_box(setup.forest.open(tree, *key).unwrap());
            }
        });
        bench_read(c, &format!("get_{lookup}"), || {
            for key in &keys {
                hint::black_box(setup.forest.get(tree, *key).unwrap());
            }
        });
        bench_read(c, &format!("entry_count_{scan}"), || setup.forest.entry_count(tree).unwrap());
        bench_read(c, &format!("entries_{scan}"), || {
            setup.forest.entries(tree).unwrap().map(|e| e.unwrap()).collect::<Vec<_>>()
        });
    }
}

// Return the forest from each timed closure so Criterion closes the database and removes
// its directory after measurement. Keep only one database open per iteration.
benchmark_batch! {
    large_smt_forest_persistent_add_lineage,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;

        b.iter_batched(
            || {
                let batch = generate_tree_update_batch(entry_count);
                let setup = ForestSetup::new();
                (setup, batch)
            },
            |(mut setup, batch)| {
                let root = setup.forest.add_lineage(lineage, version, batch).unwrap();
                (setup, root)
            },
            BatchSize::PerIteration
        )
    },
}

benchmark_batch! {
    large_smt_forest_persistent_update_tree,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let initial_batch = generate_initial_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;

        b.iter_batched(
            || {
                let mut setup = ForestSetup::new();
                setup.forest.add_lineage(lineage, version, initial_batch.clone()).unwrap();
                let batch = generate_tree_update_batch(entry_count);
                (setup, batch)
            },
            |(mut setup, batch)| {
                let root = setup.forest.update_tree(lineage, version + 1, batch).unwrap();
                (setup, root)
            },
            BatchSize::PerIteration
        )
    },
}

// Compare repeated single-lineage additions with the batched operation below.
benchmark_batch! {
    large_smt_forest_persistent_add_lineages_sequential,
    &[10, 100, 1000],
    |b: &mut criterion::Bencher, lineage_count: usize| {
        let lineages = generate_lineages(lineage_count);

        b.iter_batched(
            || {
                let setup = ForestSetup::new();
                let batch = generate_forest_update_batch(&lineages, BATCH_SIZE)
                    .consume()
                    .into_iter()
                    .map(|(l, b)| (l, SmtUpdateBatch::new(b.into_iter())))
                    .collect::<Map<_, _>>();
                (setup, batch)
            },
            |(mut setup, batches)| {
                for (lineage, batch) in batches {
                    hint::black_box(setup.forest.add_lineage(lineage, 0, batch).unwrap());
                }
                setup
            },
            BatchSize::PerIteration
        )
    },
}

// Benchmarks the addition of multiple lineages in a single batch.
benchmark_batch! {
    large_smt_forest_persistent_add_lineages,
    &[10, 100, 1000],
    |b: &mut criterion::Bencher, lineage_count: usize| {
        let lineages = generate_lineages(lineage_count);

        b.iter_batched(
            || {
                let setup = ForestSetup::new();
                let batch = generate_forest_update_batch(&lineages, BATCH_SIZE);
                (setup, batch)
            },
            |(mut setup, batch)| {
                let roots = setup.forest.add_lineages(0, batch).unwrap();
                (setup, roots)
            },
            BatchSize::PerIteration
        )
    },
}

// Spread the same number of writes as the single-tree benchmark across 50 lineages.
benchmark_batch! {
    large_smt_forest_persistent_update_forest,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let initial_batch = generate_initial_batch(100);
        let lineages = generate_lineages(TREES_PER_BATCH);

        b.iter_batched(
            || {
                let mut setup = ForestSetup::new();
                let version = 0;
                for lineage in &lineages {
                    setup.forest.add_lineage(*lineage, version, initial_batch.clone()).unwrap();
                }

                let batch = generate_forest_update_batch(&lineages, entry_count);

                (setup, batch)
            },
            |(mut setup, batch)| {
                let roots = setup.forest.update_forest(1, batch).unwrap();
                (setup, roots)
            },
            BatchSize::PerIteration
        )
    },
}

// BENCHMARK RUNS
// ================================================================================================

criterion_group!(
    large_smt_forest_persistent_group,
    bench_reads,
    large_smt_forest_persistent_add_lineage,
    large_smt_forest_persistent_add_lineages_sequential,
    large_smt_forest_persistent_add_lineages,
    large_smt_forest_persistent_update_tree,
    large_smt_forest_persistent_update_forest,
);

criterion_main!(large_smt_forest_persistent_group);
