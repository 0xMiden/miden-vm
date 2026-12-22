//! This module contains the benchmarks for the large SMT forest, focusing on the performance of key
//! operations.

mod common;

use std::{
    hint,
    time::{Duration, Instant},
};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use miden_crypto::{
    Map,
    merkle::smt::{
        Backend, ForestConfig, ForestPersistentBackend, LargeSmtForest, LineageId,
        PersistentBackendConfig, SmtForestUpdateBatch, SmtUpdateBatch, TreeId,
    },
};
use miden_field::Word;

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

/// The setup for a benchmark over the smt forest.
#[derive(Debug)]
struct ForestSetup<B: Backend> {
    pub forest: LargeSmtForest<B>,
    _file: Option<tempfile::TempDir>,
}
impl ForestSetup<ForestPersistentBackend> {
    /// Sets up a new persistent forest as a benchmark setup.
    fn new_persistent() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backend =
            ForestPersistentBackend::load(PersistentBackendConfig::new(dir.path()).unwrap())
                .unwrap();
        let forest = LargeSmtForest::new(backend).unwrap();
        let _file = Some(dir);

        Self { forest, _file }
    }
}

/// Generates a tree update batch containing `count` entries which may be additions or removals.
fn generate_tree_update_batch(count: usize) -> SmtUpdateBatch {
    let entries = generate_smt_entries_sequential(count);
    SmtUpdateBatch::from(entries.into_iter())
}

/// Generates a forest update batch containing `count` entries which may be additions or removals
/// and which are allocated equally over the `lineages` in the forest.
fn generate_forest_update_batch(lineages: &[LineageId], count: usize) -> SmtForestUpdateBatch {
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

// Roughly equivalent to large_smt::large_smt_open in functionality.
benchmark_with_setup_data! {
    large_smt_forest_persistent_open_full_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_open_full_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, batch).unwrap();
        let keys = generate_test_keys_sequential(10);
        let tree = TreeId::new(lineage, version);
        (setup, keys, tree)
    },
    |b: &mut criterion::Bencher, (setup, keys, tree): &(ForestSetup<_>, Vec<Word>, TreeId)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(setup.forest.open(*tree, *key).unwrap());
            }
        })
    }
}

// Doesn't have a direct analogue in large SMT, but should be roughly equivalent in performance to
// large_smt_forest_persistent_open_full_tree above, as the historical portion should not dominate.
benchmark_with_setup_data! {
    large_smt_forest_persistent_open_historical_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_open_historical_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let initial_batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, initial_batch).unwrap();
        let update_batch = generate_tree_update_batch(BATCH_SIZE);
        setup.forest.update_tree(lineage, 1, update_batch).unwrap();

        let keys = generate_test_keys_sequential(10);
        let tree = TreeId::new(lineage, version);
        (setup, keys, tree)
    },
    |b: &mut criterion::Bencher, (setup, keys, tree): &(ForestSetup<_>, Vec<Word>, TreeId)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(setup.forest.open(*tree, *key).unwrap());
            }
        })
    },
}

// Measures iteration over the latest version of a tree (the WithoutHistory fast path).
benchmark_with_setup_data! {
    large_smt_forest_persistent_entries_current_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_entries_current_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, batch).unwrap();
        let tree = TreeId::new(lineage, version);
        (setup, tree)
    },
    |b: &mut criterion::Bencher, (setup, tree): &(ForestSetup<_>, TreeId)| {
        b.iter(|| {
            hint::black_box(
                setup.forest.entries(*tree).unwrap().map(|e| e.unwrap()).collect::<Vec<_>>()
            );
        })
    }
}

// Measures iteration over a historical version of a tree (the WithHistory state machine path).
benchmark_with_setup_data! {
    large_smt_forest_persistent_entries_historical_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_entries_historical_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let initial_batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, initial_batch).unwrap();
        let update_batch = generate_tree_update_batch(BATCH_SIZE);
        setup.forest.update_tree(lineage, version + 1, update_batch).unwrap();
        let tree = TreeId::new(lineage, version);
        (setup, tree)
    },
    |b: &mut criterion::Bencher, (setup, tree): &(ForestSetup<_>, TreeId)| {
        b.iter(|| {
            hint::black_box(
                setup.forest.entries(*tree).unwrap().map(|e| e.unwrap()).collect::<Vec<_>>()
            );
        })
    },
}

// Roughly equivalent to large_smt::large_smt_get in functionality.
benchmark_with_setup_data! {
    large_smt_forest_persistent_get_full_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_get_full_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, batch).unwrap();
        let keys = generate_test_keys_sequential(10);
        let tree = TreeId::new(lineage, version);
        (setup, keys, tree)
    },
    |b: &mut criterion::Bencher, (setup, keys, tree): &(ForestSetup<_>, Vec<Word>, TreeId)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(setup.forest.get(*tree, *key).unwrap());
            }
        })
    }
}

// Benchmarks `get` on a historical tree version.
benchmark_with_setup_data! {
    large_smt_forest_persistent_get_historical_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_get_historical_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let initial_batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, initial_batch).unwrap();
        let update_batch = generate_tree_update_batch(BATCH_SIZE);
        setup.forest.update_tree(lineage, 1, update_batch).unwrap();

        let keys = generate_test_keys_sequential(10);
        let tree = TreeId::new(lineage, version);
        (setup, keys, tree)
    },
    |b: &mut criterion::Bencher, (setup, keys, tree): &(ForestSetup<_>, Vec<Word>, TreeId)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(setup.forest.get(*tree, *key).unwrap());
            }
        })
    },
}

// Measures `entry_count` on the latest version of a tree.
benchmark_with_setup_data! {
    large_smt_forest_persistent_entry_count_current_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_entry_count_current_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, batch).unwrap();
        let tree = TreeId::new(lineage, version);
        (setup, tree)
    },
    |b: &mut criterion::Bencher, (setup, tree): &(ForestSetup<_>, TreeId)| {
        b.iter(|| {
            hint::black_box(setup.forest.entry_count(*tree).unwrap());
        })
    }
}

// Measures `entry_count` on a historical version of a tree.
benchmark_with_setup_data! {
    large_smt_forest_persistent_entry_count_historical_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "large_smt_forest_persistent_entry_count_historical_tree",
    || {
        let mut setup = ForestSetup::new_persistent();
        let initial_batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;
        setup.forest.add_lineage(lineage, version, initial_batch).unwrap();
        let update_batch = generate_tree_update_batch(BATCH_SIZE);
        setup.forest.update_tree(lineage, version + 1, update_batch).unwrap();
        let tree = TreeId::new(lineage, version);
        (setup, tree)
    },
    |b: &mut criterion::Bencher, (setup, tree): &(ForestSetup<_>, TreeId)| {
        b.iter(|| {
            hint::black_box(setup.forest.entry_count(*tree).unwrap());
        })
    },
}

// Roughly equivalent to large_smt::large_smt_insert_batch_to_empty_tree in functionality.
benchmark_batch! {
    large_smt_forest_persistent_add_lineage,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;

        b.iter_batched(
            || {
                let batch = generate_tree_update_batch(entry_count);
                let setup = ForestSetup::new_persistent();
                (setup, batch)
            },
            |(mut setup, batch)| {
                setup.forest.add_lineage(lineage, version, batch).unwrap()
            },
            BatchSize::LargeInput
        )
    },
    |size| Some(criterion::Throughput::Elements(size as u64))
}

// Roughly equivalent to large_smt::large_smt_insert_batch_to_populated_tree in functionality.
benchmark_batch! {
    large_smt_forest_persistent_update_tree,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let initial_batch = generate_tree_update_batch(BATCH_SIZE);
        let lineage = LineageId::new([0x42; 32]);
        let version = 0;

        b.iter_batched(
            || {
                let mut setup = ForestSetup::new_persistent();
                setup.forest.add_lineage(lineage, version, initial_batch.clone()).unwrap();
                let batch = generate_tree_update_batch(entry_count);
                (setup, batch)
            },
            |(mut setup, batch)| {
                setup.forest.update_tree(lineage, version + 1, batch).unwrap();
            },
            BatchSize::LargeInput
        )
    },
    |size| Some(criterion::Throughput::Elements(size as u64))
}

// Benchmarks the addition of multiple lineages in a single batch through repeated calls to
// `add_lineage` and thereby provides a point of comparison for the actual parallel `add_lineage`
// implementation.
benchmark_batch! {
    large_smt_forest_persistent_add_lineages_sequential,
    &[10, 100, 1000],
    |b: &mut criterion::Bencher, lineage_count: usize| {
        let lineages = generate_lineages(lineage_count);

        b.iter_batched(
            || {
                let setup = ForestSetup::new_persistent();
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
            },
            BatchSize::LargeInput
        )
    },
    |size| Some(criterion::Throughput::Elements(size as u64))
}

// Benchmarks the addition of multiple lineages in a single batch.
benchmark_batch! {
    large_smt_forest_persistent_add_lineages,
    &[10, 100, 1000],
    |b: &mut criterion::Bencher, lineage_count: usize| {
        let lineages = generate_lineages(lineage_count);

        b.iter_batched(
            || {
                let setup = ForestSetup::new_persistent();
                let batch = generate_forest_update_batch(&lineages, BATCH_SIZE);
                (setup, batch)
            },
            |(mut setup, batch)| {
                hint::black_box(setup.forest.add_lineages(0, batch).unwrap())
            },
            BatchSize::LargeInput
        )
    },
    |size| Some(criterion::Throughput::Elements(size as u64))
}

// Has no direct equivalent in the large smt, but should be broadly equivalent work-wise to the
// large_smt_forest_persistent_update_tree above in time as we try and do as much in parallel as
// possible.
benchmark_batch! {
    large_smt_forest_persistent_update_forest,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        let initial_batch = generate_tree_update_batch(100);
        let lineages = generate_lineages(TREES_PER_BATCH);

        b.iter_batched(
            || {
                let mut setup = ForestSetup::new_persistent();
                let version = 0;
                for lineage in &lineages {
                    setup.forest.add_lineage(*lineage, version, initial_batch.clone()).unwrap();
                }

                let batch = generate_forest_update_batch(&lineages, entry_count);

                (setup, batch)
            },
            |(mut setup, batch)| {
                hint::black_box(setup.forest.update_forest(1, batch).unwrap())
            },
            BatchSize::LargeInput
        )
    },
    |size| Some(criterion::Throughput::Elements(size as u64))
}

// Keep a common 24-byte prefix across the publication fixture.
fn publication_lineage(id: usize) -> LineageId {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&(id as u64).to_be_bytes());
    LineageId::new(bytes)
}

fn publication_rss() -> Option<(usize, usize)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib = |field| {
        status
            .lines()
            .find(|line| line.starts_with(field))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    };
    Some((kib("VmHWM:")?, kib("VmRSS:")?))
}

const PUBLICATION_WARMUP: u64 = 50;
const SPARSE_RESET_INTERVAL: u64 = 1_000;

struct PublicationFixture {
    forest: LargeSmtForest<ForestPersistentBackend>,
    reader: LargeSmtForest<<ForestPersistentBackend as Backend>::Reader>,
    pinned: Vec<LargeSmtForest<<ForestPersistentBackend as Backend>::Reader>>,
    version: u64,
    _dir: tempfile::TempDir,
}

impl PublicationFixture {
    fn new(count: usize, updates: usize, pins: usize) -> Self {
        let query = publication_lineage(0);
        let key = Word::from([1u32, 0, 0, 0]);
        let dir = tempfile::tempdir().unwrap();
        let backend =
            ForestPersistentBackend::load(PersistentBackendConfig::new(dir.path()).unwrap())
                .unwrap();
        let config = ForestConfig::default().with_max_history_versions(50);
        let mut forest = LargeSmtForest::with_config(backend, config).unwrap();
        // Seed empty metadata in bounded batches. Populate the permanent query tree
        // and keep a predecessor that every measured cutoff can open.
        for start in (0..count).step_by(2048) {
            let mut batch = SmtForestUpdateBatch::empty();
            for id in start..(start + 2048).min(count) {
                batch.operations(publication_lineage(id));
            }
            if start == 0 {
                batch.operations(query).add_insert(key, key);
            }
            forest.add_lineages(0, batch).unwrap();
        }
        forest
            .update_tree(
                query,
                u64::MAX,
                SmtUpdateBatch::from([(key, Word::from([2u32, 0, 0, 0]))].into_iter()),
            )
            .unwrap();
        let reader = forest.reader().unwrap();

        let mut fixture = Self {
            forest,
            reader,
            pinned: Vec::new(),
            version: 0,
            _dir: dir,
        };
        for _ in 0..PUBLICATION_WARMUP {
            fixture.step(count, updates, pins);
        }
        fixture
    }

    fn step(&mut self, count: usize, updates: usize, pins: usize) -> [Duration; 6] {
        let key = Word::from([1u32, 0, 0, 0]);
        self.version += 1;
        let mut batch = SmtForestUpdateBatch::empty();
        let value = Word::from([self.version as u32, 1, 0, 0]);
        for offset in 0..updates {
            let id = 1 + (((self.version as usize - 1) * updates + offset) % (count - 1));
            batch.operations(publication_lineage(id)).add_insert(key, value);
        }
        let start = Instant::now();
        self.forest.update_forest(self.version, batch).unwrap();
        let updated = Instant::now();
        hint::black_box(self.forest.truncate_and_count(self.version.saturating_sub(50)));
        let pruned = Instant::now();
        let next = self.forest.reader().unwrap();
        let published = Instant::now();
        hint::black_box(next.open(TreeId::new(publication_lineage(0), self.version), key).unwrap());
        let opened = Instant::now();
        let previous = std::mem::replace(&mut self.reader, next);
        let slot = ((self.version - 1) % 50) as usize;
        if slot < pins {
            if self.pinned.len() == slot {
                self.pinned.push(previous);
            } else {
                self.pinned[slot] = previous;
            }
        } else {
            drop(previous);
        }
        let retired = Instant::now();
        [
            updated - start,
            pruned - updated,
            published - pruned,
            opened - published,
            retired - opened,
            retired - start,
        ]
    }
}

fn persistent_history_publication(c: &mut Criterion) {
    // Fixed-step runs report their own phase means. Use one fresh process per exact case so
    // the process high-water mark belongs to that fixture alone.
    let fixed = std::env::var("MIDEN_FOREST_BENCH_STEPS").ok().map(|value| {
        assert!(
            std::env::args().any(|arg| arg == "--test"),
            "MIDEN_FOREST_BENCH_STEPS requires Criterion --test mode"
        );
        value.parse::<core::num::NonZeroU64>().expect("positive step count").get()
    });

    for (count, updates) in [(64, 8), (131072, 0), (131072, 16), (131072, 128), (131072, 4096)] {
        for pins in [0, 4] {
            let name = format!("persistent_history_publication/{count}_{updates}_pinned_{pins}");
            let sparse = matches!(updates, 16 | 128);
            let mut fixture: Option<PublicationFixture> = None;
            c.bench_function(&name, |b| {
                b.iter_custom(|iters| {
                    let n = fixed.unwrap_or(iters);
                    let mut sums = [Duration::ZERO; 6];
                    for _ in 0..n {
                        // At 128 updates, step 1,024 would revisit the first mutable lineage.
                        // Reset inside the loop because a single sample can cross that boundary.
                        if sparse
                            && fixture.as_ref().is_some_and(|f| f.version == SPARSE_RESET_INTERVAL)
                        {
                            fixture = None;
                        }
                        let fixture = fixture
                            .get_or_insert_with(|| PublicationFixture::new(count, updates, pins));
                        debug_assert!(!sparse || (fixture.version as usize + 1) * updates < count);
                        for (sum, time) in sums.iter_mut().zip(fixture.step(count, updates, pins)) {
                            *sum += time;
                        }
                    }
                    if fixed.is_some() {
                        eprintln!(
                            "{name} steps={n} mean_ns[update,prune,publish,open,retire,total]={:?}",
                            sums.map(|d| d.as_nanos() / u128::from(n))
                        );
                    }
                    sums[5]
                });
                if fixed.is_some() {
                    fixture.as_mut().unwrap().pinned.clear();
                    eprintln!("{name} (peak_kib,after_pins_kib)={:?}", publication_rss());
                }
            });
        }
    }
}

// BENCHMARK RUNS
// ================================================================================================

criterion_group!(
    large_smt_forest_persistent_group,
    persistent_history_publication,
    large_smt_forest_persistent_open_full_tree,
    large_smt_forest_persistent_open_historical_tree,
    large_smt_forest_persistent_get_full_tree,
    large_smt_forest_persistent_get_historical_tree,
    large_smt_forest_persistent_entry_count_current_tree,
    large_smt_forest_persistent_entry_count_historical_tree,
    large_smt_forest_persistent_entries_current_tree,
    large_smt_forest_persistent_entries_historical_tree,
    large_smt_forest_persistent_add_lineage,
    large_smt_forest_persistent_add_lineages_sequential,
    large_smt_forest_persistent_add_lineages,
    large_smt_forest_persistent_update_tree,
    large_smt_forest_persistent_update_forest,
);

criterion_main!(large_smt_forest_persistent_group);
