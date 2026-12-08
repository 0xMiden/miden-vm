use std::{hint, iter::empty};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use miden_crypto::{
    Felt, Word,
    merkle::{
        EmptySubtreeRoots, NodeIndex,
        smt::{InnerNode, LargeSmt, RocksDbConfig, RocksDbStorage, SMT_DEPTH, Subtree},
    },
};
use rand::RngExt;

mod common;

use crate::common::{
    config::{DEFAULT_MEASUREMENT_TIME, DEFAULT_SAMPLE_SIZE},
    data::{generate_smt_entries_sequential, generate_test_keys_sequential},
};

// SUBTREE SERIALIZATION BENCHMARKS
// ================================================================================================

const ROOT_DEPTH: u8 = 24;
const SUBTREE_DEPTH: u8 = 8;

fn create_dense_subtree() -> Subtree {
    let mut rng = rand::rng();
    let root_index = NodeIndex::new(ROOT_DEPTH, 0).unwrap();
    let mut subtree = Subtree::new(root_index);

    for relative_depth in (1..SUBTREE_DEPTH).rev() {
        let depth = ROOT_DEPTH + relative_depth;
        let nodes_at_depth = 1u64 << (relative_depth - 1);
        let first_value = nodes_at_depth;

        for offset in 0..nodes_at_depth {
            let idx = NodeIndex::new(depth, first_value + offset).unwrap();
            let left = rng.random();
            let right = rng.random();
            subtree.insert_inner_node(idx, InnerNode { left, right });
        }
    }
    subtree
}

fn create_sparse_subtree() -> Subtree {
    let root_index = NodeIndex::new(ROOT_DEPTH, 0).unwrap();
    let mut subtree = Subtree::new(root_index);

    let mut child_hash: Word = Word::new([
        Felt::new_unchecked(1),
        Felt::new_unchecked(1),
        Felt::new_unchecked(1),
        Felt::new_unchecked(1),
    ]);
    let mut current_idx = NodeIndex::new(ROOT_DEPTH + SUBTREE_DEPTH - 1, 0).unwrap();

    for _ in 0..SUBTREE_DEPTH {
        let depth = current_idx.depth();
        let empty_hash = *EmptySubtreeRoots::entry(SMT_DEPTH, depth + 1);
        let node = InnerNode { left: child_hash, right: empty_hash };
        child_hash = node.hash();
        subtree.insert_inner_node(current_idx, node);
        current_idx = current_idx.parent();
    }
    subtree
}

benchmark_with_setup_data! {
    subtree_serialize_dense,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "serialize_dense",
    create_dense_subtree,
    |b: &mut criterion::Bencher, subtree: &Subtree| {
        b.iter(|| hint::black_box(subtree.to_vec()))
    },
}

benchmark_with_setup_data! {
    subtree_deserialize_dense,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "deserialize_dense",
    || {
        let subtree = create_dense_subtree();
        (subtree.root_index(), subtree.to_vec())
    },
    |b: &mut criterion::Bencher, (root_index, bytes): &(NodeIndex, Vec<u8>)| {
        b.iter(|| hint::black_box(Subtree::from_vec(*root_index, bytes).unwrap()))
    },
}

benchmark_with_setup_data! {
    subtree_serialize_sparse,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "serialize_sparse",
    create_sparse_subtree,
    |b: &mut criterion::Bencher, subtree: &Subtree| {
        b.iter(|| hint::black_box(subtree.to_vec()))
    },
}

benchmark_with_setup_data! {
    subtree_deserialize_sparse,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "deserialize_sparse",
    || {
        let subtree = create_sparse_subtree();
        (subtree.root_index(), subtree.to_vec())
    },
    |b: &mut criterion::Bencher, (root_index, bytes): &(NodeIndex, Vec<u8>)| {
        b.iter(|| hint::black_box(Subtree::from_vec(*root_index, bytes).unwrap()))
    },
}

// ROCKSDB STORAGE BENCHMARKS
// ================================================================================================

// CodSpeed covers both storage backends for opens, mutation computation and application,
// and inserts into populated trees. Keep the larger read fixture and RocksDB-specific cases.
benchmark_with_setup_data! {
    large_smt_open_in_large_tree,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "rocksdb_smt_open_in_large_tree",
    || {
        let entries = generate_smt_entries_sequential(10_000);
        let keys = generate_test_keys_sequential(10);
        let temp_dir = tempfile::TempDir::new().unwrap();
        let storage = RocksDbStorage::open(RocksDbConfig::new(temp_dir.path())).unwrap();
        let smt = LargeSmt::with_entries(storage, entries).unwrap();
        (smt, keys, temp_dir)
    },
    |b: &mut criterion::Bencher, (smt, keys, _temp_dir): &(LargeSmt<RocksDbStorage>, Vec<Word>, tempfile::TempDir)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(smt.open(key));
            }
        })
    },
}

benchmark_with_setup_data! {
    large_smt_clone,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "rocksdb_smt_clone",
    || {
        let entries = generate_smt_entries_sequential(10_000);
        let temp_dir = tempfile::TempDir::new().unwrap();
        let storage = RocksDbStorage::open(RocksDbConfig::new(temp_dir.path())).unwrap();
        let smt = LargeSmt::with_entries(storage, entries).unwrap();
        (smt, temp_dir)
    },
    |b: &mut criterion::Bencher, (smt, _temp_dir): &(LargeSmt<RocksDbStorage>, tempfile::TempDir)| {
        // iter_batched drops the returned clone after the timed section, keeping the
        // RocksDbStorage::drop flush out of the measurement.
        b.iter_batched(|| (), |_| hint::black_box(smt.clone()), BatchSize::SmallInput)
    },
}

benchmark_batch! {
    large_smt_apply_mutations_with_reversion,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, entry_count: usize| {
        // Split one sequence so even the smallest batch inserts entirely new keys.
        let mut entries = generate_smt_entries_sequential(256 + entry_count);
        let inserts = entries.split_off(256);
        b.iter_batched(
            || {
                let dir = tempfile::tempdir().unwrap();
                let storage = RocksDbStorage::open(RocksDbConfig::new(dir.path())).unwrap();
                let smt = LargeSmt::with_entries(storage, entries.clone()).unwrap();
                let mutations = smt.compute_mutations(inserts.iter().copied()).unwrap();
                assert_ne!(mutations.root(), smt.root());
                (smt, dir, mutations)
            },
            |(mut smt, dir, mutations)| {
                let undo = smt.apply_mutations_with_reversion(mutations).unwrap();
                // Criterion drops the database and its directory after timing.
                (smt, dir, undo)
            },
            BatchSize::PerIteration,
        )
    },
}

benchmark_batch! {
    large_smt_insert_batch_to_empty_tree,
    &[100, 1_000, 10_000],
    |b: &mut criterion::Bencher, insert_count: usize| {
        let batch = generate_smt_entries_sequential(insert_count);
        b.iter_batched(
            || {
                let dir = tempfile::tempdir().unwrap();
                let storage = RocksDbStorage::open(RocksDbConfig::new(dir.path())).unwrap();
                let smt = LargeSmt::with_entries(storage, empty()).unwrap();
                (smt, dir, batch.clone())
            },
            |(mut smt, dir, batch)| {
                smt.insert_batch(batch).unwrap();
                (smt, dir)
            },
            BatchSize::PerIteration,
        )
    },
}

// BENCHMARK GROUPS
// ================================================================================================

criterion_group!(
    large_smt_benchmark_group,
    large_smt_open_in_large_tree,
    large_smt_clone,
    large_smt_apply_mutations_with_reversion,
    large_smt_insert_batch_to_empty_tree,
);

criterion_group!(
    subtree_benchmark_group,
    subtree_serialize_dense,
    subtree_deserialize_dense,
    subtree_serialize_sparse,
    subtree_deserialize_sparse,
);

criterion_main!(large_smt_benchmark_group, subtree_benchmark_group);
