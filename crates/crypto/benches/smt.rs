//! Construction, reads and individual inserts for Smt and SimpleSmt.
//! See smt_summary for batch mutation computation, application and reversion.

use std::hint;

use criterion::{Criterion, criterion_group, criterion_main};
use miden_crypto::{
    Felt, ONE, Word,
    merkle::smt::{LeafIndex, SimpleSmt, Smt, SmtLeaf, SubtreeLeaf, build_subtree_for_bench},
};

mod common;
use common::*;

// === Test Data Generation ===
use crate::{
    config::{DEFAULT_MEASUREMENT_TIME, DEFAULT_SAMPLE_SIZE},
    data::{
        generate_simple_smt_entries_sequential as generate_simple_smt_entries,
        generate_smt_entries_mixed, generate_smt_entries_sequential as generate_smt_entries,
        generate_test_keys_sequential as generate_test_keys, generate_value, generate_word,
    },
};

// === Full Smt Benchmarks ===

// Smt::new() tree creation
benchmark_with_setup! {
    smt_new,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "new",
    || {},
    |b: &mut criterion::Bencher| {
        b.iter(|| {
            // Prevent dead code elimination of tree creation
            hint::black_box(Smt::new());
        })
    },
}

// Smt get_value operations
benchmark_with_setup_data! {
    smt_get_value,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "get_value",
    || {
        let entries = generate_smt_entries(256);
        let keys: Vec<Word> = generate_test_keys(100);
        let smt = Smt::with_entries(entries).unwrap();
        (smt, keys)
    },
    |b: &mut criterion::Bencher, (smt, keys): &(Smt, Vec<Word>)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(smt.get_value(key));
            }
        })
    },
}

// Smt insert operations with multiple input sizes
benchmark_batch! {
    smt_insert,
    &[1, 16, 32, 64, 128],
    |b: &mut criterion::Bencher, insert_count: usize| {
        let mut entries = generate_smt_entries(256 + insert_count);
        let inserts = entries.split_off(256);
        let tree = Smt::with_entries(entries).unwrap();

        b.iter_batched_ref(
            || tree.clone(),
            |smt| {
                for &(key, value) in &inserts {
                    smt.insert(key, value).unwrap();
                }
                smt.root()
            },
            criterion::BatchSize::LargeInput,
        )
    },
}

// Smt open operations (proof generation)
benchmark_with_setup_data! {
    smt_open,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "open",
    || {
        let entries = generate_smt_entries(256);
        let keys = generate_test_keys(10);
        let smt = Smt::with_entries(entries).unwrap();
        (smt, keys)
    },
    |b: &mut criterion::Bencher, (smt, keys): &(Smt, Vec<Word>)| {
        b.iter(|| {
            for key in keys {
                hint::black_box(smt.open(key));
            }
        })
    },
}

// Smt num_leaves and num_entries accessors
benchmark_with_setup_data! {
    smt_counters,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "counters",
    || {
        let entries = generate_smt_entries(512);
        Smt::with_entries(entries).unwrap()
    },
    |b: &mut criterion::Bencher, smt: &Smt| {
        b.iter(|| {
            hint::black_box(smt.num_leaves());
            hint::black_box(smt.num_entries());
        })
    },
}

// Multi-size Smt tree creation
benchmark_multi! {
    smt_creation_sizes,
    "creation-sizes",
    &[16, 64, 256, 1024, 4096, 65536, 1_048_576],
    |b: &mut criterion::Bencher, num_entries: &usize| {
        b.iter_batched(
            || {
                if *num_entries <= 4096 {
                    generate_smt_entries(*num_entries)
                } else {
                    // Use mixed pattern for larger datasets to be more realistic
                    generate_smt_entries_mixed(*num_entries)
                }
            },
            |entries| {
                Smt::with_entries(hint::black_box(entries)).unwrap()
            },
            criterion::BatchSize::SmallInput,
        )
    }
}

// === SimpleSmt Benchmarks ===

// SimpleSmt::new() tree creation
benchmark_with_setup! {
    simple_smt_new,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "new",
    || {},
    |b: &mut criterion::Bencher| {
        b.iter(|| {
            // Prevent dead code elimination of tree creation
            hint::black_box(SimpleSmt::<32>::new().unwrap());
        })
    },
}

// SimpleSmt::with_leaves() tree creation with initial data
benchmark_with_setup_data! {
    simple_smt_with_leaves,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "with_leaves",
    || {
        generate_simple_smt_entries(256)
    },
    |b: &mut criterion::Bencher, entries: &Vec<(u64, Word)>| {
        b.iter(|| {
            // Prevent dead code elimination of tree creation with leaves
            hint::black_box(SimpleSmt::<32>::with_leaves(entries.clone()).unwrap());
        })
    },
}

// SimpleSmt get_leaf operations
benchmark_with_setup_data! {
    simple_smt_get_leaf,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "get_leaf",
    || {
        let entries = generate_simple_smt_entries(256);
        let indices: Vec<LeafIndex<32>> = (0..100)
            .map(|i| LeafIndex::<32>::new(i).unwrap())
            .collect();
        let smt = SimpleSmt::<32>::with_leaves(entries).unwrap();
        (smt, indices)
    },
    |b: &mut criterion::Bencher, (smt, indices): &(SimpleSmt<32>, Vec<LeafIndex<32>>)| {
        b.iter(|| {
            for index in indices {
                hint::black_box(smt.get_leaf(index));
            }
        })
    },
}

// SimpleSmt insert operations with multiple input sizes
benchmark_batch! {
    simple_smt_insert,
    &[1, 16, 32, 64, 128],
    |b: &mut criterion::Bencher, insert_count: usize| {
        let mut entries = generate_simple_smt_entries(256 + insert_count);
        let inserts: Vec<_> = entries.drain(256..)
            .map(|(index, value)| (LeafIndex::new(index).unwrap(), value))
            .collect();
        let tree = SimpleSmt::<32>::with_leaves(entries).unwrap();

        b.iter_batched_ref(
            || tree.clone(),
            |smt| {
                for &(index, value) in &inserts {
                    smt.insert(index, value);
                }
                smt.root()
            },
            criterion::BatchSize::LargeInput,
        )
    },
}

// SimpleSmt open operations
benchmark_with_setup_data! {
    simple_smt_open,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "open",
    || {
        let entries = generate_simple_smt_entries(256);
        let indices: Vec<LeafIndex<32>> = (0..10)
            .map(|i| LeafIndex::<32>::new(i).unwrap())
            .collect();
        let smt = SimpleSmt::<32>::with_leaves(entries).unwrap();
        (smt, indices)
    },
    |b: &mut criterion::Bencher, (smt, indices): &(SimpleSmt<32>, Vec<LeafIndex<32>>)| {
        b.iter(|| {
            for index in indices {
                hint::black_box(smt.open(index));
            }
        })
    },
}

// SimpleSmt leaves iteration
benchmark_with_setup_data! {
    simple_smt_leaves,
    DEFAULT_MEASUREMENT_TIME,
    DEFAULT_SAMPLE_SIZE,
    "leaves",
    || {
        let entries = generate_simple_smt_entries(256);
        SimpleSmt::<32>::with_leaves(entries).unwrap()
    },
    |b: &mut criterion::Bencher, smt: &SimpleSmt<32>| {
        b.iter(|| {
            // Prevent dead code elimination of leaves counting
            hint::black_box(smt.leaves().count());
        })
    },
}

// === SMT Subtree Benchmarks ===

const PAIR_COUNTS: [u64; 5] = [1, 64, 128, 192, 256];

// SMT subtree construction with even distribution
benchmark_multi! {
    smt_subtree_even,
    "subtree8-even",
    &PAIR_COUNTS,
    |b: &mut criterion::Bencher, &pair_count: &u64| {
        let mut seed = [0u8; 32];

        b.iter_batched(
            || {
                let entries: Vec<(Word, Word)> = (0..pair_count)
                    .map(|n| {
                        // A single depth-8 subtree can have a maximum of 255 leaves.
                        let leaf_index = ((n as f64 / pair_count as f64) * 255.0) as u64;
                        let key = Word::new([
                            generate_value(&mut seed),
                            ONE,
                            Felt::new_unchecked(n),
                            Felt::new_unchecked(leaf_index),
                        ]);
                        let value = generate_word(&mut seed);
                        (key, value)
                    })
                    .collect();

                let mut leaves: Vec<_> = entries
                    .iter()
                    .map(|(key, value)| {
                        let leaf = SmtLeaf::new_single(*key, *value);
                        let col = leaf.index().position();
                        let hash = leaf.hash();
                        SubtreeLeaf { col, hash }
                    })
                    .collect();
                leaves.sort();
                leaves.dedup_by_key(|leaf| leaf.col);
                leaves
            },
            |leaves| {
                let (subtree, _) = build_subtree_for_bench(
                    hint::black_box(leaves),
                    hint::black_box(8),  // SMT_DEPTH
                    hint::black_box(8),   // SMT_DEPTH
                );
                assert!(!subtree.is_empty());
            },
            criterion::BatchSize::SmallInput,
        );
    }
}

// SMT subtree construction with random distribution
benchmark_multi! {
    smt_subtree_random,
    "subtree8-rand",
    &PAIR_COUNTS,
    |b: &mut criterion::Bencher, &pair_count: &u64| {
        let mut seed = [0u8; 32];

        b.iter_batched(
            || {
                let entries: Vec<(Word, Word)> = (0..pair_count)
                    .map(|i| {
                        let leaf_index: u8 = generate_value(&mut seed);
                        let key = Word::new([ONE, ONE, Felt::new_unchecked(i), Felt::new_unchecked(leaf_index as u64)]);
                        let value = generate_word(&mut seed);
                        (key, value)
                    })
                    .collect();

                let mut leaves: Vec<_> = entries
                    .iter()
                    .map(|(key, value)| {
                        let leaf = SmtLeaf::new_single(*key, *value);
                        let col = leaf.index().position();
                        let hash = leaf.hash();
                        SubtreeLeaf { col, hash }
                    })
                    .collect();
                leaves.sort();
                leaves.dedup_by_key(|leaf| leaf.col);
                leaves
            },
            |leaves| {
                let (subtree, _) = build_subtree_for_bench(
                    hint::black_box(leaves),
                    hint::black_box(8),  // SMT_DEPTH
                    hint::black_box(8),   // SMT_DEPTH
                );
                assert!(!subtree.is_empty());
            },
            criterion::BatchSize::SmallInput,
        );
    }
}

// === Benchmark Group Configuration ===

criterion_group!(
    smt_benchmark_group,
    // Full Smt benchmarks
    smt_new,
    smt_get_value,
    smt_insert,
    smt_open,
    smt_counters,
    smt_creation_sizes,
    // SimpleSmt benchmarks
    simple_smt_new,
    simple_smt_with_leaves,
    simple_smt_get_leaf,
    simple_smt_insert,
    simple_smt_open,
    simple_smt_leaves,
    // SMT subtree benchmarks
    smt_subtree_even,
    smt_subtree_random,
);

criterion_main!(smt_benchmark_group);
