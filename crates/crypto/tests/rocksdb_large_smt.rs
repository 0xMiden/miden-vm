use miden_crypto::{
    EMPTY_WORD, Felt, ONE, Word, ZERO,
    merkle::{
        InnerNodeInfo, NodeIndex,
        smt::{
            InnerNode, LargeSmt, LargeSmtError, LargeSmtResult, MAX_LEAF_ENTRIES, MemoryStorage,
            RocksDbConfig, RocksDbSnapshotStorage, RocksDbStorage, SMT_DEPTH, SmtLeaf,
            SmtLeafError, SmtStorage, SmtStorageReader, StorageError, StorageUpdates, Subtree,
            SubtreeUpdate,
        },
    },
    utils::Serializable,
};
use rocksdb::{DB, IteratorMode, Options};
use tempfile::TempDir;

const LEAVES_CF: &str = "leaves";
const SUBTREE_CFS: [&str; 6] = ["st16", "st24", "st32", "st40", "st48", "st56"];
const ROCKSDB_CFS: [&str; 9] = [
    "in_mem_depth",
    "leaves",
    "st16",
    "st24",
    "st32",
    "st40",
    "st48",
    "st56",
    "metadata",
];

/// Keep the directory alive until the last storage handle has flushed on drop.
fn open_storage(dir: &TempDir) -> RocksDbStorage {
    RocksDbStorage::open(RocksDbConfig::new(dir.path())).unwrap()
}

fn generate_entries(pair_count: usize) -> Vec<(Word, Word)> {
    (0..pair_count)
        .map(|i| {
            let key = Word::new([
                ONE,
                ONE,
                Felt::new_unchecked(i as u64),
                Felt::new_unchecked(i as u64 % 1000),
            ]);
            let value = Word::new([ONE, ONE, ONE, Felt::new_unchecked(i as u64)]);
            (key, value)
        })
        .collect()
}

fn open_raw_db(path: &std::path::Path) -> DB {
    let opts = Options::default();
    DB::open_cf(&opts, path, ROCKSDB_CFS).expect("failed to open raw RocksDB handle")
}

fn set_raw_counts(path: &std::path::Path, leaf_count: u64, entry_count: u64) {
    let db = open_raw_db(path);
    let cf = db.cf_handle("metadata").expect("metadata column family missing");
    db.put_cf(cf, b"leaf_count", leaf_count.to_be_bytes()).unwrap();
    db.put_cf(cf, b"entry_count", entry_count.to_be_bytes()).unwrap();
}

fn corrupt_leaf_value(path: &std::path::Path, leaf_index: u64) {
    let db = open_raw_db(path);
    let cf = db.cf_handle(LEAVES_CF).expect("leaves column family missing");
    db.put_cf(cf, leaf_index.to_be_bytes(), b"not a valid leaf")
        .expect("failed to corrupt leaf value");
}

/// Writes a leaf row directly. The storage API removes empty leaves; older versions stored them.
fn write_raw_leaf(path: &std::path::Path, leaf_index: u64, leaf: &SmtLeaf) {
    let db = open_raw_db(path);
    let cf = db.cf_handle(LEAVES_CF).expect("leaves column family missing");
    db.put_cf(cf, leaf_index.to_be_bytes(), leaf.to_bytes()).unwrap();
}

fn corrupt_first_subtree_value(path: &std::path::Path) {
    let db = open_raw_db(path);

    for cf_name in SUBTREE_CFS {
        let cf = db.cf_handle(cf_name).expect("subtree column family missing");
        if let Some(result) = db.iterator_cf(cf, IteratorMode::Start).next() {
            let (key, _value) = result.expect("failed to read subtree entry");
            db.put_cf(cf, key, b"not a valid subtree")
                .expect("failed to corrupt subtree value");
            return;
        }
    }

    panic!("expected at least one subtree entry");
}

fn leaf_with_entries(index: u32, count: u32) -> SmtLeaf {
    use miden_crypto::merkle::smt::LeafIndex;

    let entries = (0..count)
        .map(|i| (Word::from([i, 0, 0, index]), Word::new([ONE; 4])))
        .collect();
    SmtLeaf::new(entries, LeafIndex::new(u64::from(index)).unwrap()).unwrap()
}

fn counts(storage: &impl SmtStorageReader) -> (usize, usize) {
    (storage.leaf_count().unwrap(), storage.entry_count().unwrap())
}

#[test]
fn rocksdb_sanity_insert_and_get() {
    let dir = TempDir::new().unwrap();
    let mut smt = LargeSmt::new(open_storage(&dir)).unwrap();

    let key = Word::new([ONE, ONE, ONE, ONE]);
    let val = Word::new([ONE; Word::NUM_ELEMENTS]);

    let prev = smt.insert(key, val).unwrap();
    assert_eq!(prev, EMPTY_WORD);
    assert_eq!(smt.get_value(&key), val);
}

#[test]
fn rocksdb_reader_is_detached_snapshot() {
    fn assert_snapshot_reader(_: &LargeSmt<RocksDbSnapshotStorage>) {}

    let entries = generate_entries(1000);
    let existing_key = entries[10].0;
    let existing_value = entries[10].1;
    let dir = TempDir::new().unwrap();
    let mut smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();

    let reader = smt.reader().unwrap();
    assert_snapshot_reader(&reader);

    let reader_root = reader.root();
    let key = Word::new([ONE, ONE, Felt::new_unchecked(10_000), Felt::new_unchecked(10_000)]);
    let value = Word::new([ONE, ONE, ONE, Felt::new_unchecked(10_000)]);

    assert_eq!(reader.get_value(&key), EMPTY_WORD);

    smt.insert(key, value).unwrap();

    assert_ne!(smt.root(), reader_root);
    assert_eq!(reader.root(), reader_root);
    assert_eq!(reader.get_value(&key), EMPTY_WORD);
    assert_eq!(reader.get_value(&existing_key), existing_value);

    drop(smt);

    assert_eq!(reader.root(), reader_root);
    assert_eq!(reader.get_value(&key), EMPTY_WORD);
    assert_eq!(reader.get_value(&existing_key), existing_value);
}

#[test]
fn rocksdb_persistence_reopen() {
    let entries = generate_entries(1000);
    let (key, value) = entries[0];

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    let root = smt.root();

    let mut inner_nodes: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes.sort_by_key(|info| info.value);
    drop(smt);

    let smt = LargeSmt::load(open_storage(&dir)).unwrap();

    let mut inner_nodes_2: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes_2.sort_by_key(|info| info.value);

    assert_eq!(inner_nodes.len(), inner_nodes_2.len());
    assert_eq!(inner_nodes, inner_nodes_2);
    assert_eq!(smt.root(), root);
    smt.open(&key).verify_presence(&key, &value, &root).unwrap();
}

#[test]
fn rocksdb_persistence_after_insertion() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    let mut smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    let initial_num_leaves = smt.num_leaves();
    let initial_num_entries = smt.num_entries();
    let key = Word::new([ONE, ONE, Felt::new_unchecked(20_000), Felt::new_unchecked(20_000)]);
    let new_value = Word::new([
        Felt::new_unchecked(2),
        Felt::new_unchecked(2),
        Felt::new_unchecked(2),
        Felt::new_unchecked(2),
    ]);
    let previous_value = smt.insert(key, new_value).unwrap();
    assert_eq!(previous_value, EMPTY_WORD);
    assert_eq!(smt.get_value(&key), new_value);
    assert_eq!(smt.num_leaves(), initial_num_leaves + 1);
    assert_eq!(smt.num_entries(), initial_num_entries + 1);
    let root = smt.root();
    let num_leaves = smt.num_leaves();
    let num_entries = smt.num_entries();

    let mut inner_nodes: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes.sort_by_key(|info| info.value);
    drop(smt);

    let smt = LargeSmt::load(open_storage(&dir)).unwrap();

    let mut inner_nodes_2: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes_2.sort_by_key(|info| info.value);

    assert_eq!(inner_nodes.len(), inner_nodes_2.len());
    assert_eq!(inner_nodes, inner_nodes_2);
    assert_eq!(smt.root(), root);
    assert_eq!(smt.num_leaves(), num_leaves);
    assert_eq!(smt.num_entries(), num_entries);
    assert_eq!(smt.get_value(&key), new_value);
}

#[test]
fn rocksdb_persistence_after_insert_batch_with_deletions() {
    // Create a tree with initial entries
    let entries = generate_entries(10_000);
    let unchanged_key = entries[1_500].0;
    let unchanged_value = entries[1_500].1;
    let updated_key = entries[1_501].0;
    let updated_value = Word::new([
        Felt::new_unchecked(3),
        Felt::new_unchecked(3),
        Felt::new_unchecked(3),
        Felt::new_unchecked(3),
    ]);
    let deleted_key = entries[100].0;
    let newly_inserted_key =
        Word::new([ONE, ONE, Felt::new_unchecked(20_000), Felt::new_unchecked(20_000 % 1000)]);
    let newly_inserted_value = Word::new([ONE, ONE, ONE, Felt::new_unchecked(20_000)]);

    let dir = TempDir::new().unwrap();

    let mut smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();

    // Create a batch that includes both insertions and deletions
    let mut batch_entries: Vec<(Word, Word)> = Vec::new();

    // Add new entries
    for i in 20_000..25_000 {
        let key = Word::new([
            ONE,
            ONE,
            Felt::new_unchecked(i as u64),
            Felt::new_unchecked(i as u64 % 1000),
        ]);
        let value = Word::new([ONE, ONE, ONE, Felt::new_unchecked(i as u64)]);
        batch_entries.push((key, value));
    }

    // Update an existing entry that is not deleted below
    batch_entries.push((updated_key, updated_value));

    // Delete some existing entries
    for i in 0..1000 {
        let key = Word::new([
            ONE,
            ONE,
            Felt::new_unchecked(i as u64),
            Felt::new_unchecked(i as u64 % 1000),
        ]);
        batch_entries.push((key, EMPTY_WORD));
    }

    smt.insert_batch(batch_entries).unwrap();
    let root = smt.root();

    let mut inner_nodes: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes.sort_by_key(|info| info.value);
    let num_leaves = smt.num_leaves();
    let num_entries = smt.num_entries();
    drop(smt);

    let smt = LargeSmt::load(open_storage(&dir)).unwrap();

    let mut inner_nodes_2: Vec<InnerNodeInfo> =
        smt.inner_nodes().unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    inner_nodes_2.sort_by_key(|info| info.value);
    let num_leaves_2 = smt.num_leaves();
    let num_entries_2 = smt.num_entries();

    assert_eq!(inner_nodes.len(), inner_nodes_2.len());
    assert_eq!(inner_nodes, inner_nodes_2);
    assert_eq!(num_leaves, num_leaves_2);
    assert_eq!(num_entries, num_entries_2);
    assert_eq!(smt.root(), root, "Tree reconstruction failed - root mismatch after deletions");
    assert_eq!(smt.get_value(&unchanged_key), unchanged_value);
    assert_eq!(smt.get_value(&newly_inserted_key), newly_inserted_value);
    assert_eq!(smt.get_value(&updated_key), updated_value);
    assert_eq!(smt.get_value(&deleted_key), EMPTY_WORD);
}

#[test]
fn rocksdb_load_with_root_validates_correctly() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    let expected_root = smt.root();
    drop(smt);

    // Reopen with the correct expected root
    let smt = LargeSmt::load_with_root(open_storage(&dir), expected_root)
        .expect("Should successfully open with correct root");

    assert_eq!(smt.root(), expected_root);
}

#[test]
fn rocksdb_load_with_root_mismatch_returns_error() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    let actual_root = smt.root();
    drop(smt);

    // Try to reopen with a wrong root
    let wrong_root = Word::new([ONE; 4]);
    assert_ne!(wrong_root, actual_root, "Test requires different roots");

    let result = LargeSmt::load_with_root(open_storage(&dir), wrong_root);

    assert!(result.is_err(), "Should fail with wrong root");
    match result.unwrap_err() {
        LargeSmtError::RootMismatch { expected, actual } => {
            assert_eq!(expected, wrong_root);
            assert_eq!(actual, actual_root);
        },
        other => panic!("Expected RootMismatch error, got {other:?}"),
    }
}

#[test]
fn rocksdb_load_skips_validation() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    let expected_root = smt.root();
    drop(smt);

    // load should succeed
    let smt =
        LargeSmt::load(open_storage(&dir)).expect("Should successfully open without validation");

    assert_eq!(smt.root(), expected_root);
}

#[test]
fn rocksdb_iter_leaves_returns_error_for_corrupt_leaf() {
    let entries = generate_entries(1);
    let leaf_index = entries[0].0[3].as_canonical_u64();

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    drop(smt);

    corrupt_leaf_value(dir.path(), leaf_index);

    let storage = open_storage(&dir);
    let result = storage.iter_leaves().unwrap().collect::<Result<Vec<_>, StorageError>>();

    assert!(
        matches!(result, Err(StorageError::Value(_))),
        "expected corrupt leaf deserialization to fail, got {result:?}",
    );
}

#[test]
fn rocksdb_iter_subtrees_returns_error_for_corrupt_subtree() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    drop(smt);

    corrupt_first_subtree_value(dir.path());

    let storage = open_storage(&dir);
    let result = storage.iter_subtrees().unwrap().collect::<Result<Vec<_>, StorageError>>();

    assert!(
        matches!(result, Err(StorageError::Subtree(_))),
        "expected corrupt subtree deserialization to fail, got {result:?}",
    );
}

#[test]
fn rocksdb_new_fails_on_non_empty_storage() {
    let entries = generate_entries(1000);

    let dir = TempDir::new().unwrap();

    // Create a tree with data
    let smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();
    drop(smt);

    // Reopen storage and try to use new() - should fail
    let result = LargeSmt::new(open_storage(&dir));

    assert!(result.is_err(), "new() should fail on non-empty storage");
    match result.unwrap_err() {
        LargeSmtError::StorageNotEmpty => {},
        other => panic!("Expected StorageNotEmpty error, got {other:?}"),
    }
}

// Tests entry/leaf counts through the full lifecycle of a leaf:
// Empty -> Single -> Multiple -> Single -> Empty
#[test]
fn rocksdb_entry_count_through_leaf_lifecycle() {
    let dir = TempDir::new().unwrap();

    let mut smt = LargeSmt::new(open_storage(&dir)).unwrap();

    // Two keys that map to the same leaf
    let key1 = Word::new([ZERO, ZERO, ZERO, ZERO]);
    let key2 = Word::new([ONE, ZERO, ZERO, ZERO]);
    let value = Word::new([ONE, ONE, ONE, ONE]);

    // Initial state: empty
    assert_eq!(smt.num_entries(), 0);
    assert_eq!(smt.num_leaves(), 0);

    // Add first key: Empty -> Single
    let mutations = smt.compute_mutations([(key1, value)]).unwrap();
    smt.apply_mutations(mutations).unwrap();
    assert_eq!(smt.num_entries(), 1, "should have 1 entry after first insert");
    assert_eq!(smt.num_leaves(), 1, "should have 1 leaf after first insert");

    // Add second key to same leaf: Single -> Multiple
    let mutations = smt.compute_mutations([(key2, value)]).unwrap();
    smt.apply_mutations(mutations).unwrap();
    assert_eq!(smt.num_entries(), 2, "should have 2 entries after second insert");
    assert_eq!(smt.num_leaves(), 1, "should still have 1 leaf (now Multiple)");

    // Remove first key: Multiple -> Single
    let mutations = smt.compute_mutations([(key1, EMPTY_WORD)]).unwrap();
    smt.apply_mutations(mutations).unwrap();
    assert_eq!(smt.num_entries(), 1, "should have 1 entry after removal from Multiple");
    assert_eq!(smt.num_leaves(), 1, "should still have 1 leaf (now Single)");

    // Remove second key: Single -> Empty
    let mutations = smt.compute_mutations([(key2, EMPTY_WORD)]).unwrap();
    smt.apply_mutations(mutations).unwrap();
    assert_eq!(smt.num_entries(), 0, "should have 0 entries after removing all");
    assert_eq!(smt.num_leaves(), 0, "should have 0 leaves after removing all");

    // Verify persistence through the lifecycle
    drop(smt);
    let smt = LargeSmt::load(open_storage(&dir)).unwrap();

    assert_eq!(smt.num_entries(), 0, "persisted entry count should be 0");
    assert_eq!(smt.num_leaves(), 0, "persisted leaf count should be 0");
}

#[test]
fn rocksdb_inner_nodes_match_full_smt() {
    use miden_crypto::merkle::smt::Smt;

    let entries = generate_entries(1000);
    let control_smt = Smt::with_entries(entries.clone()).unwrap();

    let dir = TempDir::new().unwrap();
    let large_smt = LargeSmt::with_entries(open_storage(&dir), entries).unwrap();

    let mut control_nodes: Vec<InnerNodeInfo> = control_smt.inner_nodes().collect();
    let mut rocksdb_nodes: Vec<InnerNodeInfo> = large_smt
        .inner_nodes()
        .unwrap()
        .try_fold(Vec::new(), |mut acc, info| {
            acc.push(info?);
            LargeSmtResult::Ok(acc)
        })
        .unwrap();
    control_nodes.sort_by_key(|info| info.value);
    rocksdb_nodes.sort_by_key(|info| info.value);

    assert_eq!(control_nodes.len(), rocksdb_nodes.len());
    assert_eq!(control_nodes, rocksdb_nodes);
}

#[test]
fn rocksdb_insert_value_at_leaf_capacity() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let key = |i| Word::new([Felt::new_unchecked(i), ZERO, ZERO, ZERO]);
    let value = Word::new([ONE; 4]);
    let entries = (0..MAX_LEAF_ENTRIES as u64).map(|i| (key(i), value)).collect();
    let full_leaf = SmtLeaf::new_multiple(entries).unwrap();
    storage.set_leaves([(0, full_leaf.clone())].into()).unwrap();

    let result = storage.insert_value(0, key(MAX_LEAF_ENTRIES as u64), value);
    assert!(matches!(
        result,
        Err(StorageError::Leaf(SmtLeafError::TooManyLeafEntries { actual }))
            if actual == MAX_LEAF_ENTRIES + 1
    ));
    assert_eq!(storage.get_leaf(0).unwrap(), Some(full_leaf));
    assert_eq!(storage.leaf_count().unwrap(), 1);
    assert_eq!(storage.entry_count().unwrap(), MAX_LEAF_ENTRIES);

    let replacement = Word::new([ONE, ZERO, ZERO, ZERO]);
    assert_eq!(storage.insert_value(0, key(0), replacement).unwrap(), Some(value));
    assert_eq!(storage.get_leaf(0).unwrap().unwrap().get_value(&key(0)), Some(replacement));
}

#[test]
fn storage_rejects_misaddressed_leaf_writes() {
    fn check(storage: &mut impl SmtStorage) {
        let leaf = leaf_with_entries(7, 1);
        let (key, value) = leaf.entries()[0];
        storage.insert_value(7, key, value).unwrap();
        assert!(matches!(storage.insert_value(8, key, value), Err(StorageError::Unsupported(_))));
        assert!(matches!(storage.remove_value(8, key), Err(StorageError::Unsupported(_))));

        let leaves = [(7, leaf_with_entries(7, 2)), (8, leaf.clone())];
        assert!(matches!(
            storage.set_leaves(leaves.clone().into()),
            Err(StorageError::Unsupported(_))
        ));
        // Supplying the count deltas lets RocksDB skip reading the old rows.
        let updates = leaves.map(|(index, leaf)| (index, Some(leaf))).into();
        let batch = StorageUpdates::from_parts(updates, [], 1, 2);
        assert!(matches!(storage.apply(batch), Err(StorageError::Unsupported(_))));

        // Looking only at the first key would accept this leaf under index 7.
        let mixed = SmtLeaf::Multiple(vec![(key, value), (Word::from([1u32, 0, 0, 8]), value)]);
        assert!(matches!(
            storage.set_leaves([(7, mixed)].into()),
            Err(StorageError::Leaf(SmtLeafError::InconsistentMultipleLeafKeys { .. }))
        ));
        assert_eq!(storage.get_leaves(&[7, 8]).unwrap(), [Some(leaf), None]);
        assert_eq!(counts(storage), (1, 1));
    }

    check(&mut MemoryStorage::new());
    let dir = TempDir::new().unwrap();
    check(&mut open_storage(&dir));
}

#[test]
fn storage_readers_reject_a_leaf_under_the_wrong_row_key() {
    use miden_crypto::utils::Serializable;

    fn check(reader: &impl SmtStorageReader) {
        assert!(matches!(reader.get_leaf(8), Err(StorageError::Unsupported(_))));
        assert!(matches!(reader.get_leaves(&[7, 8]), Err(StorageError::Unsupported(_))));
        assert!(matches!(
            reader.iter_leaves().unwrap().next().unwrap(),
            Err(StorageError::Unsupported(_))
        ));
    }

    let leaf = leaf_with_entries(7, 2);
    let mut memory = MemoryStorage::new();
    memory.leaves.insert(8, leaf.clone());
    check(&memory);
    check(&memory.reader().unwrap());

    let dir = TempDir::new().unwrap();
    open_storage(&dir).set_leaves([(8, leaf_with_entries(8, 2))].into()).unwrap();
    {
        let db = open_raw_db(dir.path());
        db.put_cf(db.cf_handle(LEAVES_CF).unwrap(), 8u64.to_be_bytes(), leaf.to_bytes())
            .unwrap();
    }
    let mut storage = open_storage(&dir);
    check(&storage);
    check(&storage.reader().unwrap());
    assert!(matches!(storage.recompute_counts(), Err(StorageError::Unsupported(_))));
    assert_eq!(counts(&storage), (1, 2));
}

#[test]
fn rocksdb_apply_rejects_mismatched_subtree_without_writing() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let root = NodeIndex::new(16, 0).unwrap();
    let word = Word::new([ONE; 4]);
    let node = InnerNode { left: word, right: word };
    let mut subtree = Subtree::new(root);
    subtree.insert_inner_node(root, node.clone());
    storage.set_subtree(&subtree).unwrap();

    let leaf = SmtLeaf::new_single(word, word);
    let leaf_index = leaf.index().position();
    let leaves = [(leaf_index, Some(leaf))].into();
    let subtrees = [
        SubtreeUpdate::Delete { index: root },
        SubtreeUpdate::Store { index: root.sibling(), subtree },
    ];
    let updates = StorageUpdates::from_parts(leaves, subtrees, 1, 1);

    let err = storage.apply(updates).unwrap_err();
    assert!(matches!(err, StorageError::Unsupported(_)), "{err:?}");
    assert!(storage.get_leaf(leaf_index).unwrap().is_none());
    assert_eq!(counts(&storage), (0, 0));
    assert_eq!(storage.get_top_subtree_roots().unwrap(), vec![(root.position(), node.hash())]);
    assert_eq!(storage.get_inner_node(root).unwrap(), Some(node));
    assert!(storage.get_subtree(root.sibling()).unwrap().is_none());
}

#[test]
fn rocksdb_inner_node_depth_bounds() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let node = InnerNode {
        left: Word::new([ONE; 4]),
        right: EMPTY_WORD,
    };

    for depth in [16, SMT_DEPTH - 1] {
        let index = NodeIndex::new(depth, 0).unwrap();
        assert_eq!(storage.set_inner_node(index, node.clone()).unwrap(), None);
        assert_eq!(storage.get_inner_node(index).unwrap(), Some(node.clone()));
        assert_eq!(storage.reader().unwrap().get_inner_node(index).unwrap(), Some(node.clone()));
        assert_eq!(storage.remove_inner_node(index).unwrap(), Some(node.clone()));
    }

    let snapshot = storage.reader().unwrap();
    let unsupported = |result: Result<Option<InnerNode>, StorageError>| {
        assert!(matches!(result, Err(StorageError::Unsupported(_))), "got {result:?}");
    };
    for depth in [15, SMT_DEPTH] {
        let index = NodeIndex::new(depth, 0).unwrap();
        unsupported(storage.get_inner_node(index));
        unsupported(snapshot.get_inner_node(index));
        unsupported(storage.set_inner_node(index, node.clone()));
        unsupported(storage.remove_inner_node(index));
    }
}

#[test]
fn rocksdb_rejects_unsupported_subtree_depths() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let snapshot = storage.reader().unwrap();
    let unsupported = |result: Result<(), StorageError>| {
        assert!(matches!(result, Err(StorageError::Unsupported(_))), "got {result:?}");
    };

    for depth in [8, 20, SMT_DEPTH] {
        let index = NodeIndex::new(depth, 0).unwrap();
        unsupported(storage.get_subtree(index).map(drop));
        unsupported(snapshot.get_subtree(index).map(drop));
        unsupported(storage.get_subtrees(&[index]).map(drop));
        unsupported(snapshot.get_subtrees(&[index]).map(drop));
        unsupported(storage.set_subtree(&Subtree::new(index)));
        unsupported(storage.remove_subtree(index));
    }
}

#[test]
fn rocksdb_batch_reads_preserve_order_and_snapshot() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let top = NodeIndex::new(16, 1).unwrap();
    let sibling = top.sibling();
    let deep = NodeIndex::new(56, 2).unwrap();
    let rows = [
        (top, Word::from([1u32; 4])),
        (sibling, Word::from([2u32; 4])),
        (deep, Word::from([3u32; 4])),
    ];
    for (index, value) in rows {
        storage
            .set_inner_node(index, InnerNode { left: value, right: EMPTY_WORD })
            .unwrap();
    }
    let leaf = leaf_with_entries(7, 1);
    storage.set_leaves([(7, leaf.clone())].into()).unwrap();
    let snapshot = storage.reader().unwrap();
    storage.remove_leaf(7).unwrap();
    storage.remove_subtree(deep).unwrap();

    let leaves = [7, 8, 7];
    assert_eq!(storage.get_leaves(&leaves).unwrap(), [None, None, None]);
    assert_eq!(snapshot.get_leaves(&leaves).unwrap(), [Some(leaf.clone()), None, Some(leaf)]);

    let indices = [deep, sibling, deep.sibling(), top, deep];
    let read = |reader: &dyn SmtStorageReader| {
        reader
            .get_subtrees(&indices)
            .unwrap()
            .into_iter()
            .map(|subtree| {
                subtree.map(|s| {
                    let root = s.root_index();
                    (root, s.get_inner_node(root).expect("stored subtree has a root node").left)
                })
            })
            .collect::<Vec<_>>()
    };
    let [top_row, sibling_row, deep_row] = rows.map(Some);
    assert_eq!(read(&storage), [None, sibling_row, None, top_row, None]);
    assert_eq!(read(&snapshot), [deep_row, sibling_row, None, top_row, deep_row]);
}

#[test]
fn rocksdb_rejects_unsupported_subtree_depth_before_writing_batch() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let root = NodeIndex::new(16, 0).unwrap();
    let invalid = NodeIndex::new(20, 0).unwrap();
    let word = Word::new([ONE; 4]);
    let mut valid = Subtree::new(root);
    valid.insert_inner_node(root, InnerNode { left: word, right: word });
    let err = storage.set_subtrees(vec![valid, Subtree::new(invalid)]).unwrap_err();
    assert!(matches!(err, StorageError::Unsupported(_)), "{err:?}");
    assert!(storage.get_subtree(root).unwrap().is_none());
    assert!(storage.get_top_subtree_roots().unwrap().is_empty());

    for update in [
        SubtreeUpdate::Store {
            index: invalid,
            subtree: Subtree::new(invalid),
        },
        SubtreeUpdate::Delete { index: invalid },
    ] {
        let leaf = SmtLeaf::new_single(word, word);
        let index = leaf.index().position();
        let updates = StorageUpdates::from_parts([(index, Some(leaf))].into(), [update], 1, 1);
        let err = storage.apply(updates).unwrap_err();
        assert!(matches!(err, StorageError::Unsupported(_)), "{err:?}");
        assert!(storage.get_leaf(index).unwrap().is_none());
        assert_eq!(counts(&storage), (0, 0));
    }
}

#[test]
fn rocksdb_direct_leaf_writes_preserve_counts() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    storage
        .set_leaves([(1, leaf_with_entries(1, 1)), (2, leaf_with_entries(2, 4))].into())
        .unwrap();
    assert_eq!(counts(&storage), (2, 5));

    storage
        .set_leaves([(2, leaf_with_entries(2, 1)), (3, leaf_with_entries(3, 2))].into())
        .unwrap();
    assert_eq!(counts(&storage), (3, 4));
    storage.set_leaves(Default::default()).unwrap();
    assert_eq!(counts(&storage), (3, 4));
    assert_eq!(storage.get_leaf(1).unwrap(), Some(leaf_with_entries(1, 1)));

    // An empty leaf removes the row instead of storing a leaf with no entries.
    storage.set_leaves([(2, leaf_with_entries(2, 0))].into()).unwrap();
    assert_eq!(storage.get_leaf(2).unwrap(), None);
    assert_eq!(counts(&storage), (2, 3));

    assert_eq!(storage.remove_leaf(3).unwrap(), Some(leaf_with_entries(3, 2)));
    assert_eq!(counts(&storage), (1, 1));
    assert_eq!(storage.remove_leaf(3).unwrap(), None);
    assert_eq!(counts(&storage), (1, 1));
}

#[test]
fn rocksdb_single_key_edits_count_stored_entries() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let [replaced, removed, inserted] =
        [[1u32, 0, 0, 1], [2, 0, 0, 1], [1, 0, 0, 2]].map(Word::from);
    let value = Word::new([ONE; 4]);

    // Bulk storage can contain zero-valued entries.
    let leaf = SmtLeaf::new_multiple(vec![(replaced, EMPTY_WORD), (removed, EMPTY_WORD)]).unwrap();
    storage.set_leaves([(1, leaf)].into()).unwrap();

    assert_eq!(storage.insert_value(1, replaced, value).unwrap(), Some(EMPTY_WORD));
    assert_eq!(counts(&storage), (1, 2));
    assert_eq!(storage.remove_value(1, removed).unwrap(), Some(EMPTY_WORD));
    assert_eq!(counts(&storage), (1, 1));
    assert_eq!(storage.insert_value(2, inserted, value).unwrap(), None);
    assert_eq!(counts(&storage), (2, 2));
    assert_eq!(storage.remove_value(1, replaced).unwrap(), Some(value));
    assert_eq!(counts(&storage), (1, 1));
    assert_eq!(storage.get_leaf(1).unwrap(), None);
    assert_eq!(storage.get_leaf(2).unwrap(), Some(SmtLeaf::new_single(inserted, value)));
}

#[test]
fn rocksdb_single_key_edits_preserve_rows_on_count_error() {
    let dir = TempDir::new().unwrap();
    let key = Word::from([1u32, 0, 0, 1]);
    let other = Word::from([2u32, 0, 0, 1]);
    let value = Word::new([ONE; 4]);
    let leaf = SmtLeaf::new_single(key, value);
    open_storage(&dir).set_leaves([(1, leaf.clone())].into()).unwrap();

    set_raw_counts(dir.path(), 1, usize::MAX as u64);
    {
        let mut storage = open_storage(&dir);
        assert!(matches!(
            storage.insert_value(1, other, value),
            Err(StorageError::Unsupported(_))
        ));
        assert_eq!(storage.get_leaf(1).unwrap(), Some(leaf.clone()));
        assert_eq!(counts(&storage), (1, usize::MAX));
    }

    set_raw_counts(dir.path(), 1, 0);
    let mut storage = open_storage(&dir);
    assert!(matches!(storage.remove_value(1, key), Err(StorageError::Unsupported(_))));
    assert_eq!(storage.get_leaf(1).unwrap(), Some(leaf));
    assert_eq!(counts(&storage), (1, 0));
}

#[test]
fn rocksdb_set_leaves_preserves_rows_on_count_error() {
    let dir = TempDir::new().unwrap();
    open_storage(&dir).set_leaves([(1, leaf_with_entries(1, 2))].into()).unwrap();

    // The first store reports too few entries to replace two. The second cannot count another leaf.
    for (leaves, entries) in [(1, 1), (usize::MAX, 2)] {
        set_raw_counts(dir.path(), leaves as u64, entries as u64);
        let mut storage = open_storage(&dir);
        let updates = [(1, leaf_with_entries(1, 1)), (2, leaf_with_entries(2, 1))].into();
        assert!(matches!(storage.set_leaves(updates), Err(StorageError::Unsupported(_))));
        assert_eq!(storage.get_leaf(1).unwrap(), Some(leaf_with_entries(1, 2)));
        assert_eq!(storage.get_leaf(2).unwrap(), None);
        assert_eq!(counts(&storage), (leaves, entries));
    }
}

#[test]
fn rocksdb_remove_leaf_preserves_data_on_error() {
    let dir = TempDir::new().unwrap();
    let leaf = leaf_with_entries(1, 2);
    open_storage(&dir).set_leaves([(1, leaf.clone())].into()).unwrap();
    set_raw_counts(dir.path(), 1, 1);
    {
        let mut storage = open_storage(&dir);
        assert!(matches!(storage.remove_leaf(1), Err(StorageError::Unsupported(_))));
        assert_eq!(storage.get_leaf(1).unwrap(), Some(leaf));
        assert_eq!(counts(&storage), (1, 1));
    }

    corrupt_leaf_value(dir.path(), 1);
    let mut storage = open_storage(&dir);
    assert!(matches!(storage.remove_leaf(1), Err(StorageError::Value(_))));
    assert!(matches!(storage.get_leaf(1), Err(StorageError::Value(_))));
    assert_eq!(counts(&storage), (1, 1));
}

#[test]
fn rocksdb_remove_leaf_allows_count_repair_after_an_empty_row() {
    let dir = TempDir::new().unwrap();
    let empty = leaf_with_entries(2, 0);
    let valid = leaf_with_entries(1, 2);
    open_storage(&dir).set_leaves([(1, valid.clone())].into()).unwrap();
    write_raw_leaf(dir.path(), 2, &empty);
    {
        let db = open_raw_db(dir.path());
        let cf = db.cf_handle("metadata").unwrap();
        db.put_cf(cf, b"leaf_count", b"?").unwrap();
    }

    let mut storage = open_storage(&dir);
    assert!(matches!(storage.remove_leaf(1), Err(StorageError::BadValueLen { .. })));
    assert_eq!(storage.get_leaf(1).unwrap(), Some(valid));
    assert_eq!(storage.remove_leaf(2).unwrap(), Some(empty));
    assert_eq!(storage.recompute_counts().unwrap(), (1, 2));
}

#[test]
fn rocksdb_top_subtree_roots_follow_subtree_writes() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let root = NodeIndex::new(16, 3).unwrap();
    let child = root.right_child();
    let word = Word::new([ONE; 4]);
    let node = InnerNode { left: word, right: word };
    let mut subtree = Subtree::new(root);
    subtree.insert_inner_node(root, node.clone());
    subtree.insert_inner_node(child, node.clone());

    storage.set_subtree(&subtree).unwrap();
    assert_eq!(storage.get_top_subtree_roots().unwrap(), vec![(root.position(), node.hash())]);
    assert_eq!(storage.remove_inner_node(root).unwrap(), Some(node.clone()));
    assert!(storage.get_top_subtree_roots().unwrap().is_empty());
    assert_eq!(storage.get_inner_node(child).unwrap(), Some(node));

    storage.set_subtree(&subtree).unwrap();
    storage.set_subtrees(vec![Subtree::new(root)]).unwrap();
    assert!(storage.get_top_subtree_roots().unwrap().is_empty());

    storage.set_subtree(&subtree).unwrap();
    let mut updates = StorageUpdates::new();
    updates.insert_subtree(Subtree::new(root));
    storage.apply(updates).unwrap();
    assert!(storage.get_top_subtree_roots().unwrap().is_empty());
}

#[test]
fn rocksdb_incremental_batch_counts_match_stored_leaves() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let mut memory = MemoryStorage::new();

    let mut first = StorageUpdates::new();
    first.insert_leaf(1, leaf_with_entries(1, 2));
    first.insert_leaf(2, leaf_with_entries(2, 1));
    // An empty leaf is a removal, whether or not a row exists at its index.
    first.insert_leaf(3, leaf_with_entries(3, 0));

    let mut second = StorageUpdates::new();
    second.insert_leaf(1, leaf_with_entries(1, 1));
    second.insert_leaf(2, leaf_with_entries(2, 0));
    second.remove_leaf(9);

    for batch in [first, second] {
        memory.apply(batch.clone()).unwrap();
        storage.apply(batch).unwrap();
        assert_eq!(counts(&storage), counts(&memory));
    }

    drop(storage);
    let storage = open_storage(&dir);
    assert_eq!(counts(&storage), (1, 1));
    assert_eq!(storage.get_leaves(&[1, 2, 3]).unwrap(), memory.get_leaves(&[1, 2, 3]).unwrap());
}

#[test]
fn rocksdb_reads_replaced_leaves_only_when_deriving_counts() {
    let dir = TempDir::new().unwrap();
    open_storage(&dir).set_leaves([(1, leaf_with_entries(1, 1))].into()).unwrap();
    corrupt_leaf_value(dir.path(), 1);

    let mut storage = open_storage(&dir);
    let mut batch = StorageUpdates::new();
    batch.remove_leaf(1);
    batch.insert_leaf(2, leaf_with_entries(2, 1));
    assert!(matches!(storage.apply(batch.clone()), Err(StorageError::Value(_))));
    assert!(matches!(storage.get_leaf(1), Err(StorageError::Value(_))));
    assert_eq!(storage.get_leaf(2).unwrap(), None);
    assert_eq!(counts(&storage), (1, 1));

    // Moving a one-entry leaf changes neither count. Both deltas are now supplied.
    batch.set_leaf_count_delta(0);
    storage.apply(batch).unwrap();
    assert_eq!(storage.get_leaf(1).unwrap(), None);
    assert_eq!(storage.get_leaf(2).unwrap(), Some(leaf_with_entries(2, 1)));
    assert_eq!(counts(&storage), (1, 1));
}

#[test]
fn rocksdb_rejects_unrepresentable_batch_counts_before_writing() {
    let dir = TempDir::new().unwrap();
    let leaf = leaf_with_entries(1, 1);
    open_storage(&dir).set_leaves([(1, leaf.clone())].into()).unwrap();

    let remove = StorageUpdates::from_parts([(1, None)].into(), [], -1, -1);
    let insert = StorageUpdates::from_parts([(2, Some(leaf_with_entries(2, 1)))].into(), [], 1, 1);
    for (stored, batch) in [(0, remove), (usize::MAX, insert)] {
        set_raw_counts(dir.path(), 1, stored as u64);
        let mut storage = open_storage(&dir);
        assert!(matches!(storage.apply(batch), Err(StorageError::Unsupported(_))));
        assert_eq!(counts(&storage), (1, stored));
        assert_eq!(storage.get_leaf(1).unwrap().as_ref(), Some(&leaf));
        assert_eq!(storage.get_leaf(2).unwrap(), None);
    }
}

#[test]
fn rocksdb_recomputes_and_persists_leaf_and_entry_counts() {
    let dir = TempDir::new().unwrap();
    let keys = [[1u32, 0, 0, 1], [2, 0, 0, 1], [3, 0, 0, 2]].map(Word::from);
    let value = Word::new([ONE; 4]);
    let tree = LargeSmt::with_entries(open_storage(&dir), keys.map(|key| (key, value))).unwrap();
    let root = tree.root();
    drop(tree);
    set_raw_counts(dir.path(), 7, 1);

    let mut storage = open_storage(&dir);
    assert_eq!(storage.recompute_counts().unwrap(), (2, 3));
    drop(storage);

    let tree = LargeSmt::load_with_root(open_storage(&dir), root).unwrap();
    assert_eq!((tree.num_leaves(), tree.num_entries()), (2, 3));
}

#[test]
fn rocksdb_recount_preserves_counts_on_a_leaf_decode_error() {
    let dir = TempDir::new().unwrap();
    let mut storage = open_storage(&dir);
    let word = Word::new([ONE; 4]);
    let leaf = SmtLeaf::new_single(word, word);
    let index = leaf.index().position();
    storage.set_leaves([(index, leaf)].into()).unwrap();
    drop(storage);
    corrupt_leaf_value(dir.path(), index);

    let mut storage = open_storage(&dir);
    assert!(matches!(storage.recompute_counts(), Err(StorageError::Value(_))));
    assert_eq!(counts(&storage), (1, 1));
}

#[test]
fn rocksdb_recount_preserves_counts_on_an_empty_leaf_row() {
    use miden_crypto::merkle::smt::LeafIndex;

    let dir = TempDir::new().unwrap();
    drop(open_storage(&dir));
    let word = Word::new([ONE; 4]);
    let valid = SmtLeaf::new_single(word, word);
    let empty = SmtLeaf::new_empty(LeafIndex::new(17).unwrap());
    // The recount visits the valid leaf before the empty row. Neither count may be committed.
    write_raw_leaf(dir.path(), valid.index().position(), &valid);
    write_raw_leaf(dir.path(), 17, &empty);
    let mut storage = open_storage(&dir);

    assert!(matches!(
        LargeSmt::load(storage.clone()),
        Err(LargeSmtError::InconsistentStorage(_))
    ));
    let err = storage.recompute_counts().unwrap_err();
    assert!(matches!(err, StorageError::Unsupported(message) if message.contains("index 17")));
    assert_eq!(counts(&storage), (0, 0));

    storage.remove_leaf(17).unwrap();
    assert_eq!(storage.recompute_counts().unwrap(), (1, 1));
}

#[test]
fn rocksdb_stale_counts_do_not_hide_stored_leaves() {
    let dir = TempDir::new().unwrap();
    let storage = open_storage(&dir);
    let empty_snapshot = storage.reader().unwrap();
    let tree = LargeSmt::with_entries(storage, generate_entries(1)).unwrap();
    let root = tree.root();
    assert!(!empty_snapshot.has_leaves().unwrap());
    drop((empty_snapshot, tree));

    set_raw_counts(dir.path(), 0, 0);
    let mut storage = open_storage(&dir);
    let snapshot = storage.reader().unwrap();
    assert!(storage.has_leaves().unwrap());
    assert!(snapshot.has_leaves().unwrap());
    assert!(matches!(LargeSmt::new(storage.clone()), Err(LargeSmtError::StorageNotEmpty)));
    assert!(LargeSmt::with_entries(storage.clone(), []).is_err());
    assert!(matches!(
        LargeSmt::load_with_root(storage.clone(), root),
        Err(LargeSmtError::InconsistentStorage(_))
    ));

    assert_eq!(storage.recompute_counts().unwrap(), (1, 1));
    let tree = LargeSmt::load_with_root(storage, root).unwrap();
    assert_eq!((tree.num_leaves(), tree.num_entries()), (1, 1));
    assert!(matches!(LargeSmt::load(snapshot), Err(LargeSmtError::InconsistentStorage(_))));
}

#[test]
fn rocksdb_load_rejects_impossible_counts() {
    let dir = TempDir::new().unwrap();
    drop(open_storage(&dir));
    for (leaves, entries) in [(1, 1), (0, 1)] {
        set_raw_counts(dir.path(), leaves, entries);
        let storage = open_storage(&dir);
        assert!(!storage.has_leaves().unwrap());
        assert!(matches!(
            LargeSmt::new(storage.clone()),
            Err(LargeSmtError::InconsistentStorage(_))
        ));
        assert!(matches!(LargeSmt::load(storage), Err(LargeSmtError::InconsistentStorage(_))));
    }

    set_raw_counts(dir.path(), 0, 0);
    drop(LargeSmt::with_entries(open_storage(&dir), generate_entries(1)).unwrap());
    for entries in [0, MAX_LEAF_ENTRIES as u64 + 1] {
        set_raw_counts(dir.path(), 1, entries);
        assert!(matches!(
            LargeSmt::load(open_storage(&dir)),
            Err(LargeSmtError::InconsistentStorage(_))
        ));
    }
}
