#![cfg(test)]
//! This module contains the basic functional tests for the persistent backend for the SMT forest.
//!
//! Rather than hard-code specific values for the trees, these tests rely on the correctness of the
//! existing [`Smt`] implementation, comparing the results of the persistent backend against it
//! wherever relevant.

use alloc::vec::Vec;

use assert_matches::assert_matches;
use itertools::Itertools;
use proptest::prelude::*;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tempfile::{TempDir, tempdir};

use super::{LEAVES_CF, PersistentBackend, Result};
use crate::{
    EMPTY_WORD, Felt, Word,
    merkle::smt::{
        Backend, BackendError, BackendReader, LargeSmtForest, LineageId, Smt, SmtForestUpdateBatch,
        SmtUpdateBatch, TreeEntry, TreeWithRoot, VersionId,
        large_forest::backend::persistent::config::Config,
    },
};

// UTILITIES
// ================================================================================================

/// Builds an empty persistent backend that contains no data at a random temporary file path that
/// will be subject to clean up.
///
/// It returns the temporary directory handle as well so that it can be ensured to live for the
/// lifetime of the caller's scope at a minimum.
///
/// It is necessary to explicitly hold onto the returned directory until the end of the scope in
/// order to ensure correct cleanup behavior.
pub(crate) fn default_backend() -> Result<(TempDir, PersistentBackend)> {
    let temp_path = tempdir()?;
    let config = Config::new(temp_path.path())?;
    let backend = PersistentBackend::load(config)?;

    Ok((temp_path, backend))
}

// CONSTRUCTION
// ================================================================================================

#[test]
fn load_empty() -> Result<()> {
    // Construction of a backend passing a new path in the config will initialize the backend with
    // no data.
    let temp_path = tempdir()?;
    let config = Config::new(temp_path.path())?;
    let backend = PersistentBackend::load(config)?;

    // This means that it should have no lineages, and no trees.
    assert_eq!(backend.lineages.len(), 0);
    assert_eq!(backend.trees()?.count(), 0);

    Ok(())
}

#[test]
fn load_rejects_incompatible_hash_storage() -> Result<()> {
    use crate::merkle::smt::{StorageError, persistent_hash::HASH_SCHEME_KEY};

    for marker in [None, Some([0; 32])] {
        let path = tempdir()?;
        let config = Config::new(path.path())?;
        let db = PersistentBackend::build_db_with_options(&config)?;
        if let Some(marker) = marker {
            db.put(HASH_SCHEME_KEY, marker)?;
        } else {
            let cf = db.cf_handle(super::SUBTREE_00_CF).unwrap();
            db.put_cf(cf, b"legacy key", b"legacy subtree")?;
        }
        drop(db);

        match PersistentBackend::load(config) {
            Err(BackendError::Internal(error)) => assert!(matches!(
                error.downcast_ref::<StorageError>(),
                Some(StorageError::IncompatibleHashScheme)
            )),
            _ => panic!("expected incompatible hash scheme error"),
        }
    }
    Ok(())
}

#[test]
fn load_extant() -> Result<()> {
    // We start by creating an empty backend and populating it with some lineages.
    let (path, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let version: VersionId = rng.random();

    let lineage_1: LineageId = rng.random();
    let l1_k1: Word = rng.random();
    let l1_v1: Word = rng.random();
    let l1_k2: Word = rng.random();
    let l1_v2: Word = rng.random();
    let l1_batch = SmtUpdateBatch::from([(l1_k1, l1_v1), (l1_k2, l1_v2)].into_iter());

    let lineage_2: LineageId = rng.random();
    let l2_k1: Word = rng.random();
    let l2_v1: Word = rng.random();
    let l2_k2: Word = rng.random();
    let l2_v2: Word = rng.random();
    let l2_batch = SmtUpdateBatch::from([(l2_k1, l2_v1), (l2_k2, l2_v2)].into_iter());

    let root_1 = backend.add_lineage(lineage_1, version, l1_batch)?;
    let root_2 = backend.add_lineage(lineage_2, version, l2_batch)?;

    // We check the values against reference SMTs.
    let tree_1 = Smt::with_entries([(l1_k1, l1_v1), (l1_k2, l1_v2)])?;
    let tree_2 = Smt::with_entries([(l2_k1, l2_v1), (l2_k2, l2_v2)])?;

    assert_eq!(root_1.root(), tree_1.root());
    assert_eq!(root_2.root(), tree_2.root());

    // We can check that certain things are true now.
    assert_eq!(backend.lineages()?.count(), 2);
    assert_eq!(backend.trees()?.count(), 2);

    // Next we force it to close, which will leave our data on disk with a forced sync.
    drop(backend);

    // We should then be able to re-open it again at the same path.
    let backend = PersistentBackend::load(Config::new(path.path())?)?;

    // And more importantly it should have the same data.
    assert_eq!(backend.lineages()?.count(), 2);
    assert_eq!(backend.trees()?.count(), 2);
    assert!(backend.lineages()?.contains(&lineage_1));
    assert!(backend.lineages()?.contains(&lineage_2));
    assert_eq!(backend.version(lineage_1)?, version);
    assert_eq!(backend.version(lineage_2)?, version);
    assert!(backend.trees()?.contains(&root_1));
    assert!(backend.trees()?.contains(&root_2));

    // And we should be able to perform openings on it...
    let l1_opening = backend.open(lineage_1, l1_k1)?;
    let t1_opening = tree_1.open(&l1_k1);
    assert_eq!(l1_opening, t1_opening);

    let l2_opening = backend.open(lineage_2, l2_k1)?;
    let t2_opening = tree_2.open(&l2_k1);
    assert_eq!(l2_opening, t2_opening);

    // ...as well as get...
    let l1_value = backend.get(lineage_1, l1_k2)?;
    let t1_value = tree_1.get_value(&l1_k2);
    assert_eq!(l1_value, Some(t1_value));

    let l2_value = backend.get(lineage_2, l2_k1)?;
    let t2_value = tree_2.get_value(&l2_k1);
    assert_eq!(l2_value, Some(t2_value));

    // ...and entries.
    let l1_entries = backend
        .entries(lineage_1)?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .sorted()
        .collect_vec();
    let t1_entries = tree_1
        .entries()
        .sorted()
        .map(|(k, v)| TreeEntry { key: *k, value: *v })
        .collect_vec();
    assert_eq!(l1_entries, t1_entries);

    let l2_entries = backend
        .entries(lineage_2)?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .sorted()
        .collect_vec();
    let t2_entries = tree_2
        .entries()
        .sorted()
        .map(|(k, v)| TreeEntry { key: *k, value: *v })
        .collect_vec();
    assert_eq!(l2_entries, t2_entries);

    Ok(())
}

// BACKEND TRAIT
// ================================================================================================

#[test]
fn open() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xab; 32]);

    // When we `open` for a lineage that has never been added to the backend, it should yield an
    // error.
    let ne_lineage: LineageId = rng.random();
    let random_key: Word = rng.random();
    let result = backend.open(ne_lineage, random_key);
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    // Let's now add a tree with a few items in it to the forest.
    let lineage_1: LineageId = rng.random();
    let version_1: VersionId = rng.random();
    let key_1: Word = rng.random();
    let value_1: Word = rng.random();
    let key_2: Word = rng.random();
    let value_2: Word = rng.random();

    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1, value_1);
    operations.add_insert(key_2, value_2);

    backend.add_lineage(lineage_1, version_1, operations)?;

    // We also want to match this against a reference merkle tree to check correctness, so let's
    // create that now.
    let mut tree = Smt::new();
    tree.insert(key_1, value_1)?;
    tree.insert(key_2, value_2)?;

    // Let's first get the backend's opening for a key that hasn't been inserted. This should still
    // return properly, and should match the opening provided by the reference tree.
    let backend_result = backend.open(lineage_1, random_key)?;
    let smt_result = tree.open(&random_key);
    assert_eq!(backend_result, smt_result);

    // It should also generate correct openings for both of the inserted values.
    assert_eq!(backend.open(lineage_1, key_1)?, tree.open(&key_1));
    assert_eq!(backend.open(lineage_1, key_2)?, tree.open(&key_2));

    Ok(())
}

#[test]
fn get() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x67; 32]);

    // When we `get` for a lineage that has never been added to the backend, it should yield an
    // error.
    let ne_lineage: LineageId = rng.random();
    let random_key: Word = rng.random();
    let result = backend.get(ne_lineage, random_key);
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    // Let's now add a tree with a few items in it to the forest.
    let lineage_1: LineageId = rng.random();
    let version_1: VersionId = rng.random();
    let key_1: Word = rng.random();
    let value_1: Word = rng.random();
    let key_2: Word = rng.random();
    let value_2: Word = rng.random();

    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1, value_1);
    operations.add_insert(key_2, value_2);

    backend.add_lineage(lineage_1, version_1, operations)?;

    // We also want to match this against a reference merkle tree to check correctness, so let's
    // create that now.
    let mut tree = Smt::new();
    tree.insert(key_1, value_1)?;
    tree.insert(key_2, value_2)?;

    // Let's first get the backend's result for a key that hasn't been inserted. This should return
    // `None` in our case.
    assert!(backend.get(lineage_1, random_key)?.is_none());

    // It should also provide correct values for both of the inserted values.
    assert_eq!(backend.get(lineage_1, key_1)?.unwrap(), tree.get_value(&key_1));
    assert_eq!(backend.get(lineage_1, key_2)?.unwrap(), tree.get_value(&key_2));

    Ok(())
}

#[test]
fn version() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x52; 32]);

    // Getting the version for a lineage that the backend doesn't know about should yield an error.
    let ne_lineage: LineageId = rng.random();
    let result = backend.version(ne_lineage);
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    // Let's now shove a tree into the backend.
    let lineage_1: LineageId = rng.random();
    let version_1: VersionId = rng.random();
    let key_1: Word = rng.random();
    let value_1: Word = rng.random();
    let key_2: Word = rng.random();
    let value_2: Word = rng.random();

    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1, value_1);
    operations.add_insert(key_2, value_2);

    backend.add_lineage(lineage_1, version_1, operations)?;

    // The forest should return the correct version if asked for the version of the lineage.
    assert_eq!(backend.version(lineage_1)?, version_1);

    Ok(())
}

#[test]
fn lineages() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x96; 32]);

    // Initially there should be no lineages.
    assert_eq!(backend.lineages()?.count(), 0);

    // We'll use the same data for each tree here to simplify the test.
    let key_1: Word = rng.random();
    let value_1: Word = rng.random();
    let key_2: Word = rng.random();
    let value_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1, value_1);
    operations.add_insert(key_2, value_2);

    let version: VersionId = rng.random();

    // Let's start by adding one lineage and checking that the iterator contains it.
    let lineage_1: LineageId = rng.random();
    backend.add_lineage(lineage_1, version, operations.clone())?;
    assert_eq!(backend.lineages()?.count(), 1);
    assert!(backend.lineages()?.contains(&lineage_1));

    // We add another
    let lineage_2: LineageId = rng.random();
    backend.add_lineage(lineage_2, version, operations.clone())?;
    assert_eq!(backend.lineages()?.count(), 2);
    assert!(backend.lineages()?.contains(&lineage_1));
    assert!(backend.lineages()?.contains(&lineage_2));

    // And yet another
    let lineage_3: LineageId = rng.random();
    backend.add_lineage(lineage_3, version, operations.clone())?;
    assert_eq!(backend.lineages()?.count(), 3);
    assert!(backend.lineages()?.contains(&lineage_1));
    assert!(backend.lineages()?.contains(&lineage_2));
    assert!(backend.lineages()?.contains(&lineage_3));

    Ok(())
}

#[test]
fn trees() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x4a; 32]);

    // Initially there should be no lineages.
    assert_eq!(backend.lineages()?.count(), 0);

    // We need individual trees and versions here to check on the roots, so let's add our first
    // tree.
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1_1, value_1_1);
    operations.add_insert(key_1_2, value_1_2);

    let lineage_1: LineageId = rng.random();
    let version_1: VersionId = rng.random();

    backend.add_lineage(lineage_1, version_1, operations)?;

    let mut tree_1 = Smt::new();
    tree_1.insert(key_1_1, value_1_1)?;
    tree_1.insert(key_1_2, value_1_2)?;

    // With one tree added we should only see one root.
    assert_eq!(backend.trees()?.count(), 1);
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_1, version_1, tree_1.root()))
    );

    // Let's add another tree.
    let key_2_1: Word = rng.random();
    let value_2_1: Word = rng.random();
    let key_2_2: Word = rng.random();
    let value_2_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_2_1, value_2_1);
    operations.add_insert(key_2_2, value_2_2);

    let lineage_2: LineageId = rng.random();
    let version_2: VersionId = rng.random();

    backend.add_lineage(lineage_2, version_2, operations)?;

    let mut tree_2 = Smt::new();
    tree_2.insert(key_2_1, value_2_1)?;
    tree_2.insert(key_2_2, value_2_2)?;

    // With two added we should see two roots.
    assert_eq!(backend.trees()?.count(), 2);
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_1, version_1, tree_1.root()))
    );
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_2, version_2, tree_2.root()))
    );

    // Let's add one more, just as a sanity check.
    let key_3_1: Word = rng.random();
    let value_3_1: Word = rng.random();
    let key_3_2: Word = rng.random();
    let value_3_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_3_1, value_3_1);
    operations.add_insert(key_3_2, value_3_2);

    let lineage_3: LineageId = rng.random();
    let version_3: VersionId = rng.random();

    backend.add_lineage(lineage_3, version_3, operations)?;

    let mut tree_3 = Smt::new();
    tree_3.insert(key_3_1, value_3_1)?;
    tree_3.insert(key_3_2, value_3_2)?;

    // With that added, we should see three.
    assert_eq!(backend.trees()?.count(), 3);
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_1, version_1, tree_1.root()))
    );
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_2, version_2, tree_2.root()))
    );
    assert!(
        backend
            .trees()?
            .contains(&TreeWithRoot::new(lineage_3, version_3, tree_3.root()))
    );

    Ok(())
}

#[test]
fn entry_count() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x01; 32]);

    // It should yield an error for a lineage that doesn't exist.
    let ne_lineage: LineageId = rng.random();
    let result = backend.entry_count(ne_lineage);
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    let version: VersionId = rng.random();

    // Let's start by adding a new lineage with an entirely empty tree.
    let lineage_1: LineageId = rng.random();
    backend.add_lineage(lineage_1, version, SmtUpdateBatch::default())?;

    // When queried, this should yield zero entries.
    assert_eq!(backend.entry_count(lineage_1)?, 0);

    // Now let's modify that tree to add entries.
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1_1, value_1_1);
    operations.add_insert(key_1_2, value_1_2);

    backend.update_tree(lineage_1, version, operations)?;

    // Now if we query we should get two entries.
    assert_eq!(backend.entry_count(lineage_1)?, 2);

    Ok(())
}

#[test]
fn entries() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xa0; 32]);

    // It should yield an error for a lineage that doesn't exist.
    let ne_lineage: LineageId = rng.random();
    let result = backend.entries(ne_lineage);
    assert!(result.is_err());
    match result {
        Err(BackendError::UnknownLineage(l)) => {
            assert_eq!(l, ne_lineage);
        },
        _ => panic!("Incorrect result encountered"),
    }
    drop(result); // Forget the borrow.

    let version: VersionId = rng.random();

    // If we add an empty lineage, the iterator should yield no items.
    let lineage_1: LineageId = rng.random();
    backend.add_lineage(lineage_1, version, SmtUpdateBatch::default())?;
    assert_eq!(backend.entries(lineage_1)?.count(), 0);

    // So let's add some entries.
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();
    let mut key_1_3: Word = rng.random();
    key_1_3[3] = key_1_1[3];
    let value_1_3: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1_1, value_1_1);
    operations.add_insert(key_1_2, value_1_2);
    operations.add_insert(key_1_3, value_1_3);
    backend.update_tree(lineage_1, version, operations)?;

    // Now, the iterator should yield the expected three items.
    let entries = backend.entries(lineage_1)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(entries.len(), 3);
    assert!(entries.contains(&TreeEntry { key: key_1_1, value: value_1_1 }));
    assert!(entries.contains(&TreeEntry { key: key_1_2, value: value_1_2 }));
    assert!(entries.contains(&TreeEntry { key: key_1_3, value: value_1_3 }));

    Ok(())
}

#[test]
fn entries_stops_at_end_of_lineage_prefix() -> Result<()> {
    let (_file, mut backend) = default_backend()?;

    // Choose the lowest possible lineage so that any key beginning with a nonzero byte sorts after
    // all of this lineage's leaves.
    let lineage = LineageId::new([0; 32]);
    let key = Word::from([1_u32, 2, 3, 4]);
    let value = Word::from([5_u32, 6, 7, 8]);
    backend.add_lineage(lineage, 1, SmtUpdateBatch::from([(key, value)].into_iter()))?;

    // Insert a malformed key outside the requested lineage's prefix. A correctly bounded entries
    // iterator must stop before inspecting it. An unbounded iterator will try to deserialize it as
    // a LeafKey and return an error.
    let leaves_cf = backend.cf(LEAVES_CF)?;
    backend.db.put_cf(leaves_cf, [1], [])?;

    let entries = backend.entries(lineage)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(entries, vec![TreeEntry { key, value }]);

    let reader = backend.reader()?;
    let entries = reader.entries(lineage)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(entries, vec![TreeEntry { key, value }]);

    Ok(())
}

#[test]
fn add_lineage() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x49; 32]);
    let version: VersionId = rng.random();

    // We should be able to add a lineage without actually changing the empty tree.
    let lineage_1: LineageId = rng.random();
    backend.add_lineage(lineage_1, version, SmtUpdateBatch::default())?;
    assert_eq!(backend.entry_count(lineage_1)?, 0);

    // Adding a lineage with a duplicate lineage identifier should yield an error.
    let result = backend.add_lineage(lineage_1, version, SmtUpdateBatch::default());
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::DuplicateLineage(l) if l == lineage_1);

    // But we should also be able to add lineages that _contain data_ from the get-go.
    let key_2_1: Word = rng.random();
    let value_2_1: Word = rng.random();
    let key_2_2: Word = rng.random();
    let value_2_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_2_1, value_2_1);
    operations.add_insert(key_2_2, value_2_2);

    let lineage_2: LineageId = rng.random();
    let root = backend.add_lineage(lineage_2, version, operations)?;
    assert_eq!(backend.entry_count(lineage_2)?, 2);

    // Let's build an auxiliary tree to check this.
    let mut tree = Smt::new();
    tree.insert(key_2_1, value_2_1)?;
    tree.insert(key_2_2, value_2_2)?;

    // Check we get the right values for the root.
    assert_eq!(root.root(), tree.root());

    Ok(())
}

#[test]
fn forest_updates_check_the_final_leaf_size() {
    use crate::merkle::{
        MerkleError, int_to_node,
        smt::{LargeSmtForestError, MAX_LEAF_ENTRIES},
    };

    let (_dir, backend) = default_backend().unwrap();
    let mut forest = LargeSmtForest::new(backend).unwrap();
    let lineage = LineageId::new([1; 32]);
    let limit = MAX_LEAF_ENTRIES as u64;
    let value = int_to_node(1);
    // These keys differ only in their first field element, so all belong to leaf 0.
    let entry = |i| (int_to_node(i), value);
    let entries = SmtUpdateBatch::from((1..=limit).map(entry));
    let original = forest.add_lineage(lineage, 1, entries).unwrap();

    let mut batch = SmtUpdateBatch::empty();
    batch.add_insert(int_to_node(0), value);
    assert_matches!(
        forest.update_tree(lineage, 2, batch.clone()),
        Err(LargeSmtForestError::Merkle(MerkleError::TooManyLeafEntries { actual }))
            if actual == MAX_LEAF_ENTRIES + 1
    );
    assert_eq!(forest.latest_root(lineage), Some(original.root()));
    assert_eq!(forest.latest_version(lineage), Some(1));

    // The inserted key sorts before the removed key.
    batch.add_remove(int_to_node(limit));
    let updated = forest.update_tree(lineage, 2, batch).unwrap();
    let expected = Smt::with_entries((0..limit).map(entry)).unwrap();
    assert_eq!(updated.root(), expected.root());
}

#[test]
fn update_tree() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x49; 32]);

    // Updating a lineage that does not exist should result in an error.
    let ne_lineage: LineageId = rng.random();
    let result = backend.update_tree(ne_lineage, rng.random(), SmtUpdateBatch::default());
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    // So let's add an actual lineage.
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1_1, value_1_1);
    operations.add_insert(key_1_2, value_1_2);
    let lineage_1: LineageId = rng.random();
    let version_1: VersionId = rng.random();

    backend.add_lineage(lineage_1, version_1, operations)?;

    // And check that it agrees with a standard tree.
    let mut tree_1 = Smt::new();
    tree_1.insert(key_1_1, value_1_1)?;
    tree_1.insert(key_1_2, value_1_2)?;

    assert_eq!(backend.trees()?.count(), 1);
    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));

    // Now let's add another node to the tree! Note that reusing the same version does not matter;
    // version consistency is enforced by the FOREST and not the backend.
    let version_2 = version_1 + 1;
    let key_1_3: Word = rng.random();
    let value_1_3: Word = rng.random();
    let mut operations = SmtUpdateBatch::default();
    operations.add_insert(key_1_3, value_1_3);
    let backend_revs_1 = backend.update_tree(lineage_1, version_2, operations)?;
    assert_eq!(backend.trees()?.count(), 1);

    // And we can check against our other tree for consistency again.
    let mutations = tree_1.compute_mutations([(key_1_3, value_1_3)])?;
    let tree_revs_1 = tree_1.apply_mutations_with_reversion(mutations)?;

    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));
    assert_eq!(backend_revs_1, tree_revs_1);

    // Now let's try a remove operation.
    let version_3 = version_2 + 1;
    let mut operations = SmtUpdateBatch::default();
    operations.add_remove(key_1_2);
    let backend_revs_2 = backend.update_tree(lineage_1, version_3, operations)?;

    // And check it against our other tree for consistency.
    let mutations = tree_1.compute_mutations([(key_1_2, EMPTY_WORD)])?;
    let tree_revs_2 = tree_1.apply_mutations_with_reversion(mutations)?;
    assert_eq!(backend.trees()?.count(), 1);
    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));
    assert_eq!(backend_revs_2, tree_revs_2);

    Ok(())
}

#[test]
fn add_lineages() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xa1; 32]);

    // An empty batch should return an empty result and leave the backend unchanged.
    let version: VersionId = rng.random();
    let result = backend.add_lineages(version, SmtForestUpdateBatch::empty())?;
    assert!(result.is_empty());
    assert_eq!(backend.lineages()?.count(), 0);
    assert_eq!(backend.trees()?.count(), 0);

    // A single lineage with two inserts should work correctly.
    let lineage_1: LineageId = rng.random();
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();

    let mut batch = SmtForestUpdateBatch::empty();
    batch.operations(lineage_1).add_insert(key_1_1, value_1_1);
    batch.operations(lineage_1).add_insert(key_1_2, value_1_2);

    let result = backend.add_lineages(version, batch)?;
    assert_eq!(result.len(), 1);

    let mut ref_tree_1 = Smt::new();
    ref_tree_1.insert(key_1_1, value_1_1)?;
    ref_tree_1.insert(key_1_2, value_1_2)?;

    assert_eq!(result[0].1.root(), ref_tree_1.root());
    assert_eq!(backend.get(lineage_1, key_1_1)?, Some(value_1_1));
    assert_eq!(backend.get(lineage_1, key_1_2)?, Some(value_1_2));

    // Multi-lineage test with a fresh backend.
    let (_file2, mut backend) = default_backend()?;

    let lineage_a: LineageId = rng.random();
    let lineage_b: LineageId = rng.random();
    let lineage_c: LineageId = rng.random();

    let key_a_1: Word = rng.random();
    let value_a_1: Word = rng.random();
    let key_a_2: Word = rng.random();
    let value_a_2: Word = rng.random();
    let key_b_1: Word = rng.random();
    let value_b_1: Word = rng.random();
    let key_b_2: Word = rng.random();
    let value_b_2: Word = rng.random();
    let key_c_1: Word = rng.random();
    let value_c_1: Word = rng.random();
    let key_c_2: Word = rng.random();
    let value_c_2: Word = rng.random();

    let mut batch = SmtForestUpdateBatch::empty();
    batch.operations(lineage_a).add_insert(key_a_1, value_a_1);
    batch.operations(lineage_a).add_insert(key_a_2, value_a_2);
    batch.operations(lineage_b).add_insert(key_b_1, value_b_1);
    batch.operations(lineage_b).add_insert(key_b_2, value_b_2);
    batch.operations(lineage_c).add_insert(key_c_1, value_c_1);
    batch.operations(lineage_c).add_insert(key_c_2, value_c_2);

    let result = backend.add_lineages(version, batch)?;
    assert_eq!(result.len(), 3);

    // Build reference trees and verify roots.
    let mut ref_a = Smt::new();
    ref_a.insert(key_a_1, value_a_1)?;
    ref_a.insert(key_a_2, value_a_2)?;

    let mut ref_b = Smt::new();
    ref_b.insert(key_b_1, value_b_1)?;
    ref_b.insert(key_b_2, value_b_2)?;

    let mut ref_c = Smt::new();
    ref_c.insert(key_c_1, value_c_1)?;
    ref_c.insert(key_c_2, value_c_2)?;

    let root_a = result.iter().find(|(l, _)| *l == lineage_a).unwrap().1.root();
    let root_b = result.iter().find(|(l, _)| *l == lineage_b).unwrap().1.root();
    let root_c = result.iter().find(|(l, _)| *l == lineage_c).unwrap().1.root();
    assert_eq!(root_a, ref_a.root());
    assert_eq!(root_b, ref_b.root());
    assert_eq!(root_c, ref_c.root());
    assert_eq!(backend.lineages()?.count(), 3);

    // Cross-lineage gets should work correctly.
    assert_eq!(backend.get(lineage_a, key_a_1)?, Some(value_a_1));
    assert_eq!(backend.get(lineage_b, key_b_2)?, Some(value_b_2));
    assert_eq!(backend.get(lineage_c, key_c_1)?, Some(value_c_1));

    // Verify gets spanning all three lineages.
    assert_eq!(backend.get(lineage_a, key_a_1)?, Some(value_a_1));
    assert_eq!(backend.get(lineage_b, key_b_1)?, Some(value_b_1));
    assert_eq!(backend.get(lineage_c, key_c_2)?, Some(value_c_2));

    // Duplicate lineage error: pre-add one lineage, then try a batch containing it.
    let (_file3, mut backend) = default_backend()?;
    let existing_lineage: LineageId = rng.random();
    let new_lineage: LineageId = rng.random();

    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(rng.random(), rng.random());
    backend.add_lineage(existing_lineage, version, ops)?;

    let lineage_count_before = backend.lineages()?.count();

    let mut batch = SmtForestUpdateBatch::empty();
    batch.operations(existing_lineage).add_insert(rng.random(), rng.random());
    batch.operations(new_lineage).add_insert(rng.random(), rng.random());

    let result = backend.add_lineages(version, batch);
    assert!(result.is_err());
    assert_matches!(
        result.unwrap_err(),
        BackendError::DuplicateLineage(l) if l == existing_lineage
    );

    // Backend state should be unchanged (atomicity).
    assert_eq!(backend.lineages()?.count(), lineage_count_before);

    Ok(())
}

#[test]
fn update_forest() -> Result<()> {
    let (_file, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
    let version: VersionId = rng.random();

    // Let's start by adding two trees to the forest.
    let lineage_1: LineageId = rng.random();
    let key_1_1: Word = rng.random();
    let value_1_1: Word = rng.random();
    let key_1_2: Word = rng.random();
    let value_1_2: Word = rng.random();
    let mut operations_1 = SmtUpdateBatch::default();
    operations_1.add_insert(key_1_1, value_1_1);
    operations_1.add_insert(key_1_2, value_1_2);

    let lineage_2: LineageId = rng.random();
    let key_2_1: Word = rng.random();
    let value_2_1: Word = rng.random();
    let mut operations_2 = SmtUpdateBatch::default();
    operations_2.add_insert(key_2_1, value_2_1);

    backend.add_lineage(lineage_1, version, operations_1)?;
    backend.add_lineage(lineage_2, version, operations_2)?;

    // Let's replicate them with SMTs to check correctness.
    let mut tree_1 = Smt::new();
    tree_1.insert(key_1_1, value_1_1)?;
    tree_1.insert(key_1_2, value_1_2)?;

    let mut tree_2 = Smt::new();
    tree_2.insert(key_2_1, value_2_1)?;

    // At this point we should have two trees in the forest, and their roots should match the trees
    // we're checking against.
    assert_eq!(backend.trees()?.count(), 2);
    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));
    assert!(backend.trees()?.any(|e| e.root() == tree_2.root()));

    // Let's do a batch modification to start with, doing an insert into both trees.
    let key_1_3: Word = rng.random();
    let value_1_3: Word = rng.random();
    let key_2_2: Word = rng.random();
    let value_2_2: Word = rng.random();

    let mut forest_ops = SmtForestUpdateBatch::empty();
    forest_ops.operations(lineage_1).add_insert(key_1_3, value_1_3);
    forest_ops.operations(lineage_2).add_insert(key_2_2, value_2_2);

    backend.update_forest(version, forest_ops)?;

    // We can check these results against our trees.
    tree_1.insert(key_1_3, value_1_3)?;
    tree_2.insert(key_2_2, value_2_2)?;

    assert_eq!(backend.trees()?.count(), 2);
    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));
    assert!(backend.trees()?.any(|e| e.root() == tree_2.root()));

    // We should see an error when performing operations on a lineage that does not exist...
    let ne_lineage: LineageId = rng.random();
    let key_1_4: Word = rng.random();
    let value_1_4: Word = rng.random();

    let mut forest_ops = SmtForestUpdateBatch::empty();
    forest_ops.operations(lineage_1).add_insert(key_1_4, value_1_4);
    forest_ops.operations(ne_lineage).add_insert(key_1_4, value_1_4);

    let result = backend.update_forest(version, forest_ops);
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), BackendError::UnknownLineage(l) if l == ne_lineage);

    // ... but it should also leave the existing data unchanged.
    assert_eq!(backend.trees()?.count(), 2);
    assert!(backend.trees()?.any(|e| e.root() == tree_1.root()));
    assert!(backend.trees()?.any(|e| e.root() == tree_2.root()));

    Ok(())
}

#[test]
fn forest_apply_noop_update_tree_keeps_metadata_shared() {
    let (_dir, backend) = default_backend().unwrap();
    let mut forest = LargeSmtForest::new(backend).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x99; 32]);

    let lineage: LineageId = rng.random();
    let key: Word = rng.random();
    let value: Word = rng.random();

    let mut initial = SmtUpdateBatch::default();
    initial.add_insert(key, value);
    forest.add_lineage(lineage, 1, initial).unwrap();

    let pinned = forest.reader().unwrap();
    let metadata = core::ptr::from_ref(forest.get_backend().lineages.get(&lineage).unwrap());
    let mut noop = SmtUpdateBatch::default();
    noop.add_insert(key, value);
    let mutations = forest.compute_update_tree_mutations(lineage, 2, noop).unwrap();
    let roots = forest.apply_mutations(mutations).unwrap();

    assert!(core::ptr::eq(metadata, forest.get_backend().lineages.get(&lineage).unwrap()));
    assert_eq!(pinned.latest_version(lineage), Some(1));
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].version(), 1);
}

#[test]
fn apply_mutations_rejects_stale_prepared_update() -> Result<()> {
    let (_dir, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xa5; 32]);

    let lineage: LineageId = rng.random();
    let key_1: Word = rng.random();
    let value_1: Word = rng.random();
    let key_2: Word = rng.random();
    let value_2: Word = rng.random();
    let key_3: Word = rng.random();
    let value_3: Word = rng.random();

    let mut initial = SmtUpdateBatch::default();
    initial.add_insert(key_1, value_1);
    let original = backend.add_lineage(lineage, 1, initial)?;

    let mut stale_updates = SmtUpdateBatch::default();
    stale_updates.add_insert(key_2, value_2);
    let mut stale_batch = SmtForestUpdateBatch::empty();
    stale_batch.operations(lineage).add_operations(stale_updates.into_iter());
    let (_, mut wrong_root) = backend.compute_mutations(2, stale_batch.clone())?;
    let (_, stale_version) = backend.compute_mutations(2, stale_batch)?;
    wrong_root.entries[0].old_root = EMPTY_WORD;

    let pinned = backend.reader()?;
    let check_contents = |backend: &PersistentBackend| -> Result<()> {
        assert_eq!(backend.entry_count(lineage)?, 1);
        assert_eq!(pinned.entry_count(lineage)?, 1);
        assert_eq!(backend.get(lineage, key_1)?, Some(value_1));
        assert_eq!(pinned.get(lineage, key_1)?, Some(value_1));
        assert_eq!(backend.get(lineage, key_2)?, None);
        assert_eq!(pinned.get(lineage, key_2)?, None);
        assert_eq!(pinned.trees()?.collect::<Vec<_>>(), [original]);
        Ok(())
    };
    assert_matches!(
        backend.apply_mutations(wrong_root),
        Err(BackendError::Merkle(crate::merkle::MerkleError::ConflictingRoots {
            expected_root, actual_root
        })) if expected_root == EMPTY_WORD && actual_root == original.root()
    );
    assert_eq!(backend.trees()?.collect::<Vec<_>>(), [original]);
    check_contents(&backend)?;

    let mut add = SmtUpdateBatch::default();
    add.add_insert(key_3, value_3);
    backend.update_tree(lineage, 2, add)?;
    let mut undo = SmtUpdateBatch::default();
    undo.add_remove(key_3);
    backend.update_tree(lineage, 3, undo)?;
    let restored = TreeWithRoot::new(lineage, 3, original.root());
    assert_eq!(backend.trees()?.collect::<Vec<_>>(), [restored]);
    assert_matches!(
        backend.apply_mutations(stale_version),
        Err(BackendError::BadVersion { provided: 1, latest: 3 })
    );
    assert_eq!(backend.trees()?.collect::<Vec<_>>(), [restored]);
    check_contents(&backend)?;
    Ok(())
}

#[test]
fn reader_snapshot_isolation() -> Result<()> {
    // Writes committed to the backend after the reader is created must be invisible to the reader.
    let (dir, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xc7; 32]);
    let version: VersionId = rng.random();

    // Add lineage_1 and create the reader while lineage_2 does not yet exist.
    let lineage_1: LineageId = rng.random();
    let k1: Word = rng.random();
    let v1: Word = rng.random();
    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(k1, v1);
    backend.add_lineage(lineage_1, version, ops)?;

    let initial = backend.trees()?.collect::<Vec<_>>();
    let reader = backend.reader()?;
    let (_, empty) = backend.compute_mutations(version, SmtForestUpdateBatch::empty())?;
    let metadata = core::ptr::from_ref(backend.lineages.get(&lineage_1).unwrap());
    backend.apply_mutations(empty)?;
    assert!(core::ptr::eq(metadata, backend.lineages.get(&lineage_1).unwrap()));

    // Now add lineage_2 after the reader was created.
    let lineage_2: LineageId = rng.random();
    let k2: Word = rng.random();
    let v2: Word = rng.random();
    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(k2, v2);
    backend.add_lineage(lineage_2, version, ops)?;

    // Also mutate lineage_1 after the snapshot.
    let k3: Word = rng.random();
    let v3: Word = rng.random();
    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(k3, v3);
    backend.update_tree(lineage_1, version + 1, ops)?;

    // The reader must not see lineage_2 at all.
    assert_eq!(reader.lineages()?.count(), 1);
    assert!(!reader.lineages()?.any(|l| l == lineage_2));
    assert_matches!(reader.open(lineage_2, k2).unwrap_err(), BackendError::UnknownLineage(l) if l == lineage_2);
    assert_matches!(reader.get(lineage_2, k2).unwrap_err(), BackendError::UnknownLineage(l) if l == lineage_2);

    // The reader must see lineage_1 at the pre-snapshot state (k3 absent, version unchanged).
    assert_eq!(reader.version(lineage_1)?, version);
    assert_eq!(reader.entry_count(lineage_1)?, 1);
    assert!(reader.get(lineage_1, k3)?.is_none());
    assert_eq!(reader.get(lineage_1, k1)?, Some(v1));

    assert_eq!(reader.trees()?.collect::<Vec<_>>(), initial);
    let next = backend.reader()?;
    let current: crate::Map<_, _> = next.trees()?.map(|t| (t.lineage(), t)).collect();
    assert_eq!(current.len(), 2);
    assert_eq!(current[&lineage_1].version(), version + 1);
    assert_eq!(current[&lineage_2].version(), version);
    assert_eq!(current[&lineage_1].root(), next.open(lineage_1, k3)?.compute_root());
    assert_eq!(current[&lineage_2].root(), next.open(lineage_2, k2)?.compute_root());
    assert_eq!(next.entry_count(lineage_1)?, 2);
    assert_eq!(next.entry_count(lineage_2)?, 1);

    drop((next, reader, backend));
    let reopened = PersistentBackend::load(Config::new(dir.path())?)?;
    assert_eq!(current, reopened.trees()?.map(|t| (t.lineage(), t)).collect());
    assert_eq!(reopened.entry_count(lineage_1)?, 2);
    assert_eq!(reopened.entry_count(lineage_2)?, 1);
    Ok(())
}

#[test]
fn reader_clone() -> Result<()> {
    // Cloning a reader must produce an independent handle to the same snapshot.
    let (_dir, mut backend) = default_backend()?;
    let mut rng = ChaCha20Rng::from_seed([0xc8; 32]);
    let version: VersionId = rng.random();

    let lineage_1: LineageId = rng.random();
    let k1: Word = rng.random();
    let v1: Word = rng.random();
    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(k1, v1);
    backend.add_lineage(lineage_1, version, ops)?;

    let reader = backend.reader()?;
    let reader_clone = reader.clone();

    // Write to the backend after cloning — neither handle should see it.
    let lineage_2: LineageId = rng.random();
    let mut ops = SmtUpdateBatch::default();
    ops.add_insert(rng.random(), rng.random());
    backend.add_lineage(lineage_2, version, ops)?;

    // Both handles see exactly lineage_1 and agree on its data.
    for r in [&reader, &reader_clone] {
        assert_eq!(r.lineages()?.count(), 1);
        assert!(r.lineages()?.any(|l| l == lineage_1));
        assert_eq!(r.get(lineage_1, k1)?, Some(v1));
        assert_matches!(r.get(lineage_2, k1).unwrap_err(), BackendError::UnknownLineage(l) if l == lineage_2);
    }

    Ok(())
}

// PROPERTY TESTS
// ================================================================================================
// The oracle relations of `load_extant` / `open` generalized over generated
// identities and key/value pairs: the backend's roots must equal reference
// `Smt`s built from the same entries, its openings must match the reference
// tree's for absent and present keys, and a close/reload roundtrip must
// preserve lineages and versions. The values are don't-care (any Word is
// valid); the relations are what's under test.

fn arb_word() -> impl Strategy<Value = Word> {
    any::<[u64; 4]>().prop_map(|limbs| Word::new(limbs.map(Felt::new_unchecked)))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn backend_matches_reference_smt(
        (version, lineage_1, lineage_2, kvs_1, kvs_2, absent) in (
            any::<u64>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            (arb_word(), arb_word(), arb_word(), arb_word()),
            (arb_word(), arb_word(), arb_word(), arb_word()),
            arb_word(),
        )
            .prop_filter("lineage ids must differ", |(_, l1, l2, ..)| l1 != l2)
            .prop_filter("keys within a lineage must differ", |(_, _, _, (k1a, _, k2a, _), (k1b, _, k2b, _), _)| {
                k1a != k2a && k1b != k2b
            })
            .prop_map(|(version, l1, l2, (k1a, v1a, k2a, v2a), (k1b, v1b, k2b, v2b), absent)| {
                // Entries are (key, value) pairs from independently
                // generated words: a backend that stored keys instead of
                // the supplied values must fail the comparisons below.
                (
                    version,
                    LineageId::new(l1),
                    LineageId::new(l2),
                    [(k1a, v1a), (k2a, v2a)],
                    [(k1b, v1b), (k2b, v2b)],
                    absent,
                )
            })
    ) {
        let (path, mut backend) = default_backend()?;

        let batch_1 = SmtUpdateBatch::from(kvs_1.into_iter());
        let batch_2 = SmtUpdateBatch::from(kvs_2.into_iter());
        let root_1 = backend.add_lineage(lineage_1, version, batch_1)?;
        let root_2 = backend.add_lineage(lineage_2, version, batch_2)?;

        // Roots must match reference SMTs built from the same entries.
        let tree_1 = Smt::with_entries(kvs_1)?;
        let tree_2 = Smt::with_entries(kvs_2)?;
        prop_assert_eq!(root_1.root(), tree_1.root());
        prop_assert_eq!(root_2.root(), tree_2.root());

        // Persistence: close and reload, then the data must be intact.
        drop(backend);
        let backend = PersistentBackend::load(Config::new(path.path())?)?;
        prop_assert_eq!(backend.lineages()?.count(), 2);
        prop_assert!(backend.lineages()?.contains(&lineage_1));
        prop_assert!(backend.lineages()?.contains(&lineage_2));
        prop_assert_eq!(backend.version(lineage_1)?, version);
        prop_assert_eq!(backend.version(lineage_2)?, version);

        // Open oracle: the backend must match the reference tree for
        // absent and present keys alike.
        prop_assert_eq!(backend.open(lineage_1, absent)?, tree_1.open(&absent));
        for (k, _) in kvs_1 {
            prop_assert_eq!(backend.open(lineage_1, k)?, tree_1.open(&k));
        }
        prop_assert_eq!(backend.open(lineage_2, absent)?, tree_2.open(&absent));
        for (k, _) in kvs_2 {
            prop_assert_eq!(backend.open(lineage_2, k)?, tree_2.open(&k));
        }
    }
}
