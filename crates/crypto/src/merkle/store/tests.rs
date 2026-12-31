#![cfg(feature = "std")]
#[cfg(feature = "std")]
use alloc::boxed::Box;
#[cfg(feature = "std")]
use alloc::collections::BTreeMap;
#[cfg(feature = "std")]
use std::error::Error;

use assert_matches::assert_matches;
use seq_macro::seq;

use super::{
    EmptySubtreeRoots, InnerNodeInfo, MerkleError, MerklePath, MerkleStore, NodeIndex,
    PartialMerkleTree,
};
#[cfg(feature = "std")]
use crate::utils::Deserializable;
#[cfg(feature = "std")]
use crate::utils::DeserializationError;
#[cfg(feature = "std")]
use crate::utils::Serializable;
use crate::{
    Felt, ONE, Word, ZERO,
    hash::eidos::Eidos,
    merkle::{
        MerkleTree, int_to_leaf, int_to_node,
        smt::{LeafIndex, SMT_MAX_DEPTH, SimpleSmt},
    },
};

// TEST DATA
// ================================================================================================

const KEYS4: [u64; 4] = [0, 1, 2, 3];
const VALUES4: [Word; 4] = [int_to_node(1), int_to_node(2), int_to_node(3), int_to_node(4)];

const VALUES8: [Word; 8] = [
    int_to_node(1),
    int_to_node(2),
    int_to_node(3),
    int_to_node(4),
    int_to_node(5),
    int_to_node(6),
    int_to_node(7),
    int_to_node(8),
];

// TESTS
// ================================================================================================

#[test]
fn test_root_not_in_store() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;
    let store = MerkleStore::from(&mtree);
    assert_matches!(
        store.get_node(VALUES4[0], NodeIndex::make(mtree.depth(), 0)),
        Err(MerkleError::RootNotInStore(root)) if root == VALUES4[0],
        "Leaf 0 is not a root"
    );
    assert_matches!(
        store.get_path(VALUES4[0], NodeIndex::make(mtree.depth(), 0)),
        Err(MerkleError::RootNotInStore(root)) if root == VALUES4[0],
        "Leaf 0 is not a root"
    );
    assert!(
        !store.has_path(VALUES4[0], NodeIndex::make(mtree.depth(), 0)),
        "Leaf 0 is not a root"
    );

    Ok(())
}

#[test]
fn test_merkle_tree() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;
    let store = MerkleStore::from(&mtree);

    // STORE LEAVES ARE CORRECT -------------------------------------------------------------------
    // checks the leaves in the store corresponds to the expected values
    assert_eq!(
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 0)).unwrap(),
        VALUES4[0],
        "node 0 must be in the tree"
    );
    assert_eq!(
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 1)).unwrap(),
        VALUES4[1],
        "node 1 must be in the tree"
    );
    assert_eq!(
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 2)).unwrap(),
        VALUES4[2],
        "node 2 must be in the tree"
    );
    assert_eq!(
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 3)).unwrap(),
        VALUES4[3],
        "node 3 must be in the tree"
    );

    // STORE LEAVES MATCH TREE --------------------------------------------------------------------
    // sanity check the values returned by the store and the tree
    assert_eq!(
        mtree.get_node(NodeIndex::make(mtree.depth(), 0)).unwrap(),
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 0)).unwrap(),
        "node 0 must be the same for both MerkleTree and MerkleStore"
    );
    assert_eq!(
        mtree.get_node(NodeIndex::make(mtree.depth(), 1)).unwrap(),
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 1)).unwrap(),
        "node 1 must be the same for both MerkleTree and MerkleStore"
    );
    assert_eq!(
        mtree.get_node(NodeIndex::make(mtree.depth(), 2)).unwrap(),
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 2)).unwrap(),
        "node 2 must be the same for both MerkleTree and MerkleStore"
    );
    assert_eq!(
        mtree.get_node(NodeIndex::make(mtree.depth(), 3)).unwrap(),
        store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 3)).unwrap(),
        "node 3 must be the same for both MerkleTree and MerkleStore"
    );

    // STORE MERKLE PATH MATCHES ==============================================================
    // assert the merkle path returned by the store is the same as the one in the tree
    let result = store.get_path(mtree.root(), NodeIndex::make(mtree.depth(), 0)).unwrap();
    assert_eq!(
        VALUES4[0], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        mtree.get_path(NodeIndex::make(mtree.depth(), 0)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(mtree.root(), NodeIndex::make(mtree.depth(), 0)),
        "path for index 0 must exist"
    );

    let result = store.get_path(mtree.root(), NodeIndex::make(mtree.depth(), 1)).unwrap();
    assert_eq!(
        VALUES4[1], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        mtree.get_path(NodeIndex::make(mtree.depth(), 1)).unwrap(),
        result.path,
        "merkle path for index 1 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(mtree.root(), NodeIndex::make(mtree.depth(), 1)),
        "path for index 1 must exist"
    );

    let result = store.get_path(mtree.root(), NodeIndex::make(mtree.depth(), 2)).unwrap();
    assert_eq!(
        VALUES4[2], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        mtree.get_path(NodeIndex::make(mtree.depth(), 2)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(mtree.root(), NodeIndex::make(mtree.depth(), 2)),
        "path for index 2 must exist"
    );

    let result = store.get_path(mtree.root(), NodeIndex::make(mtree.depth(), 3)).unwrap();
    assert_eq!(
        VALUES4[3], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        mtree.get_path(NodeIndex::make(mtree.depth(), 3)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(mtree.root(), NodeIndex::make(mtree.depth(), 3)),
        "path for index 3 must exist"
    );

    Ok(())
}

#[test]
fn test_empty_roots() {
    let store = MerkleStore::default();
    let mut root = Word::default();

    for depth in 0..255 {
        root = Eidos::merge(&[root; 2]);
        assert!(
            store.get_node(root, NodeIndex::make(0, 0)).is_ok(),
            "The root of the empty tree of depth {depth} must be registered"
        );
    }
}

#[test]
fn test_leaf_paths_for_empty_trees() -> Result<(), MerkleError> {
    let store = MerkleStore::default();

    // Starts at 1 because leaves are not included in the store.
    // Ends at 64 because it is not possible to represent an index of a depth greater than 64,
    // because a u64 is used to index the leaf.
    seq!(DEPTH in 1_u8..64_u8 {
        let smt = SimpleSmt::<DEPTH>::new()?;

        let index = NodeIndex::make(DEPTH, 0);
        let store_path = store.get_path(smt.root(), index)?;
        let smt_path = smt.open(&LeafIndex::<DEPTH>::new(0)?).path;
        assert_eq!(
            store_path.value,
            Word::default(),
            "the leaf of an empty tree is always ZERO"
        );
        assert_eq!(
            store_path.path, smt_path,
            "the returned merkle path does not match the computed values"
        );
        assert_eq!(
            store_path.path.compute_root(DEPTH.into(), Word::default()).unwrap(),
            smt.root(),
            "computed root from the path must match the empty tree root"
        );
        assert!(store.has_path(smt.root(), index), "path for index 0 at depth {} must exist", DEPTH);

    });

    Ok(())
}

#[test]
fn test_get_invalid_node() {
    let mtree = MerkleTree::new(VALUES4).expect("creating a merkle tree must work");
    let store = MerkleStore::from(&mtree);
    let _ = store.get_node(mtree.root(), NodeIndex::make(mtree.depth(), 3));
}

#[test]
fn test_add_sparse_merkle_tree_one_level() {
    let keys2: [u64; 2] = [0, 1];
    let leaves2: [Word; 2] = [int_to_leaf(1), int_to_leaf(2)];
    let smt = SimpleSmt::<1>::with_leaves(keys2.into_iter().zip(leaves2)).unwrap();
    let store = MerkleStore::from(&smt);

    let idx = NodeIndex::make(1, 0);
    assert_eq!(smt.get_node(idx).unwrap(), leaves2[0]);
    assert_eq!(store.get_node(smt.root(), idx).unwrap(), smt.get_node(idx).unwrap());

    let idx = NodeIndex::make(1, 1);
    assert_eq!(smt.get_node(idx).unwrap(), leaves2[1]);
    assert_eq!(store.get_node(smt.root(), idx).unwrap(), smt.get_node(idx).unwrap());
}

#[test]
fn test_sparse_merkle_tree() {
    let smt =
        SimpleSmt::<SMT_MAX_DEPTH>::with_leaves(KEYS4.into_iter().zip(VALUES4.to_vec())).unwrap();

    let store = MerkleStore::from(&smt);

    // STORE LEAVES ARE CORRECT ==============================================================
    // checks the leaves in the store corresponds to the expected values
    assert_eq!(
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 0)).unwrap(),
        VALUES4[0],
        "node 0 must be in the tree"
    );
    assert_eq!(
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 1)).unwrap(),
        VALUES4[1],
        "node 1 must be in the tree"
    );
    assert_eq!(
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 2)).unwrap(),
        VALUES4[2],
        "node 2 must be in the tree"
    );
    assert_eq!(
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 3)).unwrap(),
        VALUES4[3],
        "node 3 must be in the tree"
    );
    assert_eq!(
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 4)).unwrap(),
        Word::default(),
        "unmodified node 4 must be ZERO"
    );

    // STORE LEAVES MATCH TREE ===============================================================
    // sanity check the values returned by the store and the tree
    assert_eq!(
        smt.get_node(NodeIndex::make(SMT_MAX_DEPTH, 0)).unwrap(),
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 0)).unwrap(),
        "node 0 must be the same for both SparseMerkleTree and MerkleStore"
    );
    assert_eq!(
        smt.get_node(NodeIndex::make(SMT_MAX_DEPTH, 1)).unwrap(),
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 1)).unwrap(),
        "node 1 must be the same for both SparseMerkleTree and MerkleStore"
    );
    assert_eq!(
        smt.get_node(NodeIndex::make(SMT_MAX_DEPTH, 2)).unwrap(),
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 2)).unwrap(),
        "node 2 must be the same for both SparseMerkleTree and MerkleStore"
    );
    assert_eq!(
        smt.get_node(NodeIndex::make(SMT_MAX_DEPTH, 3)).unwrap(),
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 3)).unwrap(),
        "node 3 must be the same for both SparseMerkleTree and MerkleStore"
    );
    assert_eq!(
        smt.get_node(NodeIndex::make(SMT_MAX_DEPTH, 4)).unwrap(),
        store.get_node(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 4)).unwrap(),
        "node 4 must be the same for both SparseMerkleTree and MerkleStore"
    );

    // STORE MERKLE PATH MATCHES ==============================================================
    // assert the merkle path returned by the store is the same as the one in the tree
    let result = store.get_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 0)).unwrap();
    assert_eq!(
        VALUES4[0], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        smt.open(&LeafIndex::<SMT_MAX_DEPTH>::new(0).unwrap()).path,
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 0)),
        "path for index 0 must exist"
    );

    let result = store.get_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 1)).unwrap();
    assert_eq!(
        VALUES4[1], result.value,
        "Value for merkle path at index 1 must match leaf value"
    );
    assert_eq!(
        smt.open(&LeafIndex::<SMT_MAX_DEPTH>::new(1).unwrap()).path,
        result.path,
        "merkle path for index 1 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 1)),
        "path for index 1 must exist"
    );

    let result = store.get_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 2)).unwrap();
    assert_eq!(
        VALUES4[2], result.value,
        "Value for merkle path at index 2 must match leaf value"
    );
    assert_eq!(
        smt.open(&LeafIndex::<SMT_MAX_DEPTH>::new(2).unwrap()).path,
        result.path,
        "merkle path for index 2 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 2)),
        "path for index 2 must exist"
    );

    let result = store.get_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 3)).unwrap();
    assert_eq!(
        VALUES4[3], result.value,
        "Value for merkle path at index 3 must match leaf value"
    );
    assert_eq!(
        smt.open(&LeafIndex::<SMT_MAX_DEPTH>::new(3).unwrap()).path,
        result.path,
        "merkle path for index 3 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 3)),
        "path for index 3 must exist"
    );

    let result = store.get_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 4)).unwrap();
    assert_eq!(
        Word::default(),
        result.value,
        "Value for merkle path at index 4 must match leaf value"
    );
    assert_eq!(
        smt.open(&LeafIndex::<SMT_MAX_DEPTH>::new(4).unwrap()).path,
        result.path,
        "merkle path for index 4 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(smt.root(), NodeIndex::make(SMT_MAX_DEPTH, 4)),
        "path for index 4 must exist"
    );
}

#[test]
fn test_add_merkle_paths() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;

    let i0 = 0;
    let p0 = mtree.get_path(NodeIndex::make(2, i0)).unwrap();

    let i1 = 1;
    let p1 = mtree.get_path(NodeIndex::make(2, i1)).unwrap();

    let i2 = 2;
    let p2 = mtree.get_path(NodeIndex::make(2, i2)).unwrap();

    let i3 = 3;
    let p3 = mtree.get_path(NodeIndex::make(2, i3)).unwrap();

    let paths = [
        (i0, VALUES4[i0 as usize], p0),
        (i1, VALUES4[i1 as usize], p1),
        (i2, VALUES4[i2 as usize], p2),
        (i3, VALUES4[i3 as usize], p3),
    ];

    let mut store = MerkleStore::default();
    store.add_merkle_paths(paths.clone()).expect("the valid paths must work");

    let pmt = PartialMerkleTree::with_paths(paths).unwrap();

    // STORE LEAVES ARE CORRECT ==============================================================
    // checks the leaves in the store corresponds to the expected values
    assert_eq!(
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 0)).unwrap(),
        VALUES4[0],
        "node 0 must be in the pmt"
    );
    assert_eq!(
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 1)).unwrap(),
        VALUES4[1],
        "node 1 must be in the pmt"
    );
    assert_eq!(
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 2)).unwrap(),
        VALUES4[2],
        "node 2 must be in the pmt"
    );
    assert_eq!(
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 3)).unwrap(),
        VALUES4[3],
        "node 3 must be in the pmt"
    );

    // STORE LEAVES MATCH PMT ================================================================
    // sanity check the values returned by the store and the pmt
    assert_eq!(
        pmt.get_node(NodeIndex::make(pmt.max_depth(), 0)).unwrap(),
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 0)).unwrap(),
        "node 0 must be the same for both PartialMerkleTree and MerkleStore"
    );
    assert_eq!(
        pmt.get_node(NodeIndex::make(pmt.max_depth(), 1)).unwrap(),
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 1)).unwrap(),
        "node 1 must be the same for both PartialMerkleTree and MerkleStore"
    );
    assert_eq!(
        pmt.get_node(NodeIndex::make(pmt.max_depth(), 2)).unwrap(),
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 2)).unwrap(),
        "node 2 must be the same for both PartialMerkleTree and MerkleStore"
    );
    assert_eq!(
        pmt.get_node(NodeIndex::make(pmt.max_depth(), 3)).unwrap(),
        store.get_node(pmt.root(), NodeIndex::make(pmt.max_depth(), 3)).unwrap(),
        "node 3 must be the same for both PartialMerkleTree and MerkleStore"
    );

    // STORE MERKLE PATH MATCHES ==============================================================
    // assert the merkle path returned by the store is the same as the one in the pmt
    let result = store.get_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 0)).unwrap();
    assert_eq!(
        VALUES4[0], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        pmt.get_path(NodeIndex::make(pmt.max_depth(), 0)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 0)),
        "path for index 0 must exist"
    );

    let result = store.get_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 1)).unwrap();
    assert_eq!(
        VALUES4[1], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        pmt.get_path(NodeIndex::make(pmt.max_depth(), 1)).unwrap(),
        result.path,
        "merkle path for index 1 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 1)),
        "path for index 1 must exist"
    );

    let result = store.get_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 2)).unwrap();
    assert_eq!(
        VALUES4[2], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        pmt.get_path(NodeIndex::make(pmt.max_depth(), 2)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 2)),
        "path for index 2 must exist"
    );

    let result = store.get_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 3)).unwrap();
    assert_eq!(
        VALUES4[3], result.value,
        "Value for merkle path at index 0 must match leaf value"
    );
    assert_eq!(
        pmt.get_path(NodeIndex::make(pmt.max_depth(), 3)).unwrap(),
        result.path,
        "merkle path for index 0 must be the same for the MerkleTree and MerkleStore"
    );
    assert!(
        store.has_path(pmt.root(), NodeIndex::make(pmt.max_depth(), 3)),
        "path for index 3 must exist"
    );

    Ok(())
}

#[test]
fn wont_open_to_different_depth_root() {
    let empty = EmptySubtreeRoots::empty_hashes(64);
    let a = Word::new([ONE; 4]);
    let b = Word::new([Felt::new_unchecked(2); 4]);

    // Compute the root for a different depth. We cherry-pick this specific depth to prevent a
    // regression to a bug in the past that allowed the user to fetch a node at a depth lower than
    // the inserted path of a Merkle tree.
    let mut root = Eidos::merge(&[a, b]);
    for depth in (1..=63).rev() {
        root = Eidos::merge(&[root, empty[depth]]);
    }

    // For this example, the depth of the Merkle tree is 1, as we have only two leaves. Here we
    // attempt to fetch a node on the maximum depth, and it should fail because the root shouldn't
    // exist for the set.
    let mtree = MerkleTree::new(vec![a, b]).unwrap();
    let store = MerkleStore::from(&mtree);
    let index = NodeIndex::root();
    let err = store.get_node(root, index).err().unwrap();
    assert_matches!(err, MerkleError::RootNotInStore(err_root) if err_root == root);
}

#[test]
fn store_path_opens_from_leaf() {
    let a = Word::new([ONE; 4]);
    let b = Word::new([Felt::new_unchecked(2); 4]);
    let c = Word::new([Felt::new_unchecked(3); 4]);
    let d = Word::new([Felt::new_unchecked(4); 4]);
    let e = Word::new([Felt::new_unchecked(5); 4]);
    let f = Word::new([Felt::new_unchecked(6); 4]);
    let g = Word::new([Felt::new_unchecked(7); 4]);
    let h = Word::new([Felt::new_unchecked(8); 4]);

    let i = Eidos::merge(&[a, b]);
    let j = Eidos::merge(&[c, d]);
    let k = Eidos::merge(&[e, f]);
    let l = Eidos::merge(&[g, h]);

    let m = Eidos::merge(&[i, j]);
    let n = Eidos::merge(&[k, l]);

    let root = Eidos::merge(&[m, n]);

    let mtree = MerkleTree::new(vec![a, b, c, d, e, f, g, h]).unwrap();
    let store = MerkleStore::from(&mtree);
    let path = store.get_path(root, NodeIndex::make(3, 1)).unwrap().path;

    let expected = MerklePath::new([a, j, n].to_vec());
    assert_eq!(path, expected);
}

#[test]
fn test_set_node() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;
    let mut store = MerkleStore::from(&mtree);
    let value = int_to_node(42);
    let index = NodeIndex::make(mtree.depth(), 0);
    let new_root = store.set_node(mtree.root(), index, value)?.root;
    assert_eq!(store.get_node(new_root, index).unwrap(), value, "value must have changed");

    Ok(())
}

#[test]
fn add_merkle_path_agrees_with_compute_root_on_an_empty_path() -> Result<(), MerkleError> {
    let node = int_to_node(42);
    let path = MerklePath::default();
    let expected_root = path.compute_root(0, node)?;

    let mut store = MerkleStore::new();
    let node_count = store.num_internal_nodes();
    assert_eq!(store.add_merkle_path(0, node, path)?, expected_root);
    assert_eq!(store.num_internal_nodes(), node_count);

    Ok(())
}

#[test]
fn set_node_at_the_root_index_returns_the_new_value_as_root() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;
    let mut store = MerkleStore::from(&mtree);
    let value = int_to_node(42);

    let updated = store.set_node(mtree.root(), NodeIndex::root(), value)?;
    assert_eq!(updated.root, value);
    assert!(updated.path.is_empty());
    assert!(matches!(
        store.get_path(updated.root, NodeIndex::root()),
        Err(MerkleError::RootNotInStore(root)) if root == value
    ));

    Ok(())
}

#[test]
fn test_constructors() -> Result<(), MerkleError> {
    let mtree = MerkleTree::new(VALUES4)?;
    let store = MerkleStore::from(&mtree);

    let depth = mtree.depth();
    let leaves = 2u64.pow(depth.into());
    for index in 0..leaves {
        let index = NodeIndex::make(depth, index);
        let value_path = store.get_path(mtree.root(), index)?;
        assert_eq!(mtree.get_path(index)?, value_path.path);
        assert!(
            store.has_path(mtree.root(), index),
            "path for index {} at depth {} must exist",
            index.position(),
            depth
        );
    }

    const DEPTH: u8 = 32;
    let smt = SimpleSmt::<DEPTH>::with_leaves(KEYS4.into_iter().zip(VALUES4)).unwrap();
    let store = MerkleStore::from(&smt);

    for key in KEYS4 {
        let index = NodeIndex::make(DEPTH, key);
        let value_path = store.get_path(smt.root(), index)?;
        assert_eq!(smt.open(&LeafIndex::<DEPTH>::new(key).unwrap()).path, value_path.path);
        assert!(
            store.has_path(smt.root(), index),
            "path for key {key} at depth {DEPTH} must exist"
        );
    }

    let d = 2;
    let paths = [
        (0, VALUES4[0], mtree.get_path(NodeIndex::make(d, 0)).unwrap()),
        (1, VALUES4[1], mtree.get_path(NodeIndex::make(d, 1)).unwrap()),
        (2, VALUES4[2], mtree.get_path(NodeIndex::make(d, 2)).unwrap()),
        (3, VALUES4[3], mtree.get_path(NodeIndex::make(d, 3)).unwrap()),
    ];

    let mut store1 = MerkleStore::default();
    store1.add_merkle_paths(paths.clone())?;

    let mut store2 = MerkleStore::default();
    store2.add_merkle_path(0, VALUES4[0], mtree.get_path(NodeIndex::make(d, 0))?)?;
    store2.add_merkle_path(1, VALUES4[1], mtree.get_path(NodeIndex::make(d, 1))?)?;
    store2.add_merkle_path(2, VALUES4[2], mtree.get_path(NodeIndex::make(d, 2))?)?;
    store2.add_merkle_path(3, VALUES4[3], mtree.get_path(NodeIndex::make(d, 3))?)?;
    let pmt = PartialMerkleTree::with_paths(paths).unwrap();

    for key in [0, 1, 2, 3] {
        let index = NodeIndex::make(d, key);
        let value_path1 = store1.get_path(pmt.root(), index)?;
        let value_path2 = store2.get_path(pmt.root(), index)?;
        assert_eq!(value_path1, value_path2);

        let index = NodeIndex::make(d, key);
        assert_eq!(pmt.get_path(index)?, value_path1.path);
        assert!(
            store1.has_path(pmt.root(), index),
            "path for key {key} at depth {d} must exist in store1"
        );
        assert!(
            store2.has_path(pmt.root(), index),
            "path for key {key} at depth {d} must exist in store2"
        );
    }

    Ok(())
}

#[test]
fn node_path_should_be_truncated_by_midtier_insert() {
    let key = 0b11010010_11001100_11001100_11001100_11001100_11001100_11001100_11001100_u64;

    let mut store = MerkleStore::new();
    let root: Word = EmptySubtreeRoots::empty_hashes(64)[0];

    // insert first node - works as expected
    let depth = 64;
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    let index = NodeIndex::new(depth, key).unwrap();
    let root = store.set_node(root, index, node).unwrap().root;
    let result = store.get_node(root, index).unwrap();
    let path = store.get_path(root, index).unwrap().path;
    assert_eq!(node, result);
    assert_eq!(path.depth(), depth);
    assert!(path.verify(index.position(), result, &root).is_ok());
    assert!(store.has_path(root, index), "path for first inserted node must exist");

    // flip the first bit of the key and insert the second node on a different depth
    let key = key ^ (1 << 63);
    let key = key >> 8;
    let depth = 56;
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    let index = NodeIndex::new(depth, key).unwrap();
    let root = store.set_node(root, index, node).unwrap().root;
    let result = store.get_node(root, index).unwrap();
    let path = store.get_path(root, index).unwrap().path;
    assert_eq!(node, result);
    assert_eq!(path.depth(), depth);
    assert!(path.verify(index.position(), result, &root).is_ok());
    assert!(store.has_path(root, index), "path for second inserted node must exist");

    // attempt to fetch a path of the second node to depth 64
    // should fail because the previously inserted node will remove its sub-tree from the set
    let key = key << 8;
    let index = NodeIndex::new(64, key).unwrap();
    assert!(store.get_node(root, index).is_err());
}

// LEAF TRAVERSAL
// ================================================================================================

#[test]
fn non_empty_leaves_at_depth_zero_returns_the_root_unchanged() {
    let store = MerkleStore::new();
    let empty_root = EmptySubtreeRoots::empty_hashes(0)[0];
    let internal_root = EmptySubtreeRoots::empty_hashes(1)[0];
    assert_ne!(empty_root, VALUES4[0]);
    for root in [empty_root, VALUES4[0], internal_root] {
        assert!(store.non_empty_leaves(root, 0).eq([(NodeIndex::root(), root)]));
    }
}

#[test]
fn non_empty_leaves_stops_at_maximum_index_depth() -> Result<(), MerkleError> {
    let mut store = MerkleStore::new();
    // The last addressable leaf is itself the root of another tree in the store.
    let leaf = store.merge_roots(VALUES4[0], VALUES4[1])?;
    let index = NodeIndex::make(64, u64::MAX);
    let root = store.set_node(*EmptySubtreeRoots::entry(64, 0), index, leaf)?.root;

    let parent = index.parent();
    let parent_hash = store.get_node(root, parent)?;
    assert!(store.non_empty_leaves(root, 63).eq([(parent, parent_hash)]));
    for depth in [64, 65] {
        assert!(store.non_empty_leaves(root, depth).eq([(index, leaf)]));
    }
    Ok(())
}

#[test]
fn non_empty_leaves_caps_empty_root_filtering() -> Result<(), MerkleError> {
    let mut store = MerkleStore::new();
    let leaf = *EmptySubtreeRoots::entry(65, 0);
    let index = NodeIndex::make(64, u64::MAX);
    let root = store.set_node(*EmptySubtreeRoots::entry(64, 0), index, leaf)?.root;

    for depth in [64, 65, u8::MAX] {
        assert!(store.non_empty_leaves(root, depth).eq([(index, leaf)]));
    }
    Ok(())
}

#[test]
fn non_empty_leaves_skips_bare_empty_roots() {
    let store = MerkleStore::new();
    let empty = *EmptySubtreeRoots::entry(0, 0);
    for depth in [1, 64, u8::MAX] {
        assert!(store.non_empty_leaves(VALUES4[0], depth).eq([(NodeIndex::root(), VALUES4[0])]));
        assert!(store.non_empty_leaves(empty, depth).next().is_none(), "depth {depth}");
    }
}

#[test]
fn non_empty_leaves_traverses_overwritten_empty_roots() {
    let mut store = MerkleStore::new();
    let root = *EmptySubtreeRoots::entry(1, 0);
    store.extend([InnerNodeInfo {
        value: root,
        left: VALUES4[0],
        right: VALUES4[1],
    }]);
    assert!(
        store
            .non_empty_leaves(root, 1)
            .eq([(NodeIndex::make(1, 1), VALUES4[1]), (NodeIndex::make(1, 0), VALUES4[0]),])
    );
}

#[test]
fn non_empty_leaves_prunes_deep_empty_roots() {
    let store = MerkleStore::new();
    for depth in [129, u8::MAX] {
        let root = *EmptySubtreeRoots::entry(depth, 0);
        assert!(store.non_empty_leaves(root, depth).next().is_none());
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]

    #[test]
    fn non_empty_leaves_matches_single_leaf_smt_proptest(
        position in proptest::prelude::any::<u64>(),
        empty_height in 1u8..=u8::MAX,
        depth in 64u8..=u8::MAX,
    ) {
        let value = *EmptySubtreeRoots::entry(empty_height, 0);
        let tree = SimpleSmt::<64>::with_leaves([(position, value)]).unwrap();
        let store = MerkleStore::from(&tree);
        let expected: alloc::vec::Vec<_> = tree.leaves()
            .map(|(position, value)| (NodeIndex::make(64, position), *value)).collect();
        let actual: alloc::vec::Vec<_> = store.non_empty_leaves(tree.root(), depth).collect();
        proptest::prop_assert_eq!(actual, expected);
    }
}

#[test]
fn get_leaf_depth_depth_0_reports_bare_leaf_roots_as_not_in_store() {
    // The store tracks only internal nodes, so the depth-zero empty root (a bare leaf) is
    // reported as not in the store; this early return happens before any path computation.
    let store = MerkleStore::new();
    let root = EmptySubtreeRoots::empty_hashes(0)[0];
    assert!(matches!(
        store.get_leaf_depth(root, 0, 0),
        Err(MerkleError::RootNotInStore(r)) if r == root
    ));
}

#[test]
fn get_leaf_depth_validates_the_index_before_looking_up_the_root() {
    let store = MerkleStore::new();
    let root = VALUES4[0];
    assert_matches!(store.get_leaf_depth(root, 65, 0), Err(MerkleError::DepthTooBig(65)));
    assert_matches!(
        store.get_leaf_depth(root, 1, 2),
        Err(MerkleError::InvalidNodeIndex { depth: 1, position: 2 })
    );
    assert_matches!(
        store.get_leaf_depth(root, 64, u64::MAX),
        Err(MerkleError::RootNotInStore(actual)) if actual == root
    );
}

#[test]
fn get_leaf_depth_depth_0_does_not_overflow_the_path_shift() {
    // Regression: computing the path used to shift by the full 64-bit width for a depth-zero
    // tree, which panics in debug builds and relies on target-dependent shift masking in
    // release builds. Querying an internal root (present in the pre-populated store) at depth
    // zero reaches the path computation and must report that no leaf fits within depth zero.
    let store = MerkleStore::new();
    let root = EmptySubtreeRoots::empty_hashes(1)[0];
    assert!(matches!(store.get_leaf_depth(root, 0, 0), Err(MerkleError::DepthTooBig(1))));
}

#[test]
fn get_leaf_depth_works_depth_64() {
    let mut store = MerkleStore::new();
    let mut root: Word = EmptySubtreeRoots::empty_hashes(64)[0];
    let key = u64::MAX;

    // this will create a rainbow tree and test all opening to depth 64
    for d in 0..64 {
        let k = key & (u64::MAX >> d);
        let node = Word::from([Felt::new_unchecked(k); Word::NUM_ELEMENTS]);
        let index = NodeIndex::new(64, k).unwrap();

        // assert the leaf doesn't exist before the insert. the returned depth should always
        // increment with the paths count of the set, as they are intersecting one another up to
        // the first bits of the used key.
        assert_eq!(d, store.get_leaf_depth(root, 64, k).unwrap());

        // insert and assert the correct depth
        root = store.set_node(root, index, node).unwrap().root;
        assert_eq!(64, store.get_leaf_depth(root, 64, k).unwrap());
    }
}

#[test]
fn get_leaf_depth_works_with_incremental_depth() {
    let mut store = MerkleStore::new();
    let mut root: Word = EmptySubtreeRoots::empty_hashes(64)[0];

    // insert some path to the left of the root and assert it
    let key = 0b01001011_10110110_00001101_01110100_00111011_10101101_00000100_01000001_u64;
    assert_eq!(0, store.get_leaf_depth(root, 64, key).unwrap());
    let depth = 64;
    let index = NodeIndex::new(depth, key).unwrap();
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    root = store.set_node(root, index, node).unwrap().root;
    assert_eq!(depth, store.get_leaf_depth(root, 64, key).unwrap());

    // flip the key to the right of the root and insert some content on depth 16
    let key = 0b11001011_10110110_00000000_00000000_00000000_00000000_00000000_00000000_u64;
    assert_eq!(1, store.get_leaf_depth(root, 64, key).unwrap());
    let depth = 16;
    let index = NodeIndex::new(depth, key >> (64 - depth)).unwrap();
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    root = store.set_node(root, index, node).unwrap().root;
    assert_eq!(depth, store.get_leaf_depth(root, 64, key).unwrap());

    // attempt the sibling of the previous leaf
    let key = 0b11001011_10110111_00000000_00000000_00000000_00000000_00000000_00000000_u64;
    assert_eq!(16, store.get_leaf_depth(root, 64, key).unwrap());
    let index = NodeIndex::new(depth, key >> (64 - depth)).unwrap();
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    root = store.set_node(root, index, node).unwrap().root;
    assert_eq!(depth, store.get_leaf_depth(root, 64, key).unwrap());

    // move down to the next depth and assert correct behavior
    let key = 0b11001011_10110100_00000000_00000000_00000000_00000000_00000000_00000000_u64;
    assert_eq!(15, store.get_leaf_depth(root, 64, key).unwrap());
    let depth = 17;
    let index = NodeIndex::new(depth, key >> (64 - depth)).unwrap();
    let node = Word::from([Felt::new_unchecked(key); Word::NUM_ELEMENTS]);
    root = store.set_node(root, index, node).unwrap().root;
    assert_eq!(depth, store.get_leaf_depth(root, 64, key).unwrap());
}

#[test]
fn get_leaf_depth_works_with_depth_8() {
    let mut store = MerkleStore::new();
    let mut root: Word = EmptySubtreeRoots::empty_hashes(8)[0];

    // insert some random, 8 depth keys. `a` diverges from the first bit
    let a = 0b01101001_u64;
    let b = 0b10011001_u64;
    let c = 0b10010110_u64;
    let d = 0b11110110_u64;

    for k in [a, b, c, d] {
        let index = NodeIndex::new(8, k).unwrap();
        let node = Word::from([Felt::new_unchecked(k); Word::NUM_ELEMENTS]);
        root = store.set_node(root, index, node).unwrap().root;
    }

    // assert all leaves returns the inserted depth
    for k in [a, b, c, d] {
        assert_eq!(8, store.get_leaf_depth(root, 8, k).unwrap());
    }

    // flip last bit of a and expect it to return the same depth, but for an empty node
    assert_eq!(8, store.get_leaf_depth(root, 8, 0b01101000_u64).unwrap());

    // flip fourth bit of a and expect an empty node on depth 4
    assert_eq!(4, store.get_leaf_depth(root, 8, 0b01111001_u64).unwrap());

    // flip third bit of a and expect an empty node on depth 3
    assert_eq!(3, store.get_leaf_depth(root, 8, 0b01001001_u64).unwrap());

    // flip second bit of a and expect an empty node on depth 2
    assert_eq!(2, store.get_leaf_depth(root, 8, 0b00101001_u64).unwrap());

    // flip fourth bit of c and expect an empty node on depth 4
    assert_eq!(4, store.get_leaf_depth(root, 8, 0b10000110_u64).unwrap());

    // flip second bit of d and expect an empty node on depth 3 as depth 2 conflicts with b and c
    assert_eq!(3, store.get_leaf_depth(root, 8, 0b10110110_u64).unwrap());

    // duplicate the tree on `a` and assert the depth is short-circuited by such sub-tree
    let index = NodeIndex::new(8, a).unwrap();
    root = store.set_node(root, index, root).unwrap().root;
    assert_matches!(store.get_leaf_depth(root, 8, a).unwrap_err(), MerkleError::DepthTooBig(9));
}

#[test]
fn find_lone_leaf() {
    let mut store = MerkleStore::new();
    let empty = EmptySubtreeRoots::empty_hashes(64);
    let mut root: Word = empty[0];

    // insert a single leaf into the store at depth 64
    let key_a = 0b01010101_10101010_00001111_01110100_00111011_10101101_00000100_01000001_u64;
    let idx_a = NodeIndex::make(64, key_a);
    let val_a = Word::from([ONE, ONE, ONE, ONE]);
    root = store.set_node(root, idx_a, val_a).unwrap().root;

    // for every ancestor of A, A should be a long leaf
    for depth in 1..64 {
        let parent_index = NodeIndex::make(depth, key_a >> (64 - depth));
        let parent = store.get_node(root, parent_index).unwrap();

        let res = store.find_lone_leaf(parent, parent_index, 64).unwrap();
        assert_eq!(res, Some((idx_a, val_a)));
    }

    // insert another leaf into the store such that it has the same 8 bit prefix as A
    let key_b = 0b01010101_01111010_00001111_01110100_00111011_10101101_00000100_01000001_u64;
    let idx_b = NodeIndex::make(64, key_b);
    let val_b = Word::from([ONE, ONE, ONE, ZERO]);
    root = store.set_node(root, idx_b, val_b).unwrap().root;

    // for any node which is common between A and B, find_lone_leaf() should return None as the
    // node has two descendants
    for depth in 1..9 {
        let parent_index = NodeIndex::make(depth, key_a >> (64 - depth));
        let parent = store.get_node(root, parent_index).unwrap();

        let res = store.find_lone_leaf(parent, parent_index, 64).unwrap();
        assert_eq!(res, None);
    }

    // for other ancestors of A and B, A and B should be lone leaves respectively
    for depth in 9..64 {
        let parent_index = NodeIndex::make(depth, key_a >> (64 - depth));
        let parent = store.get_node(root, parent_index).unwrap();

        let res = store.find_lone_leaf(parent, parent_index, 64).unwrap();
        assert_eq!(res, Some((idx_a, val_a)));
    }

    for depth in 9..64 {
        let parent_index = NodeIndex::make(depth, key_b >> (64 - depth));
        let parent = store.get_node(root, parent_index).unwrap();

        let res = store.find_lone_leaf(parent, parent_index, 64).unwrap();
        assert_eq!(res, Some((idx_b, val_b)));
    }

    // for any other node, find_lone_leaf() should return None as they have no leaf nodes
    let parent_index = NodeIndex::make(16, 0b01010101_11111111);
    let parent = store.get_node(root, parent_index).unwrap();
    let res = store.find_lone_leaf(parent, parent_index, 64).unwrap();
    assert_eq!(res, None);
}

#[test]
fn find_lone_leaf_in_trees_shallower_than_64() {
    for tree_depth in [1u8, 2, 8, 16, 63] {
        let mut store = MerkleStore::new();
        let empty = EmptySubtreeRoots::empty_hashes(tree_depth);
        let mut root: Word = empty[0];

        // a single leaf at the bottom of the tree is a lone leaf for every one of its ancestors
        let key = (0b0101_0110_u64 << 8 | 0b1010_0101) & ((1u64 << tree_depth) - 1);
        let idx = NodeIndex::make(tree_depth, key);
        let val = Word::from([ONE, ONE, ONE, ONE]);
        root = store.set_node(root, idx, val).unwrap().root;

        for depth in 0..tree_depth {
            let parent_index = NodeIndex::make(depth, key >> (tree_depth - depth));
            let parent = store.get_node(root, parent_index).unwrap();
            let res = store.find_lone_leaf(parent, parent_index, tree_depth).unwrap();
            assert_eq!(res, Some((idx, val)), "tree_depth {tree_depth}, depth {depth}");
        }
    }

    // a second leaf below the root makes the root's lone-leaf lookup return None
    let mut store = MerkleStore::new();
    let empty = EmptySubtreeRoots::empty_hashes(8);
    let mut root: Word = empty[0];
    root = store
        .set_node(root, NodeIndex::make(8, 0b0000_0001), Word::from([ONE, ONE, ONE, ONE]))
        .unwrap()
        .root;
    root = store
        .set_node(root, NodeIndex::make(8, 0b1000_0001), Word::from([ONE, ONE, ONE, ZERO]))
        .unwrap()
        .root;
    let root_index = NodeIndex::make(0, 0);
    let node = store.get_node(root, root_index).unwrap();
    assert_eq!(store.find_lone_leaf(node, root_index, 8).unwrap(), None);
}

// SUBSET EXTRACTION
// ================================================================================================

#[test]
fn subset_copies_shared_children_and_ignores_missing_roots() -> Result<(), MerkleError> {
    let [a, b, c, d] = VALUES4;
    let tree = MerkleTree::new([a, b, a, b])?;
    let expected = MerkleStore::from(&tree);
    let mut store = expected.clone();
    store.merge_roots(c, d)?;

    assert_eq!(store.subset([tree.root(), a].iter()), expected);
    assert_eq!(store.subset([a, tree.root()].iter()), expected);
    Ok(())
}

#[test]
fn subset_copies_descendants_of_an_overwritten_empty_root() -> Result<(), MerkleError> {
    let empty_root = *EmptySubtreeRoots::entry(1, 0);
    let mut expected = MerkleStore::new();
    let child = expected.merge_roots(VALUES4[0], VALUES4[1])?;
    expected.extend([InnerNodeInfo {
        value: empty_root,
        left: child,
        right: child,
    }]);
    let mut source = expected.clone();
    source.merge_roots(VALUES4[2], VALUES4[3])?;

    let subset = source.subset([empty_root, empty_root].iter());
    assert_eq!(subset, expected);
    assert_eq!(subset.get_node(empty_root, NodeIndex::make(2, 0))?, VALUES4[0]);
    Ok(())
}

#[test]
fn subset_expansion_tracks_only_stored_internal_nodes() -> Result<(), MerkleError> {
    let mut source = MerkleStore::new();
    let mut subset = MerkleStore::new();
    let mut expanded = crate::Set::new();
    for value in 10_000..11_024 {
        let root = int_to_node(value);
        assert!(!source.nodes.contains_key(&root));
        subset.clone_tree_from(root, &source, &mut expanded);
    }
    assert!(expanded.is_empty());
    assert_eq!(subset, MerkleStore::new());

    let root = source.merge_roots(VALUES4[0], VALUES4[1])?;
    subset.clone_tree_from(root, &source, &mut expanded);
    assert_eq!(expanded, crate::Set::from([root]));
    assert_eq!(subset.get_node(root, NodeIndex::make(1, 0))?, VALUES4[0]);
    assert_eq!(subset.get_node(root, NodeIndex::make(1, 1))?, VALUES4[1]);
    Ok(())
}

#[test]
fn subset_copies_a_bounded_deep_node_chain() {
    const LENGTH: u64 = 1024;

    // Explicit store links form a bounded chain beyond normal tree depth.
    let expected: MerkleStore = (1..=LENGTH)
        .map(|value| InnerNodeInfo {
            value: int_to_node(value),
            left: int_to_node(value + 1),
            right: int_to_node(LENGTH + 2),
        })
        .collect();
    assert_eq!(expected.nodes.len(), MerkleStore::new().nodes.len() + LENGTH as usize);
    let mut source = expected.clone();
    source.extend([InnerNodeInfo {
        value: int_to_node(LENGTH + 3),
        left: int_to_node(LENGTH + 4),
        right: int_to_node(LENGTH + 5),
    }]);

    assert_eq!(source.subset([int_to_node(1)].iter()), expected);
}

#[test]
fn subset_copies_each_reachable_node_in_a_cycle() {
    let [a, b, c, unrelated] = VALUES4;
    let leaf = int_to_node(5);
    let expected: MerkleStore = [
        InnerNodeInfo { value: a, left: b, right: c },
        InnerNodeInfo { value: b, left: a, right: c },
        InnerNodeInfo { value: c, left: c, right: leaf },
    ]
    .into_iter()
    .collect();
    assert_eq!(expected.nodes.len(), MerkleStore::new().nodes.len() + 3);
    let mut source = expected.clone();
    source.extend([InnerNodeInfo {
        value: unrelated,
        left: leaf,
        right: leaf,
    }]);

    assert_eq!(source.subset([a, b, a].iter()), expected);
}

#[test]
fn mstore_subset() {
    // add a Merkle tree of depth 3 to the store
    let mtree = MerkleTree::new(VALUES8).unwrap();
    let mut store = MerkleStore::default();
    let empty_store_num_nodes = store.nodes.len();
    store.extend(mtree.inner_nodes());

    // build 3 subtrees contained within the above Merkle tree; note that subtree2 is a subset
    // of subtree1
    let subtree1 = MerkleTree::new(&VALUES8[..4]).unwrap();
    let subtree2 = MerkleTree::new(&VALUES8[2..4]).unwrap();
    let subtree3 = MerkleTree::new(&VALUES8[6..]).unwrap();

    // --- extract all 3 subtrees ---------------------------------------------

    let substore = store.subset([subtree1.root(), subtree2.root(), subtree3.root()].iter());

    // number of nodes should increase by 4: 3 nodes form subtree1 and 1 node from subtree3
    assert_eq!(substore.nodes.len(), empty_store_num_nodes + 4);

    // make sure paths that all subtrees are in the store
    check_mstore_subtree(&substore, &subtree1);
    check_mstore_subtree(&substore, &subtree2);
    check_mstore_subtree(&substore, &subtree3);

    // --- extract subtrees 1 and 3 -------------------------------------------
    // this should give the same result as above as subtree2 is nested within subtree1

    let substore = store.subset([subtree1.root(), subtree3.root()].iter());

    // number of nodes should increase by 4: 3 nodes form subtree1 and 1 node from subtree3
    assert_eq!(substore.nodes.len(), empty_store_num_nodes + 4);

    // make sure paths that all subtrees are in the store
    check_mstore_subtree(&substore, &subtree1);
    check_mstore_subtree(&substore, &subtree2);
    check_mstore_subtree(&substore, &subtree3);
}

fn check_mstore_subtree(store: &MerkleStore, subtree: &MerkleTree) {
    for (i, value) in subtree.leaves() {
        let index = NodeIndex::new(subtree.depth(), i).unwrap();
        let path1 = store.get_path(subtree.root(), index).unwrap();
        assert_eq!(path1.value, *value);

        let path2 = subtree.get_path(index).unwrap();
        assert_eq!(path1.path, path2);
        assert!(store.has_path(subtree.root(), index), "path for leaf {i} must exist");
    }
}

// SERIALIZATION
// ================================================================================================

const STORE_HEADER: &[u8] = b"MRKSTORE\x01";

#[cfg(feature = "std")]
#[test]
fn test_serialization() -> Result<(), Box<dyn Error>> {
    // Equal, non-empty children must not be mistaken for canonical empty nodes.
    for leaves in [VALUES4, [VALUES4[0]; 4]] {
        let mtree = MerkleTree::new(leaves)?;
        let store = MerkleStore::from(&mtree);
        let bytes = store.to_bytes();
        // Only the tree's distinct inner nodes should appear in the payload.
        let nodes: BTreeMap<_, _> =
            mtree.inner_nodes().map(|node| (node.value, (node.left, node.right))).collect();
        let mut expected_bytes = STORE_HEADER.to_vec();
        (nodes.len() as u64).write_into(&mut expected_bytes);
        for (key, node) in nodes {
            key.write_into(&mut expected_bytes);
            node.write_into(&mut expected_bytes);
        }
        assert_eq!(bytes, expected_bytes);

        // The reader also accepts older payloads that explicitly include empty nodes.
        let mut full_bytes = STORE_HEADER.to_vec();
        (store.num_internal_nodes() as u64).write_into(&mut full_bytes);
        for node in store.inner_nodes() {
            node.value.write_into(&mut full_bytes);
            node.left.write_into(&mut full_bytes);
            node.right.write_into(&mut full_bytes);
        }
        for payload in [&bytes, &full_bytes] {
            let mut decoded = MerkleStore::read_from_bytes(payload)?;
            assert_eq!(store, decoded);
            assert_eq!(decoded.to_bytes(), bytes);
            for (position, leaf) in leaves.into_iter().enumerate() {
                let index = NodeIndex::new(2, position as u64)?;
                let proof = decoded.get_path(mtree.root(), index)?;
                assert_eq!(proof.value, leaf);
                assert_eq!(proof.path, mtree.get_path(index)?);
            }

            let new_root = decoded.set_node(mtree.root(), NodeIndex::new(2, 1)?, VALUES8[7])?.root;
            let mut updated = mtree.clone();
            updated.update_leaf(1, VALUES8[7])?;
            assert_eq!(new_root, updated.root());
        }
    }
    Ok(())
}

#[test]
fn deserialize_rejects_unversioned_store() {
    // Unversioned encoding: a u64 node count followed by parent/left/right words.
    let parent = Eidos::merge(&[VALUES4[0], VALUES4[1]]);
    let mut bytes = 1u64.to_bytes();
    parent.write_into(&mut bytes);
    VALUES4[0].write_into(&mut bytes);
    VALUES4[1].write_into(&mut bytes);

    assert!(matches!(
        MerkleStore::read_from_bytes(&bytes),
        Err(DeserializationError::InvalidValue(message))
            if message == "unsupported MerkleStore format: expected a versioned encoding"
    ));
}

#[test]
fn deserialize_checks_version_before_node_count() {
    for version in [0, 2, u8::MAX] {
        let mut bytes = STORE_HEADER.to_vec();
        bytes[8] = version;
        // No node count follows: the version error must take precedence over UnexpectedEOF.
        assert!(matches!(
            MerkleStore::read_from_bytes(&bytes),
            Err(DeserializationError::InvalidValue(message))
                if message == format!("unsupported MerkleStore version {version} (expected 1)")
        ));
    }
}

#[test]
fn deserialize_accepts_empty_versioned_store() {
    let mut bytes = STORE_HEADER.to_vec();
    0u64.write_into(&mut bytes);
    assert_eq!(bytes.len(), MerkleStore::min_serialized_size());
    assert_eq!(MerkleStore::read_from_bytes(&bytes).unwrap(), MerkleStore::default());
}

#[test]
fn serialization_preserves_noncanonical_children_at_empty_node_keys() {
    use crate::utils::{ByteReader, SliceReader};

    let key = *EmptySubtreeRoots::entry(64, 0);
    for right in [VALUES4[0], VALUES4[1]] {
        let node = super::StoreNode { left: VALUES4[0], right };
        let mut store = MerkleStore::default();
        store.nodes.insert(key, node);
        let bytes = store.to_bytes();
        let mut expected_bytes = STORE_HEADER.to_vec();
        (1u64, key, node).write_into(&mut expected_bytes);
        assert_eq!(bytes, expected_bytes);
        let mut reader = SliceReader::new(&bytes[STORE_HEADER.len()..]);
        assert_eq!(reader.read_u64().unwrap(), 1);
        assert_eq!(Word::read_from(&mut reader).unwrap(), key);
        assert_eq!(super::StoreNode::read_from(&mut reader).unwrap(), node);
        assert!(!reader.has_more_bytes());
    }
}

#[test]
fn serialize_omits_canonical_empty_nodes() {
    let mut bytes = STORE_HEADER.to_vec();
    0u64.write_into(&mut bytes);
    assert_eq!(bytes.len(), MerkleStore::min_serialized_size());
    assert_eq!(MerkleStore::default().to_bytes(), bytes);
    let decoded = MerkleStore::read_from_bytes(&bytes).unwrap();
    assert_eq!(decoded, MerkleStore::default());
    for depth in [1, 64, 255] {
        let root = *EmptySubtreeRoots::entry(depth, 0);
        let path_depth = depth.min(SMT_MAX_DEPTH);
        let proof = decoded.get_path(root, NodeIndex::new(path_depth, 1).unwrap()).unwrap();
        assert_eq!(proof.value, *EmptySubtreeRoots::entry(depth, path_depth));
        assert_eq!(proof.path.compute_root(1, proof.value).unwrap(), root);
    }
}

#[test]
fn deserialize_rejects_oversized_length() {
    let mut bytes = STORE_HEADER.to_vec();
    u64::MAX.write_into(&mut bytes);

    let result = MerkleStore::read_from_bytes_with_budget(&bytes, bytes.len());
    assert!(matches!(
        result,
        Err(DeserializationError::InvalidValue(message))
            if message == "MerkleStore node count too large"
    ));
}

#[test]
fn deserialize_rejects_truncated_payload() {
    let mut bytes = STORE_HEADER.to_vec();
    1u64.write_into(&mut bytes);

    let result = MerkleStore::read_from_bytes(&bytes);
    assert!(matches!(result, Err(DeserializationError::UnexpectedEOF)));
}
