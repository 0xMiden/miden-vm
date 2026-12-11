use alloc::vec::Vec;

use crate::merkle::{
    NodeIndex,
    smt::{Map, SmtLeaf, large::subtree::Subtree},
};

/// Represents a storage update operation for a subtree.
///
/// Each variant explicitly indicates whether to store or delete a subtree at a given index.
#[derive(Debug, Clone)]
pub enum SubtreeUpdate {
    /// Store or update a subtree at the specified index.
    Store {
        /// The storage index, which must equal the subtree's root index.
        index: NodeIndex,
        /// The subtree data to store.
        subtree: Subtree,
    },
    /// Delete the subtree at the specified index.
    Delete {
        /// The index of the subtree to delete.
        index: NodeIndex,
    },
}

/// Owned decomposition of a [`StorageUpdates`] batch into its constituent parts.
///
/// This struct provides direct access to the individual components of a storage update
/// batch after transferring ownership from [`StorageUpdates::into_parts`].
#[derive(Debug)]
pub struct StorageUpdateParts {
    /// Leaf updates indexed by their position in the tree.
    ///
    /// `Some(leaf)` indicates an insertion or update, while `None` indicates deletion.
    pub leaf_updates: Map<u64, Option<SmtLeaf>>,

    /// Vector of subtree storage operations (Store or Delete) to be applied atomically.
    pub subtree_updates: Vec<SubtreeUpdate>,

    /// Net change in the number of stored leaf rows.
    ///
    /// Positive values indicate more leaves were added than removed,
    /// negative values indicate more leaves were removed than added.
    pub leaf_count_delta: isize,

    /// Net change in the total number of key-value entries across all leaves.
    ///
    /// Positive values indicate more entries were added than removed,
    /// negative values indicate more entries were removed than added.
    pub entry_count_delta: isize,
}

/// Represents a collection of changes to be applied atomically to an SMT storage backend.
///
/// This struct is used to batch multiple updates (to leaves and subtrees)
/// ensuring that they are persisted together as a single, consistent transaction.
/// It also tracks deltas for leaf and entry counts, allowing storage implementations
/// to maintain these counts accurately.
#[derive(Default, Debug, Clone)]
pub struct StorageUpdates {
    /// A map of updates to individual SMT leaves.
    /// The key is the logical leaf index (u64).
    /// - `Some(SmtLeaf)` indicates an insertion or update of the leaf at that index.
    /// - `None` indicates a deletion of the leaf at that index.
    leaf_updates: Map<u64, Option<SmtLeaf>>,

    /// Vector of subtree storage operations (Store or Delete) to be applied atomically.
    subtree_updates: Vec<SubtreeUpdate>,

    /// Caller-supplied changes to the leaf and entry counts, respectively.
    count_deltas: Option<(isize, isize)>,
}

impl StorageUpdates {
    /// Creates an empty batch. By default, storage derives the counts from the leaf updates.
    ///
    /// Setting or adjusting either count delta supplies both deltas, with the other initially zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a batch with precomputed changes to the leaf and entry counts.
    ///
    /// A leaf with no entries removes the leaf at its index. The deltas must equal the net changes
    /// in stored leaf rows and key-value entries. RocksDB uses the supplied values, including
    /// zero, without reading the previous leaves.
    pub fn from_parts(
        leaf_updates: Map<u64, Option<SmtLeaf>>,
        subtree_updates: impl IntoIterator<Item = SubtreeUpdate>,
        leaf_count_delta: isize,
        entry_count_delta: isize,
    ) -> Self {
        Self {
            leaf_updates: leaf_updates
                .into_iter()
                .map(|(index, leaf)| (index, leaf.and_then(nonempty_leaf)))
                .collect(),
            subtree_updates: subtree_updates.into_iter().collect(),
            count_deltas: Some((leaf_count_delta, entry_count_delta)),
        }
    }

    /// Adds a leaf insertion/update to the batch. A leaf with no entries is added as a removal.
    ///
    /// If a leaf at the same index was previously added to this batch, it will be replaced.
    pub fn insert_leaf(&mut self, index: u64, leaf: SmtLeaf) {
        self.leaf_updates.insert(index, nonempty_leaf(leaf));
    }

    /// Adds a leaf removal to the batch.
    ///
    /// If a leaf at the same index was previously added to this batch, it will be replaced.
    pub fn remove_leaf(&mut self, index: u64) {
        self.leaf_updates.insert(index, None);
    }

    /// Adds a subtree insertion/update to the batch.
    ///
    /// **Note:** This method does not deduplicate. If you call this multiple times with the
    /// same subtree index, multiple update operations will be added to the batch. The storage
    /// implementation will apply them in order, with the last one taking effect.
    pub fn insert_subtree(&mut self, subtree: Subtree) {
        let index = subtree.root_index();
        self.subtree_updates.push(SubtreeUpdate::Store { index, subtree });
    }

    /// Adds a subtree removal to the batch.
    ///
    /// **Note:** This method does not deduplicate. If you call this multiple times with the
    /// same subtree index, multiple delete operations will be added to the batch. The storage
    /// implementation will apply them in order, with the last one taking effect.
    pub fn remove_subtree(&mut self, index: NodeIndex) {
        self.subtree_updates.push(SubtreeUpdate::Delete { index });
    }

    /// Returns true if the batch contains no leaf or subtree updates.
    pub fn is_empty(&self) -> bool {
        self.leaf_updates.is_empty() && self.subtree_updates.is_empty()
    }

    /// Returns the number of leaf updates in this batch.
    pub fn leaf_update_count(&self) -> usize {
        self.leaf_updates.len()
    }

    /// Returns the number of subtree updates in this batch.
    pub fn subtree_update_count(&self) -> usize {
        self.subtree_updates.len()
    }

    /// Returns a reference to the leaf updates map.
    pub fn leaf_updates(&self) -> &Map<u64, Option<SmtLeaf>> {
        &self.leaf_updates
    }

    /// Returns a reference to the subtree updates vector.
    pub fn subtree_updates(&self) -> &[SubtreeUpdate] {
        &self.subtree_updates
    }

    /// Returns the supplied changes to the leaf and entry counts, or `None` if storage must
    /// derive them from the leaf updates.
    pub fn supplied_count_deltas(&self) -> Option<(isize, isize)> {
        self.count_deltas
    }

    /// Returns the supplied leaf count delta, or zero if the batch has no supplied deltas.
    pub fn leaf_count_delta(&self) -> isize {
        self.count_deltas.unwrap_or_default().0
    }

    /// Returns the supplied entry count delta, or zero if the batch has no supplied deltas.
    pub fn entry_count_delta(&self) -> isize {
        self.count_deltas.unwrap_or_default().1
    }

    /// Sets the leaf count delta.
    pub fn set_leaf_count_delta(&mut self, delta: isize) {
        self.count_deltas.get_or_insert_default().0 = delta;
    }

    /// Sets the entry count delta.
    pub fn set_entry_count_delta(&mut self, delta: isize) {
        self.count_deltas.get_or_insert_default().1 = delta;
    }

    /// Adjusts the leaf count delta by the specified amount.
    pub fn adjust_leaf_count_delta(&mut self, adjustment: isize) {
        self.count_deltas.get_or_insert_default().0 += adjustment;
    }

    /// Adjusts the entry count delta by the specified amount.
    pub fn adjust_entry_count_delta(&mut self, adjustment: isize) {
        self.count_deltas.get_or_insert_default().1 += adjustment;
    }

    /// Consumes this StorageUpdates and returns the leaf updates map.
    pub fn into_leaf_updates(self) -> Map<u64, Option<SmtLeaf>> {
        self.leaf_updates
    }

    /// Consumes this StorageUpdates and returns the subtree updates vector.
    pub fn into_subtree_updates(self) -> Vec<SubtreeUpdate> {
        self.subtree_updates
    }

    /// Consumes this `StorageUpdates` and returns its owned parts as a [`StorageUpdateParts`].
    ///
    /// Both delta fields default to zero. Backends that maintain counts should check
    /// [`Self::supplied_count_deltas`] before consuming the batch.
    pub fn into_parts(self) -> StorageUpdateParts {
        let (leaf_count_delta, entry_count_delta) = self.count_deltas.unwrap_or_default();
        StorageUpdateParts {
            leaf_updates: self.leaf_updates,
            subtree_updates: self.subtree_updates,
            leaf_count_delta,
            entry_count_delta,
        }
    }
}

/// Returns `None` for a leaf with no entries. Storage removes such a leaf instead of keeping an
/// empty row, which loading and count recomputation would reject.
pub(super) fn nonempty_leaf(leaf: SmtLeaf) -> Option<SmtLeaf> {
    (leaf.num_entries() > 0).then_some(leaf)
}
