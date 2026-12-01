use alloc::vec::Vec;
use core::mem;

use num::Integer;
use p3_maybe_rayon::prelude::*;

use super::{
    IN_MEMORY_DEPTH, LargeSmt, LargeSmtError, LargeSmtResult, SMT_DEPTH, SmtStorage,
    StorageUpdates, Subtree, SubtreeUpdate,
};
use crate::{
    Word,
    merkle::smt::{
        EmptySubtreeRoots, LeafIndex, Map, MerkleError, MutationSet, NodeIndex, NodeMutation,
        NodeMutations, SmtLeaf, SparseMerkleTree, SparseMerkleTreeReader,
        full::concurrent::{
            MutatedSubtreeLeaves, SUBTREE_DEPTH, SubtreeLeaf, SubtreeLeavesIter,
            fetch_sibling_pair, process_sorted_pairs_to_leaves,
        },
        leaf_insert_error, removals_first, sort_removals_first,
    },
};

// TYPES
// ================================================================================================

struct MutatedLeaves {
    /// Leaf positions and hashes grouped by the subtree to rebuild.
    subtree_leaves: MutatedSubtreeLeaves,
    leaves_by_index: Map<u64, SmtLeaf>,
    new_pairs: Map<Word, Word>,
    leaf_count_delta: isize,
    entry_count_delta: isize,
}

/// Prepared mutations loaded from storage, ready to be applied.
struct PreparedMutations {
    old_root: Word,
    new_root: Word,
    sorted_node_mutations: Vec<(NodeIndex, NodeMutation)>,
    loaded_subtrees: Map<NodeIndex, Option<Subtree>>,
    new_pairs: Map<Word, Word>,
    leaf_map: Map<u64, Option<SmtLeaf>>,
}

// BATCH OPERATIONS
// ================================================================================================

impl<S: SmtStorage> LargeSmt<S> {
    /// Processes one set of `subtree_leaves` at a given `subtree_root_depth` and returns:
    /// - node mutations to apply to in-memory nodes (empty if handled in subtree),
    /// - the computed subtree root leaf, and
    /// - an optional storage update instruction for the subtree.
    fn process_subtree_for_depth(
        &self,
        subtree_leaves: Vec<SubtreeLeaf>,
        subtree_root_depth: u8,
    ) -> LargeSmtResult<(NodeMutations, SubtreeLeaf, Option<SubtreeUpdate>)> {
        debug_assert!(subtree_leaves.is_sorted() && !subtree_leaves.is_empty());

        let subtree_root_index =
            NodeIndex::new_unchecked(subtree_root_depth, subtree_leaves[0].col >> SUBTREE_DEPTH);

        // Load subtree from storage if below in-memory horizon; otherwise use in-memory nodes
        let mut subtree_opt = if subtree_root_depth < IN_MEMORY_DEPTH {
            None
        } else {
            Some(
                self.storage
                    .get_subtree(subtree_root_index)?
                    .unwrap_or_else(|| Subtree::new(subtree_root_index)),
            )
        };

        // Build mutations for the subtree
        let (mutations, root) = self.build_subtree_mutations(
            subtree_leaves,
            SMT_DEPTH,
            subtree_root_depth,
            subtree_opt.as_ref(),
        );

        let (in_memory_mutations, subtree_update) = if subtree_root_depth < IN_MEMORY_DEPTH {
            (mutations, None)
        } else {
            // Storage nodes: apply mutations to loaded subtree and determine storage action
            let modified = !mutations.is_empty();
            if let Some(subtree) = subtree_opt.as_mut() {
                // Apply all mutations in a single batch for efficiency
                subtree.apply_mutations(mutations.iter());
            }

            let update = if !modified {
                None
            } else if let Some(subtree) = subtree_opt
                && !subtree.is_empty()
            {
                Some(SubtreeUpdate::Store { index: subtree_root_index, subtree })
            } else {
                Some(SubtreeUpdate::Delete { index: subtree_root_index })
            };

            (NodeMutations::default(), update)
        };

        Ok((in_memory_mutations, root, subtree_update))
    }

    /// Loads each leaf referenced by key-value pairs sorted by leaf index.
    fn load_leaves_for_pairs(
        &self,
        sorted_kv_pairs: &[(Word, Word)],
    ) -> LargeSmtResult<Map<u64, Option<SmtLeaf>>> {
        let mut leaf_indices: Vec<u64> = sorted_kv_pairs
            .iter()
            .map(|(key, _)| Self::key_to_leaf_index(key).position())
            .collect();
        leaf_indices.dedup();

        let leaves = self.storage.get_leaves(&leaf_indices)?;
        Ok(leaf_indices.into_iter().zip(leaves).collect())
    }

    /// Computes the changed leaves, key-value pairs, and count deltas using the loaded leaves.
    /// The input pairs must be sorted by leaf index.
    fn compute_leaf_mutations(
        &self,
        pairs: Vec<(Word, Word)>,
        leaf_map: &Map<u64, Option<SmtLeaf>>,
    ) -> Result<MutatedLeaves, MerkleError> {
        let mut new_pairs = Map::new();
        let mut leaf_count_delta = 0isize;
        let mut entry_count_delta = 0isize;

        let accumulator = process_sorted_pairs_to_leaves(pairs, |mut leaf_pairs| {
            sort_removals_first(&mut leaf_pairs, &Self::EMPTY_VALUE);
            let leaf_index = LeafIndex::<SMT_DEPTH>::from(leaf_pairs[0].0);
            let stored_leaf = leaf_map.get(&leaf_index.position()).and_then(Option::as_ref);
            let old_entry_count = stored_leaf.map_or(0, SmtLeaf::num_entries);

            let mut leaf = stored_leaf.cloned().unwrap_or_else(|| SmtLeaf::new_empty(leaf_index));

            let mut leaf_changed = false;
            for (key, value) in leaf_pairs {
                let old_value = leaf.get_value(&key).expect("key belongs to the leaf");

                if value != old_value {
                    leaf = self
                        .construct_prospective_leaf(leaf, &key, &value)
                        .map_err(leaf_insert_error)?;
                    new_pairs.insert(key, value);
                    leaf_changed = true;
                }
            }

            if !leaf_changed {
                return Ok(None);
            }

            leaf_count_delta += isize::from(!leaf.is_empty()) - isize::from(stored_leaf.is_some());
            entry_count_delta += leaf.num_entries() as isize - old_entry_count as isize;
            Ok(Some(leaf))
        })?;
        Ok(MutatedLeaves {
            subtree_leaves: accumulator.leaves,
            leaves_by_index: accumulator.nodes,
            new_pairs,
            leaf_count_delta,
            entry_count_delta,
        })
    }

    /// Computes the node mutations and the root of a subtree
    fn build_subtree_mutations(
        &self,
        mut leaves: Vec<SubtreeLeaf>,
        tree_depth: u8,
        subtree_root_depth: u8,
        subtree: Option<&Subtree>,
    ) -> (NodeMutations, SubtreeLeaf) {
        let bottom_depth = subtree_root_depth + SUBTREE_DEPTH;

        debug_assert!(bottom_depth <= tree_depth);
        debug_assert!(Integer::is_multiple_of(&bottom_depth, &SUBTREE_DEPTH));
        debug_assert!(leaves.len() <= usize::pow(2, SUBTREE_DEPTH as u32));

        let mut node_mutations: NodeMutations = Default::default();
        let mut next_leaves: Vec<SubtreeLeaf> = Vec::with_capacity(leaves.len() / 2);

        for current_depth in (subtree_root_depth..bottom_depth).rev() {
            debug_assert!(current_depth <= bottom_depth);

            let next_depth = current_depth + 1;
            let mut iter = leaves.drain(..).peekable();

            while let Some(first_leaf) = iter.next() {
                // This constructs a valid index because next_depth will never exceed the depth of
                // the tree.
                let parent_index = NodeIndex::new_unchecked(next_depth, first_leaf.col).parent();
                let parent_node = if let Some(sub) = subtree {
                    sub.get_inner_node(parent_index).unwrap_or_else(|| {
                        EmptySubtreeRoots::get_inner_node(SMT_DEPTH, parent_index.depth())
                    })
                } else if subtree_root_depth >= IN_MEMORY_DEPTH {
                    EmptySubtreeRoots::get_inner_node(SMT_DEPTH, parent_index.depth())
                } else {
                    self.get_inner_node(parent_index)
                };
                let combined_node = fetch_sibling_pair(&mut iter, first_leaf, &parent_node);
                let combined_hash = combined_node.hash();

                let &empty_hash = EmptySubtreeRoots::entry(tree_depth, current_depth);

                // Add the parent node even if it is empty for proper upward updates
                next_leaves.push(SubtreeLeaf {
                    col: parent_index.position(),
                    hash: combined_hash,
                });

                node_mutations.insert(
                    parent_index,
                    if combined_hash != empty_hash {
                        NodeMutation::Addition(combined_node)
                    } else {
                        NodeMutation::Removal
                    },
                );
            }
            drop(iter);
            leaves = mem::take(&mut next_leaves);
        }

        debug_assert_eq!(leaves.len(), 1);
        let root_leaf = leaves.pop().unwrap();
        (node_mutations, root_leaf)
    }

    /// Applies a batch of key-value updates and returns the new root.
    ///
    /// This is the recommended method for bulk updates. It loads each affected subtree and leaf
    /// once and hashes independent subtrees in parallel.
    ///
    /// To delete entries, pass [`EMPTY_WORD`](crate::EMPTY_WORD) as the value.
    ///
    /// # Errors
    /// - [`MerkleError::DuplicateValuesForIndex`] if the batch contains a duplicate key.
    /// - [`MerkleError::TooManyLeafEntries`] if a leaf would exceed
    ///   [`MAX_LEAF_ENTRIES`](crate::merkle::smt::MAX_LEAF_ENTRIES).
    /// - [`LargeSmtError::Storage`] if a storage operation fails.
    ///
    /// The tree is unchanged on error. Merkle errors are wrapped in [`LargeSmtError::Merkle`].
    ///
    /// # Example
    /// ```no_run
    /// # #[cfg(feature = "rocksdb")]
    /// # {
    /// use miden_crypto::{
    ///     EMPTY_WORD, Felt, Word,
    ///     merkle::smt::{LargeSmt, RocksDbConfig, RocksDbStorage},
    /// };
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let storage = RocksDbStorage::open(RocksDbConfig::new("/path/to/db"))?;
    /// let mut smt = LargeSmt::load(storage)?;
    ///
    /// let entries = vec![
    ///     // Insert new entries
    ///     (
    ///         Word::new([
    ///             Felt::new_unchecked(1),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///         ]),
    ///         Word::new([
    ///             Felt::new_unchecked(10),
    ///             Felt::new_unchecked(20),
    ///             Felt::new_unchecked(30),
    ///             Felt::new_unchecked(40),
    ///         ]),
    ///     ),
    ///     (
    ///         Word::new([
    ///             Felt::new_unchecked(2),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///         ]),
    ///         Word::new([
    ///             Felt::new_unchecked(11),
    ///             Felt::new_unchecked(22),
    ///             Felt::new_unchecked(33),
    ///             Felt::new_unchecked(44),
    ///         ]),
    ///     ),
    ///     // Delete an entry
    ///     (
    ///         Word::new([
    ///             Felt::new_unchecked(3),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///             Felt::new_unchecked(0),
    ///         ]),
    ///         EMPTY_WORD,
    ///     ),
    /// ];
    ///
    /// let new_root = smt.insert_batch(entries)?;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    pub fn insert_batch(
        &mut self,
        kv_pairs: impl IntoIterator<Item = (Word, Word)>,
    ) -> LargeSmtResult<Word>
    where
        Self: Sized + Sync,
    {
        // Sort key-value pairs by their corresponding leaf index and then the key value itself.
        let mut sorted_kv_pairs: Vec<_> = kv_pairs.into_iter().collect();
        sorted_kv_pairs.par_sort_unstable_by_key(|(key, _)| *key);

        // After sorting, check for duplicate keys which are adjacent after the sort.
        Self::check_for_duplicate_keys(&sorted_kv_pairs)?;

        let leaf_map = self.load_leaves_for_pairs(&sorted_kv_pairs)?;
        let MutatedLeaves {
            subtree_leaves: mut leaves,
            leaves_by_index,
            leaf_count_delta,
            entry_count_delta,
            ..
        } = self.compute_leaf_mutations(sorted_kv_pairs, &leaf_map)?;

        // Early return if no mutations
        if leaves.is_empty() {
            return Ok(self.root());
        }

        let mut in_memory_mutations = Vec::new();
        let mut subtree_updates = Vec::with_capacity(leaves.len());

        for subtree_root_depth in
            (0..=SMT_DEPTH - SUBTREE_DEPTH).step_by(SUBTREE_DEPTH as usize).rev()
        {
            let processed_subtrees = leaves
                .into_par_iter()
                .map(|subtree_leaves| {
                    self.process_subtree_for_depth(subtree_leaves, subtree_root_depth)
                })
                .collect::<LargeSmtResult<Vec<_>>>()?;

            if subtree_root_depth < IN_MEMORY_DEPTH {
                in_memory_mutations.reserve(processed_subtrees.len() * SUBTREE_DEPTH as usize);
            }
            let mut subtree_roots = Vec::with_capacity(processed_subtrees.len());
            for (mem_muts, root, subtree_update) in processed_subtrees {
                in_memory_mutations.extend(mem_muts);
                subtree_roots.push(root);
                if let Some(update) = subtree_update {
                    subtree_updates.push(update);
                }
            }

            // Pass the new roots up so the next level can be hashed before the cache changes.
            leaves = SubtreeLeavesIter::from_leaves(&mut subtree_roots).collect();

            debug_assert!(!leaves.is_empty());
        }

        let new_root = leaves[0][0].hash;

        // Build leaf updates for storage (convert Empty to None for deletion)
        let mut leaf_update_map = leaf_map;

        for (idx, mutated_leaf) in leaves_by_index {
            let leaf_opt = match mutated_leaf {
                // Delete from storage
                SmtLeaf::Empty(_) => None,
                _ => Some(mutated_leaf),
            };
            leaf_update_map.insert(idx, leaf_opt);
        }

        let updates = StorageUpdates::from_parts(
            leaf_update_map,
            subtree_updates,
            leaf_count_delta,
            entry_count_delta,
        );
        self.commit_updates(updates, in_memory_mutations, new_root)?;
        Ok(new_root)
    }

    /// Prepares mutations by loading necessary data from storage.
    fn prepare_mutations(
        &self,
        mutations: MutationSet<SMT_DEPTH, Word, Word>,
    ) -> LargeSmtResult<PreparedMutations> {
        let MutationSet {
            old_root,
            node_mutations,
            new_pairs,
            new_root,
        } = mutations;

        // Guard against accidentally trying to apply mutations that were computed against a
        // different tree, including a stale version of this tree.
        let expected_root = SparseMerkleTreeReader::<SMT_DEPTH>::root(self);
        if old_root != expected_root {
            return Err(LargeSmtError::Merkle(MerkleError::ConflictingRoots {
                expected_root,
                actual_root: old_root,
            }));
        }

        // Sort mutations
        let mut sorted_mutations: Vec<_> = Vec::from_iter(node_mutations);
        sorted_mutations.par_sort_unstable_by_key(|(index, _)| Subtree::find_subtree_root(*index));

        // Collect all unique subtree root indexes needed
        let mut subtree_roots_indices: Vec<NodeIndex> = sorted_mutations
            .iter()
            .filter_map(|(index, _)| {
                if index.depth() < IN_MEMORY_DEPTH {
                    None
                } else {
                    Some(Subtree::find_subtree_root(*index))
                }
            })
            .collect();
        subtree_roots_indices.dedup();

        // Read all subtrees at once
        let subtrees_from_storage = self.storage.get_subtrees(&subtree_roots_indices)?;

        // Map the subtrees
        let loaded_subtrees: Map<NodeIndex, Option<Subtree>> = subtree_roots_indices
            .into_iter()
            .zip(subtrees_from_storage)
            .map(|(root_index, subtree_opt)| {
                (root_index, Some(subtree_opt.unwrap_or_else(|| Subtree::new(root_index))))
            })
            .collect();

        // Collect and sort key-value pairs by their corresponding leaf index
        let mut sorted_kv_pairs: Vec<_> = new_pairs.iter().map(|(k, v)| (*k, *v)).collect();
        sorted_kv_pairs.par_sort_unstable_by_key(|(key, _)| *key);

        let leaf_map = self.load_leaves_for_pairs(&sorted_kv_pairs)?;

        Ok(PreparedMutations {
            old_root,
            new_root,
            sorted_node_mutations: sorted_mutations,
            loaded_subtrees,
            new_pairs,
            leaf_map,
        })
    }

    /// Applies prepared leaf and node updates to the tree.
    fn apply_prepared_mutations(&mut self, prepared: PreparedMutations) -> LargeSmtResult<()> {
        let PreparedMutations {
            old_root: _,
            new_root,
            sorted_node_mutations,
            mut loaded_subtrees,
            new_pairs,
            mut leaf_map,
        } = prepared;

        let mut leaf_count_delta = 0isize;
        let mut entry_count_delta = 0isize;

        // Reject an oversized leaf before rebuilding the affected subtrees.
        for (key, value) in removals_first(new_pairs, &Self::EMPTY_VALUE) {
            let idx = Self::key_to_leaf_index(&key).position();
            let entry = leaf_map.entry(idx).or_insert(None);

            if value == Self::EMPTY_VALUE {
                if let Some(leaf) = entry {
                    let (old_value, is_empty) = leaf.remove(key);
                    if old_value.is_some() {
                        entry_count_delta -= 1;
                        if is_empty {
                            *entry = None;
                            leaf_count_delta -= 1;
                        }
                    }
                }
            } else if let Some(leaf) = entry {
                if leaf.insert(key, value).map_err(leaf_insert_error)?.is_none() {
                    entry_count_delta += 1;
                }
            } else {
                *entry = Some(SmtLeaf::new_single(key, value));
                entry_count_delta += 1;
                leaf_count_delta += 1;
            }
        }

        // Mutations for each stored subtree are contiguous.
        let mut in_memory_mutations = Vec::new();
        let mut current_subtree_root: Option<NodeIndex> = None;
        let mut current_batch: Vec<(NodeIndex, NodeMutation)> = Vec::new();

        for (index, mutation) in sorted_node_mutations {
            if index.depth() < IN_MEMORY_DEPTH {
                in_memory_mutations.push((index, mutation));
            } else {
                let subtree_root_index = Subtree::find_subtree_root(index);

                // If we've moved to a new subtree, flush the previous batch
                if current_subtree_root != Some(subtree_root_index) {
                    if let Some(prev_root) = current_subtree_root {
                        let subtree = loaded_subtrees
                            .get_mut(&prev_root)
                            .expect("Subtree map entry must exist")
                            .as_mut()
                            .expect("Subtree must exist");
                        subtree.apply_mutations(current_batch.iter().map(|(idx, m)| (idx, m)));
                        current_batch.clear();
                    }
                    current_subtree_root = Some(subtree_root_index);
                }

                current_batch.push((index, mutation));
            }
        }

        // Flush the final batch
        if let Some(subtree_root) = current_subtree_root {
            let subtree = loaded_subtrees
                .get_mut(&subtree_root)
                .expect("Subtree map entry must exist")
                .as_mut()
                .expect("Subtree must exist");
            subtree.apply_mutations(current_batch.iter().map(|(idx, m)| (idx, m)));
        }

        // Go through subtrees, see if any are empty, and if so remove them
        for subtree in loaded_subtrees.values_mut() {
            if subtree.as_ref().is_some_and(Subtree::is_empty) {
                *subtree = None;
            }
        }

        let updates = StorageUpdates::from_parts(
            leaf_map,
            loaded_subtrees.into_iter().map(|(index, subtree_opt)| match subtree_opt {
                Some(subtree) => SubtreeUpdate::Store { index, subtree },
                None => SubtreeUpdate::Delete { index },
            }),
            leaf_count_delta,
            entry_count_delta,
        );
        self.commit_updates(updates, in_memory_mutations, new_root)
    }

    /// Writes the batch to storage before updating the cached upper nodes, root, and counts.
    fn commit_updates(
        &mut self,
        updates: StorageUpdates,
        in_memory_mutations: Vec<(NodeIndex, NodeMutation)>,
        new_root: Word,
    ) -> LargeSmtResult<()> {
        let leaf_count_delta = updates.leaf_count_delta();
        let entry_count_delta = updates.entry_count_delta();
        self.storage.apply(updates)?;

        for (index, mutation) in in_memory_mutations {
            debug_assert!(index.depth() < IN_MEMORY_DEPTH);
            match mutation {
                NodeMutation::Removal => self.remove_inner_node(index),
                NodeMutation::Addition(node) => self.insert_inner_node(index, node),
            };
        }
        self.set_root(new_root);
        self.leaf_count = self.leaf_count.saturating_add_signed(leaf_count_delta);
        self.entry_count = self.entry_count.saturating_add_signed(entry_count_delta);
        Ok(())
    }

    /// Computes a [`MutationSet`] for the given key-value pairs without modifying the tree.
    ///
    /// Use [`EMPTY_WORD`](crate::EMPTY_WORD) as the value to remove a key. Inspect the proposed
    /// root with [`MutationSet::root`] and apply the changes with [`Self::apply_mutations`].
    ///
    /// # Errors
    /// - [`MerkleError::DuplicateValuesForIndex`] if the batch contains a duplicate key.
    /// - [`MerkleError::TooManyLeafEntries`] if a leaf would exceed
    ///   [`MAX_LEAF_ENTRIES`](crate::merkle::smt::MAX_LEAF_ENTRIES).
    /// - [`LargeSmtError::Storage`] if reading from storage fails.
    ///
    /// # Example
    /// ```
    /// # use miden_crypto::{EMPTY_WORD, Word, merkle::smt::{LargeSmt, MemoryStorage}};
    /// let mut smt = LargeSmt::new(MemoryStorage::new()).unwrap();
    /// let key = Word::from([1u32, 2, 3, 4]);
    /// let value = Word::from([5u32, 6, 7, 8]);
    /// let mutations = smt.compute_mutations([(key, value)]).unwrap();
    /// let new_root = mutations.root();
    /// assert_eq!(smt.get_value(&key), EMPTY_WORD);
    ///
    /// smt.apply_mutations(mutations).unwrap();
    /// assert_eq!(smt.root(), new_root);
    /// assert_eq!(smt.get_value(&key), value);
    /// ```
    pub fn compute_mutations(
        &self,
        kv_pairs: impl IntoIterator<Item = (Word, Word)>,
    ) -> LargeSmtResult<MutationSet<SMT_DEPTH, Word, Word>>
    where
        Self: Sized + Sync,
    {
        // Sort key-value pairs by their corresponding leaf index and then the key value itself.
        let mut sorted_kv_pairs: Vec<_> = kv_pairs.into_iter().collect();
        sorted_kv_pairs.par_sort_unstable_by_key(|(key, _)| *key);

        // After sorting, check for duplicate keys which are adjacent after the sort.
        Self::check_for_duplicate_keys(&sorted_kv_pairs)?;

        let leaf_map = self.load_leaves_for_pairs(&sorted_kv_pairs)?;

        let MutatedLeaves {
            subtree_leaves: mut leaves, new_pairs, ..
        } = self.compute_leaf_mutations(sorted_kv_pairs, &leaf_map)?;

        // If no mutations, return an empty mutation set
        let old_root = SparseMerkleTreeReader::<SMT_DEPTH>::root(self);
        if leaves.is_empty() {
            return Ok(MutationSet {
                old_root,
                new_root: old_root,
                node_mutations: NodeMutations::default(),
                new_pairs,
            });
        }

        let mut node_mutations = NodeMutations::default();

        // Process each depth level in reverse, stepping by the subtree depth
        for subtree_root_depth in
            (0..=SMT_DEPTH - SUBTREE_DEPTH).step_by(SUBTREE_DEPTH as usize).rev()
        {
            // Parallel processing of each subtree to generate mutations and roots
            let processed_subtrees = leaves
                .into_par_iter()
                .map(|subtree_leaves| {
                    let subtree_opt = if subtree_root_depth < IN_MEMORY_DEPTH {
                        None
                    } else {
                        // Compute subtree root index
                        let subtree_root_index = NodeIndex::new_unchecked(
                            subtree_root_depth,
                            subtree_leaves[0].col >> SUBTREE_DEPTH,
                        );
                        self.storage.get_subtree(subtree_root_index)?
                    };
                    debug_assert!(subtree_leaves.is_sorted() && !subtree_leaves.is_empty());
                    Ok(self.build_subtree_mutations(
                        subtree_leaves,
                        SMT_DEPTH,
                        subtree_root_depth,
                        subtree_opt.as_ref(),
                    ))
                })
                .collect::<LargeSmtResult<Vec<_>>>()?;

            let (mutations_per_subtree, mut subtree_roots): (Vec<_>, Vec<_>) =
                processed_subtrees.into_iter().unzip();

            // Prepare leaves for the next depth level
            leaves = SubtreeLeavesIter::from_leaves(&mut subtree_roots).collect();

            // Aggregate all node mutations
            node_mutations.extend(mutations_per_subtree.into_iter().flatten());

            debug_assert!(!leaves.is_empty());
        }

        let new_root = leaves[0][0].hash;

        // Create mutation set
        let mutation_set = MutationSet {
            old_root: SparseMerkleTreeReader::<SMT_DEPTH>::root(self),
            new_root,
            node_mutations,
            new_pairs,
        };

        // There should be mutations and new pairs at this point
        debug_assert!(
            !mutation_set.node_mutations().is_empty() && !mutation_set.new_pairs().is_empty()
        );

        Ok(mutation_set)
    }

    /// Applies the prospective mutations computed with [`LargeSmt::compute_mutations()`] to this
    /// tree.
    ///
    /// # Errors
    /// - [`MerkleError::ConflictingRoots`] if the mutation set's old root differs from the current
    ///   tree root.
    /// - [`MerkleError::TooManyLeafEntries`] if a leaf would exceed
    ///   [`MAX_LEAF_ENTRIES`](crate::merkle::smt::MAX_LEAF_ENTRIES).
    /// - [`LargeSmtError::Storage`] if a storage operation fails.
    ///
    /// The tree is unchanged on error. Merkle errors are wrapped in [`LargeSmtError::Merkle`].
    pub fn apply_mutations(
        &mut self,
        mutations: MutationSet<SMT_DEPTH, Word, Word>,
    ) -> LargeSmtResult<()> {
        let prepared = self.prepare_mutations(mutations)?;
        self.apply_prepared_mutations(prepared)
    }

    /// Applies the prospective mutations computed with [`LargeSmt::compute_mutations()`] to this
    /// tree and returns the reverse mutation set.
    ///
    /// Applying the reverse set to the updated tree reverts the changes.
    ///
    /// # Errors
    /// See [`Self::apply_mutations()`] for errors and their effect on the tree.
    pub fn apply_mutations_with_reversion(
        &mut self,
        mutations: MutationSet<SMT_DEPTH, Word, Word>,
    ) -> LargeSmtResult<MutationSet<SMT_DEPTH, Word, Word>>
    where
        Self: Sized,
    {
        use NodeMutation::*;

        let prepared = self.prepare_mutations(mutations)?;
        let (old_root, new_root) = (prepared.old_root, prepared.new_root);

        // Collect reverse mutations: for each mutation, capture the old node state
        let reverse_mutations: NodeMutations = prepared
            .sorted_node_mutations
            .iter()
            .filter_map(|(index, mutation)| {
                let old_node = if index.depth() < IN_MEMORY_DEPTH {
                    self.get_non_empty_inner_node(*index)
                } else {
                    let subtree_root = Subtree::find_subtree_root(*index);
                    prepared
                        .loaded_subtrees
                        .get(&subtree_root)
                        .and_then(|opt| opt.as_ref())
                        .and_then(|subtree| subtree.get_inner_node(*index))
                };

                // Map (index, mutation, old_node) to the reverse mutation
                match (mutation, old_node) {
                    (Removal, Some(node)) => Some((*index, Addition(node))),
                    (Addition(_), Some(node)) => Some((*index, Addition(node))),
                    (Addition(_), None) => Some((*index, Removal)),
                    (Removal, None) => None,
                }
            })
            .collect();

        // Collect reverse pairs: for each key, capture the old value
        let reverse_pairs: Map<Word, Word> = prepared
            .new_pairs
            .keys()
            .map(|key| {
                let leaf_idx = LargeSmt::<S>::key_to_leaf_index(key).position();
                let old_value = prepared
                    .leaf_map
                    .get(&leaf_idx)
                    .and_then(|opt| opt.as_ref())
                    .and_then(|leaf| leaf.get_value(key))
                    .unwrap_or(LargeSmt::<S>::EMPTY_VALUE);
                (*key, old_value)
            })
            .collect();

        // Apply the mutations
        self.apply_prepared_mutations(prepared)?;

        Ok(MutationSet {
            old_root: new_root,
            node_mutations: reverse_mutations,
            new_pairs: reverse_pairs,
            new_root: old_root,
        })
    }
}
