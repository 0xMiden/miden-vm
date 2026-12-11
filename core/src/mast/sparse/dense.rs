use alloc::{collections::BTreeMap, vec::Vec};

use super::SparseMastForest;
use crate::{
    mast::{
        ExternalNodeBuilder, MastForest, MastForestContributor, MastForestError, MastForestParts,
        MastNodeExt, MastNodeId, Remapping,
    },
    utils::IndexVec,
};

impl SparseMastForest {
    /// Builds a dense forest using only the stored nodes and digests.
    ///
    /// Every full local procedure in [`Self::procedure_roots`] remains a root. Retained
    /// digest-only entries and external nodes share one dense ID per digest. A full local
    /// procedure with that digest takes precedence (with the lowest source ID winning if an
    /// unmerged forest contains multiple full procedures with the same digest). Otherwise the
    /// result is an external whose code the caller must make available during execution.
    ///
    /// The returned map translates retained source IDs to dense IDs, including all aliases of
    /// each retained procedure or external. Remapped child references preserve procedure hashes.
    ///
    /// # Errors
    ///
    /// Returns an error if a required child has neither code nor a digest, or if the remapped
    /// nodes do not form a valid dense forest.
    pub fn to_mast_forest_with_externals(
        &self,
    ) -> Result<(MastForest, Remapping), MastForestError> {
        let mut local_roots: Vec<_> = self
            .roots
            .iter()
            .copied()
            .filter(|id| self.nodes.get(id).is_some_and(|node| !node.is_external()))
            .collect();
        local_roots.sort_unstable();
        local_roots.dedup();
        let aliases = self.procedure_aliases(&local_roots);
        let retained = self.retained_nodes(&aliases)?;

        // Assign every representative a slot before linking. A parent of an external can have a
        // lower source ID than the full procedure that replaces the external.
        if retained.len() > MastForest::MAX_NODES {
            return Err(MastForestError::TooManyNodes);
        }
        let mut ids: Remapping = retained
            .iter()
            .enumerate()
            .map(|(index, &id)| (id, MastNodeId::from(index as u32)))
            .collect();
        for (alias, representative) in aliases {
            if let Some(&id) = ids.get(&representative) {
                ids.insert(alias, id);
            }
        }

        let mut nodes = IndexVec::with_capacity(retained.len());
        let empty_forest = MastForest::new();
        for id in retained {
            let node = match self.nodes.get(&id) {
                Some(node) => {
                    node.clone().to_builder(&empty_forest).remap_children(&ids).build_linked()?
                },
                None => ExternalNodeBuilder::new(self.digests[&id]).build().into(),
            };
            nodes.push(node).map_err(|_| MastForestError::TooManyNodes)?;
        }
        let (forest, final_ids) = MastForest::from_parts_with_id_map(MastForestParts {
            nodes,
            roots: local_roots.into_iter().map(|id| ids[&id]).collect(),
            advice_map: self.advice_map.clone(),
        })?;
        // Building the forest can reorder nodes. Every source ID in the map, including
        // each alias, must point to its node's final position in the returned forest.
        for id in ids.values_mut() {
            *id = final_ids.get(*id).expect("every constructed node has a final dense ID");
        }
        Ok((forest, ids))
    }

    /// Coalesces external nodes and digest-only entries by digest, preferring a full local
    /// procedure body when one is present.
    fn procedure_aliases(&self, local_roots: &[MastNodeId]) -> Remapping {
        let mut first_by_digest = BTreeMap::new();
        // Record full local bodies first so an external or digest-only entry with a lower source
        // ID cannot hide code we already have.
        for &id in local_roots {
            first_by_digest.entry(self.nodes[&id].digest()).or_insert(id);
        }

        let mut aliases = Remapping::new();
        let mut record_opaque = |id, digest| {
            let first = *first_by_digest.entry(digest).or_insert(id);
            if first != id {
                aliases.insert(id, first);
            }
        };

        for (&id, node) in &self.nodes {
            if node.is_external() {
                record_opaque(id, node.digest());
            }
        }
        for (&id, &digest) in &self.digests {
            record_opaque(id, digest);
        }
        aliases
    }

    /// Returns the source IDs that need a dense node after resolving `aliases`, in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`MastForestError::NodeIdOverflow`] if a stored node references a child with
    /// neither a stored node nor a digest.
    fn retained_nodes(&self, aliases: &Remapping) -> Result<Vec<MastNodeId>, MastForestError> {
        let mut stored: Vec<_> = self.nodes.keys().chain(self.digests.keys()).copied().collect();
        stored.sort_unstable();
        let first_id = stored.first().map_or(0, |id| id.0);
        for node in self.nodes.values() {
            let mut missing_child = None;
            node.for_each_child(|child| {
                // Source IDs before the first gap index directly into the stored entries.
                // Binary search handles the rest without allocating across gaps.
                let slot = child.0.saturating_sub(first_id) as usize;
                if stored.get(slot) != Some(&child) && stored.binary_search(&child).is_err() {
                    missing_child = Some(child);
                }
            });
            if let Some(missing) = missing_child {
                return Err(MastForestError::NodeIdOverflow(missing, self.num_nodes()));
            }
        }
        stored.retain(|id| !aliases.contains_key(id));
        Ok(stored)
    }
}
