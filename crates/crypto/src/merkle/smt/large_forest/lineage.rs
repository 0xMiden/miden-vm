//! This module contains the data types used by the forest to store and manage the lineages that it
//! knows about.

use core::iter::once;

use crate::merkle::smt::{
    VersionId,
    large_forest::{history::History, root::RootValue},
};

// LINEAGE DATA
// ================================================================================================

/// The data that the forest stores in memory for each lineage of trees.
#[derive(Clone, Debug)]
pub(super) struct LineageData {
    /// The history of changes made to the lineage, representing a contiguous set of historical
    /// trees in the lineage up to the configured maximum number of versions.
    pub history: History,

    /// The version of the latest tree in the lineage.
    pub latest_version: VersionId,

    /// The value of the root for the latest tree in the lineage.
    pub latest_root: RootValue,
}

impl LineageData {
    /// Gets an iterator that yields all roots in the lineage.
    ///
    /// The iteration order of the roots is guaranteed to move backward in time, with earlier items
    /// in the iterator being roots from versions closer to the present. The current root of the
    /// lineage will always be the first item that the iterator yields.
    pub(super) fn roots(&self) -> impl Iterator<Item = RootValue> {
        once(self.latest_root).chain(self.history.roots())
    }

    /// Returns the number of historical versions that can be removed while retaining the latest
    /// tree and the history needed to serve queries from `cutoff` onward.
    ///
    /// The latest tree is stored separately from its reversion deltas. If its version is at or
    /// before the cutoff, all deltas can be removed and the lineage still has its latest root.
    /// If the cutoff falls between the newest delta and the latest tree, queries at the cutoff
    /// still need that delta. In that case, as with a gap between historical versions, we keep
    /// the newest delta at or before the cutoff.
    pub(super) fn removable_versions(&self, cutoff: VersionId) -> usize {
        if cutoff >= self.latest_version {
            self.history.num_versions()
        } else {
            self.history.removable_prefix(cutoff)
        }
    }
}
