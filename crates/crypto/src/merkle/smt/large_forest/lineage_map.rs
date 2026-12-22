//! Copy-on-write shards for the lineage directories shared by forest readers.

use alloc::{boxed::Box, sync::Arc, vec};

use super::LineageId;
use crate::Map;

// Tuned for sparse writes with pinned readers.
const SHARDS: usize = 1024;

type Shard<V> = Option<Arc<Map<LineageId, V>>>;

/// Stores lineage records in copy-on-write shards. Cloning the map copies the shard directory
/// and shares each populated shard with the original. Each generation can then update a shard
/// independently while readers retain the records they saw at publication.
#[derive(Clone, Debug)]
pub(super) struct LineageMap<V> {
    shards: Box<[Shard<V>]>,
    len: usize,
}

impl<V> Default for LineageMap<V> {
    fn default() -> Self {
        Self {
            shards: vec![None; SHARDS].into_boxed_slice(),
            len: 0,
        }
    }
}

fn shard_index(id: &LineageId) -> usize {
    let hash = blake3::hash(id.as_bytes());
    usize::from(u16::from_le_bytes([hash.as_bytes()[0], hash.as_bytes()[1]])) % SHARDS
}

impl<V> LineageMap<V> {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn get(&self, id: &LineageId) -> Option<&V> {
        self.shards[shard_index(id)].as_ref()?.get(id)
    }

    pub(super) fn contains_key(&self, id: &LineageId) -> bool {
        self.get(id).is_some()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&LineageId, &V)> {
        self.shards.iter().flatten().flat_map(|shard| shard.iter())
    }

    #[cfg(feature = "persistent-forest")]
    pub(super) fn keys(&self) -> impl Iterator<Item = &LineageId> {
        self.iter().map(|(key, _)| key)
    }
}

impl<V: Clone> LineageMap<V> {
    /// Returns a mutable reference to the record for `id`, copying its shard if another
    /// generation shares it. A missing lineage returns `None` and leaves the shard shared.
    pub(super) fn get_mut(&mut self, id: &LineageId) -> Option<&mut V> {
        let shard = self.shards[shard_index(id)].as_mut()?;
        if Arc::strong_count(shard) > 1 && !shard.contains_key(id) {
            return None;
        }
        Arc::make_mut(shard).get_mut(id)
    }

    /// Inserts or replaces a lineage record. The first write to a shared shard copies its
    /// records. Subsequent writes to the same shard reuse that copy until it is shared again.
    pub(super) fn insert(&mut self, id: LineageId, value: V) {
        let shard = self.shards[shard_index(&id)].get_or_insert_with(Arc::default);
        if Arc::make_mut(shard).insert(id, value).is_none() {
            self.len += 1;
        }
    }
}

impl<V: Clone> FromIterator<(LineageId, V)> for LineageMap<V> {
    fn from_iter<T: IntoIterator<Item = (LineageId, V)>>(entries: T) -> Self {
        let mut map = Self::default();
        for (id, value) in entries {
            map.insert(id, value);
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn common_prefix_ids() -> impl Iterator<Item = LineageId> {
        (0..131_072u64).map(|i| {
            let mut bytes = [0; 32];
            bytes[24..].copy_from_slice(&i.to_be_bytes());
            LineageId::new(bytes)
        })
    }

    #[test]
    fn common_prefix_ids_use_all_1024_shards() {
        let mut expected = [0u32; 1024];
        let mut actual = [0u32; SHARDS];
        for id in common_prefix_ids() {
            let digest = blake3::hash(id.as_bytes());
            let bytes = digest.as_bytes();
            let low_ten_bits = usize::from(bytes[0]) | (usize::from(bytes[1] & 3) << 8);
            expected[low_ten_bits] += 1;
            actual[shard_index(&id)] += 1;
        }
        assert!(expected.iter().all(|count| *count > 0));
        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    #[test]
    fn only_mutated_shards_detach() {
        let mut ids = common_prefix_ids();
        let first = ids.next().unwrap();
        let same = ids.find(|id| shard_index(id) == shard_index(&first)).unwrap();
        let missing = ids.find(|id| shard_index(id) == shard_index(&first)).unwrap();
        let other = ids.find(|id| shard_index(id) != shard_index(&first)).unwrap();
        let mut map: LineageMap<_> = [(first, 1), (other, 2)].into_iter().collect();
        let old = map.clone();
        assert_eq!(map.get_mut(&missing), None);
        assert!(core::ptr::eq(map.get(&first).unwrap(), old.get(&first).unwrap()));
        map.insert(first, 3);
        map.insert(same, 4);
        *map.get_mut(&same).unwrap() = 5;
        assert_eq!(old.get(&first), Some(&1));
        assert_eq!(old.get(&same), None);
        assert!(core::ptr::eq(map.get(&other).unwrap(), old.get(&other).unwrap()));
        assert_eq!(map.len(), 3);
        let entries: Map<_, _> = map.iter().map(|(&id, &value)| (id, value)).collect();
        assert_eq!(entries, [(first, 3), (other, 2), (same, 5)].into_iter().collect());
        assert_eq!(map.iter().count(), 3);
    }
}
