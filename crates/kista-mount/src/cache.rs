//! Stable session `u64` inode table and bounded `128 MiB` LRU chunk cache
//! shared by the read-only FUSE snapshot filesystem.

use std::collections::{BTreeMap, VecDeque};

pub const DEFAULT_CACHE_CAPACITY_BYTES: usize = 128 * 1024 * 1024; // 128 MiB

/// Bounded byte-capacity LRU cache for decrypted snapshot chunks.
pub struct LruChunkCache {
    capacity_bytes: usize,
    used_bytes: usize,
    entries: BTreeMap<[u8; 32], Vec<u8>>,
    order: VecDeque<[u8; 32]>,
}

impl LruChunkCache {
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes,
            used_bytes: 0,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Retrieve a cached chunk and mark it most-recently used.
    pub fn get(&mut self, chunk_id: &[u8; 32]) -> Option<&[u8]> {
        if self.entries.contains_key(chunk_id) {
            self.order.retain(|k| k != chunk_id);
            self.order.push_back(*chunk_id);
            return self.entries.get(chunk_id).map(Vec::as_slice);
        }
        None
    }

    /// Insert a chunk, evicting least-recently used entries until within `capacity_bytes`.
    /// Oversized single chunks exceeding `capacity_bytes` are not retained.
    pub fn insert(&mut self, chunk_id: [u8; 32], data: Vec<u8>) {
        if data.len() > self.capacity_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&chunk_id) {
            self.used_bytes = self.used_bytes.saturating_sub(old.len());
            self.order.retain(|k| k != &chunk_id);
        }
        while self.used_bytes + data.len() > self.capacity_bytes {
            let Some(evict_id) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evict_id) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.len());
            }
        }
        self.used_bytes += data.len();
        self.order.push_back(chunk_id);
        self.entries.insert(chunk_id, data);
    }
}

/// Stable session `u64` inode allocator mapping normalized relative path segments -> inode.
#[derive(Debug, Default)]
pub struct InodeTable {
    next_ino: u64,
    path_to_ino: BTreeMap<Vec<Vec<u8>>, u64>,
    ino_to_path: BTreeMap<u64, Vec<Vec<u8>>>,
}

impl InodeTable {
    pub fn new() -> Self {
        let mut table = Self {
            next_ino: 2, // inode 1 is reserved for FUSE root
            path_to_ino: BTreeMap::new(),
            ino_to_path: BTreeMap::new(),
        };
        table.path_to_ino.insert(Vec::new(), 1);
        table.ino_to_path.insert(1, Vec::new());
        table
    }

    pub fn get_or_assign(&mut self, segments: Vec<Vec<u8>>) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(&segments) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.path_to_ino.insert(segments.clone(), ino);
        self.ino_to_path.insert(ino, segments);
        ino
    }

    pub fn path_for(&self, ino: u64) -> Option<&[Vec<u8>]> {
        self.ino_to_path.get(&ino).map(Vec::as_slice)
    }

    pub fn ino_for(&self, segments: &[Vec<u8>]) -> Option<u64> {
        self.path_to_ino.get(segments).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_cache_evicts_oldest_and_respects_byte_bound() {
        let mut cache = LruChunkCache::new(10);
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];

        cache.insert(a, vec![0u8; 5]);
        cache.insert(b, vec![1u8; 5]);
        assert_eq!(cache.used_bytes(), 10);

        // Touch `a` so `b` becomes LRU
        assert!(cache.get(&a).is_some());
        cache.insert(c, vec![2u8; 4]);
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&a).is_some());
        assert!(cache.get(&c).is_some());
        assert!(cache.used_bytes() <= 10);
    }

    #[test]
    fn inode_table_assigns_stable_u64_inodes() {
        let mut t = InodeTable::new();
        assert_eq!(t.ino_for(&[]), Some(1));
        let p = vec![b"docs".to_vec(), b"readme.md".to_vec()];
        let ino1 = t.get_or_assign(p.clone());
        let ino2 = t.get_or_assign(p.clone());
        assert_eq!(ino1, ino2);
        assert_eq!(ino1, 2);
        assert_eq!(t.path_for(ino1), Some(p.as_slice()));
    }
}
