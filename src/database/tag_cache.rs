use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result};
use parking_lot::Mutex;

const SHARDS: usize = 16;
// Map bucket and control byte, FIFO slot, Arc header, and allocation slack.
const ENTRY_OVERHEAD: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TagCacheStats {
    pub(crate) hits: u64,
    pub(crate) misses: u64,
    pub(crate) entries: usize,
    pub(crate) bytes: usize,
    pub(crate) evictions: u64,
    pub(crate) invalidations: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Dictionary {
    Name,
    Value,
}

impl Dictionary {
    pub(super) const BOTH: [Self; 2] = [Self::Name, Self::Value];
}

#[derive(Default)]
struct Shard {
    maps: [HashMap<Arc<[u8]>, i64>; 2],
    fifo: VecDeque<(Dictionary, Arc<[u8]>)>,
    bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl Shard {
    fn insert(&mut self, dictionary: Dictionary, value: &[u8], key: i64, budget: usize) {
        let cost = ENTRY_OVERHEAD + value.len();
        while self.bytes > budget - cost {
            let (dictionary, bytes) = self.fifo.pop_front().expect("nonempty tag cache shard");
            self.maps[dictionary as usize].remove(&bytes);
            self.bytes -= ENTRY_OVERHEAD + bytes.len();
            self.evictions += 1;
        }
        let bytes: Arc<[u8]> = Arc::from(value);
        self.maps[dictionary as usize].insert(Arc::clone(&bytes), key);
        self.fifo.push_back((dictionary, bytes));
        self.bytes += cost;
    }
}

pub(super) struct TagDictionaryCache {
    shards: [Mutex<Shard>; SHARDS],
    hash: RandomState,
    shard_budget: usize,
    generation: AtomicU64,
}

impl TagDictionaryCache {
    pub(super) fn from_env() -> Result<Self> {
        let mb = std::env::var("AR_IO_TAG_CACHE_MB").unwrap_or_else(|_| "256".into());
        let bytes = mb
            .parse::<usize>()
            .context("invalid AR_IO_TAG_CACHE_MB")?
            .checked_mul(1024 * 1024)
            .context("AR_IO_TAG_CACHE_MB is too large")?;
        Ok(Self::new(bytes))
    }

    pub(super) fn new(budget: usize) -> Self {
        Self {
            shards: Default::default(),
            hash: RandomState::new(),
            shard_budget: budget / SHARDS,
            generation: AtomicU64::new(0),
        }
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn shard(&self, dictionary: Dictionary, bytes: &[u8]) -> usize {
        self.hash.hash_one((dictionary, bytes)) as usize % SHARDS
    }

    pub(super) fn get(&self, generation: u64, dictionary: Dictionary, bytes: &[u8]) -> Option<i64> {
        if self.shard_budget == 0 {
            return None;
        }
        let mut shard = self.shards[self.shard(dictionary, bytes)].lock();
        let key = if self.generation() == generation {
            shard.maps[dictionary as usize].get(bytes).copied()
        } else {
            None
        };
        if key.is_some() {
            shard.hits += 1;
        } else {
            shard.misses += 1;
        }
        key
    }

    // Only the owner of a successfully committed dictionary transaction may publish a mapping.
    pub(super) fn insert_committed(
        &self,
        generation: u64,
        dictionary: Dictionary,
        bytes: &[u8],
        key: i64,
    ) {
        if bytes.len().saturating_add(ENTRY_OVERHEAD) > self.shard_budget / 8 {
            return;
        }
        let index = self.shard(dictionary, bytes);
        let mut shard = self.shards[index].lock();
        if self.generation() != generation {
            return;
        }
        match shard.maps[dictionary as usize].get(bytes) {
            None => shard.insert(dictionary, bytes, key, self.shard_budget),
            Some(&stored) if stored != key => {
                drop(shard);
                self.invalidate(generation, Some((index, dictionary, bytes, key)));
            }
            Some(_) => (),
        }
    }

    pub(super) fn invalidate_if_generation(&self, generation: u64) {
        self.invalidate(generation, None);
    }

    fn invalidate(&self, generation: u64, fresh: Option<(usize, Dictionary, &[u8], i64)>) {
        if self.shard_budget == 0 || self.generation() != generation {
            return;
        }
        // Only invalidation needs every shard; always acquire them in the same order.
        let mut shards: Vec<_> = self.shards.iter().map(Mutex::lock).collect();
        if self.generation() != generation {
            return;
        }
        for shard in &mut shards {
            shard.maps = Default::default();
            shard.fifo = VecDeque::new();
            shard.bytes = 0;
        }
        if let Some((index, dictionary, bytes, key)) = fresh {
            shards[index].insert(dictionary, bytes, key, self.shard_budget);
        }
        self.generation.fetch_add(1, Ordering::Release);
        drop(shards);
        eprintln!("Warning: invalidated tag dictionary cache after a database conflict");
    }

    pub(super) fn stats(&self) -> TagCacheStats {
        let mut stats = TagCacheStats::default();
        for shard in &self.shards {
            let shard = shard.lock();
            stats.entries += shard.fifo.len();
            stats.bytes += shard.bytes;
            stats.hits += shard.hits;
            stats.misses += shard.misses;
            stats.evictions += shard.evictions;
        }
        stats.invalidations = self.generation();
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Dictionary::{Name, Value};

    #[test]
    fn byte_budget_evicts_fifo_and_skips_oversized_entries() {
        let size = ENTRY_OVERHEAD + 4;
        let cache = TagDictionaryCache::new(8 * size * SHARDS);
        let keys: Vec<_> = (0u32..)
            .map(u32::to_be_bytes)
            .filter(|key| cache.shard(Name, key) == 0)
            .take(9)
            .collect();
        for (i, bytes) in keys.iter().enumerate() {
            cache.insert_committed(0, Name, bytes, i as i64);
        }
        assert_eq!(cache.get(0, Name, &keys[0]), None);
        assert_eq!(cache.get(0, Name, &keys[1]), Some(1));
        cache.insert_committed(0, Name, &[42; 5], 42);
        let stats = cache.stats();
        assert_eq!(
            (stats.entries, stats.bytes, stats.evictions),
            (8, 8 * size, 1)
        );
    }

    #[test]
    fn namespaces_and_full_bytes_are_distinct() {
        let cache = TagDictionaryCache::new(1 << 20);
        cache.insert_committed(0, Name, b"a\0b", 1);
        cache.insert_committed(0, Value, b"a\0b", 2);
        cache.insert_committed(0, Name, b"a\0c", 3);
        assert_eq!(cache.get(0, Name, b"a\0b"), Some(1));
        assert_eq!(cache.get(0, Value, b"a\0b"), Some(2));
        assert_eq!(cache.get(0, Name, b"a\0c"), Some(3));
        assert_eq!(cache.get(0, Value, b"a\0c"), None);
        assert_eq!((cache.stats().hits, cache.stats().misses), (3, 1));
    }

    #[test]
    fn conflicting_key_invalidates_all_shards_and_rejects_late_publication() {
        let cache = TagDictionaryCache::new(1 << 20);
        cache.insert_committed(0, Value, b"other", 9);
        cache.insert_committed(0, Name, b"changed", 1);
        cache.insert_committed(0, Name, b"changed", 2);
        assert_eq!(cache.generation(), 1);
        cache.invalidate_if_generation(0);
        cache.insert_committed(0, Name, b"changed", 1);
        assert_eq!(cache.get(1, Name, b"changed"), Some(2));
        assert_eq!(cache.get(1, Value, b"other"), None);
        cache.invalidate_if_generation(1);
        assert_eq!(
            (
                cache.stats().entries,
                cache.stats().bytes,
                cache.stats().invalidations
            ),
            (0, 0, 2)
        );
    }

    #[test]
    fn disabled_cache_does_not_retain_or_count_entries() {
        let cache = TagDictionaryCache::new(0);
        cache.insert_committed(0, Name, b"", 11);
        cache.invalidate_if_generation(0);
        assert_eq!(cache.get(0, Name, b""), None);
        assert_eq!(cache.stats(), TagCacheStats::default());
    }

    #[test]
    fn concurrent_readers_and_writers_share_only_exact_positive_mappings() {
        let cache = TagDictionaryCache::new(8 << 20);
        std::thread::scope(|scope| {
            for offset in 0..8i64 {
                let cache = &cache;
                scope.spawn(move || {
                    for n in 0..1024 {
                        let key = (n + offset * 53) % 1024;
                        let raw = key.to_be_bytes();
                        cache.insert_committed(0, Value, &raw, key);
                        assert_eq!(cache.get(0, Value, &raw), Some(key));
                    }
                });
            }
        });
        let stats = cache.stats();
        assert_eq!(
            (stats.entries, stats.hits, stats.invalidations),
            (1024, 8192, 0)
        );
    }
}
