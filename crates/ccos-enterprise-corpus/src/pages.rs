//! Decrypted pages, shared and bounded.

use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use crate::container::{ContainerKey, ContainerReader, PAGE};
use crate::CorpusError;

const SHARDS: usize = 16;
/// Longer reads are sequential scans; keeping their pages would evict the rest.
const LARGEST_CACHED_READ: u64 = 64;

type Key = (u128, u64);

#[derive(Default)]
struct Shard {
    pages: HashMap<Key, (Arc<Vec<u8>>, bool)>,
    order: VecDeque<Key>,
}

/// Second-chance cache of decrypted pages.
pub(crate) struct PageCache {
    shards: Vec<Mutex<Shard>>,
    shard_pages: usize,
}

impl PageCache {
    pub(crate) fn new(bytes: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            shard_pages: (bytes / PAGE / SHARDS).max(1),
        }
    }

    fn shard(&self, key: Key) -> std::sync::MutexGuard<'_, Shard> {
        let number = (key.0 as u64 ^ key.1) as usize % SHARDS;
        // A panic cannot leave a shard inconsistent: it only loses pages.
        self.shards[number]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, key: Key) -> Option<Arc<Vec<u8>>> {
        let mut shard = self.shard(key);
        let (page, used) = shard.pages.get_mut(&key)?;
        *used = true;
        Some(Arc::clone(page))
    }

    fn put(&self, key: Key, page: Arc<Vec<u8>>) {
        let mut shard = self.shard(key);
        if shard.pages.insert(key, (page, false)).is_none() {
            shard.order.push_back(key);
        }
        while shard.pages.len() > self.shard_pages {
            let Some(oldest) = shard.order.pop_front() else {
                return;
            };
            match shard.pages.get_mut(&oldest) {
                Some((_, used)) if *used => {
                    *used = false;
                    shard.order.push_back(oldest);
                }
                _ => {
                    shard.pages.remove(&oldest);
                }
            }
        }
    }
}

/// One open container read through the cache.
pub(crate) struct Pages<'a> {
    reader: ContainerReader,
    cache: &'a PageCache,
}

impl<'a> Pages<'a> {
    pub(crate) fn open(
        directory: &Path,
        key: &ContainerKey,
        length: u64,
        cache: &'a PageCache,
    ) -> Result<Self, CorpusError> {
        Ok(Self {
            reader: ContainerReader::open(directory, key, length)?,
            cache,
        })
    }

    pub(crate) fn read(&mut self, range: Range<u64>) -> Result<Vec<u8>, CorpusError> {
        let mut content = Vec::with_capacity((range.end - range.start) as usize);
        if range.is_empty() {
            return Ok(content);
        }
        let size = PAGE as u64;
        let (first, last) = (range.start / size, (range.end - 1) / size);
        let cached = last - first < LARGEST_CACHED_READ;
        let mut copy = |page: u64, plain: &[u8]| {
            let start = range.start.saturating_sub(page * size) as usize;
            let end = (range.end - page * size).min(size) as usize;
            // Page lengths are checked against the container length already.
            content.extend_from_slice(plain.get(start..end).unwrap_or_default());
        };
        let mut page = first;
        while page <= last {
            if let Some(plain) = self.cache.get(self.reader.page_key(page)) {
                copy(page, &plain);
                page += 1;
                continue;
            }
            let mut end = page + 1;
            while end <= last
                && end - page < LARGEST_CACHED_READ
                && self.cache.get(self.reader.page_key(end)).is_none()
            {
                end += 1;
            }
            let mut read = Vec::with_capacity((end - page) as usize);
            self.reader
                .read_pages(page, end - page, |number, plain| read.push((number, plain)))?;
            for (number, plain) in read {
                copy(number, &plain);
                if cached {
                    self.cache
                        .put(self.reader.page_key(number), Arc::new(plain));
                }
            }
            page = end;
        }
        if content.len() as u64 != range.end - range.start {
            return Err(CorpusError::damaged(
                "a corpus file is shorter than recorded",
            ));
        }
        Ok(content)
    }

    /// Authenticate the whole file.
    pub(crate) fn verify(&mut self) -> Result<u64, CorpusError> {
        if !self.reader.has_exact_size()? {
            return Err(CorpusError::damaged("a corpus file has an unexpected size"));
        }
        let pages = self.reader.pages();
        for first in (0..pages).step_by(LARGEST_CACHED_READ as usize) {
            self.reader
                .read_pages(first, LARGEST_CACHED_READ.min(pages - first), |_, _| ())?;
        }
        Ok(pages)
    }
}
