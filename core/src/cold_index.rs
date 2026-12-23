//! Lever 2, brick 1 — an on-disk **sorted key→bytes segment** with a sparse
//! resident index. The foundation for bounding the COLD *entry count*
//! (`docs/DESIGN_cold_entry_count.md`): husks will live in segments like these,
//! keyed by `NodeId`, so the resident footprint becomes `O(N / stride)` (the sparse
//! index) plus a bounded cache instead of one struct per node.
//!
//! Dependency-free, `std` only. A segment is immutable once written (LSM-style); a
//! lookup binary-searches the in-RAM sparse index to a start offset, then scans at
//! most `STRIDE` records forward — the file is sorted, so a key greater than the
//! target ends the scan. Written atomically (`util::write_durable`), so a crash
//! never leaves a half-segment.
//!
//! *Status (audit 2026-10-27):* originally a standalone brick; [`HuskStore`] is now
//! used by `memory.rs` for COLD husks. Like the LZSS codec, it
//! is verified by a property round-trip before anything depends on it.
//!
//! ## Format
//! ```text
//! records:  [ u32 key_len | key | u32 val_len | val ] *   (ascending key order)
//! sparse:   u32 count | [ u32 key_len | key | u64 offset ] *   (every STRIDE-th record)
//! footer:   u64 sparse_offset | u64 MAGIC                  (fixed 16 bytes at EOF)
//! ```

use crate::util::write_durable;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAGIC: u64 = 0xC01D_1DEC_0000_0001;
// Defensive per-field and resident-index ceilings. Keep the existing wire format;
// the same limits apply on write, so this writer cannot create an unreadable segment.
const MAX_KEY_BYTES: usize = 1024 * 1024;
const MAX_VALUE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SPARSE_BYTES: u64 = 64 * 1024 * 1024;
const STRIDE: usize = 64; // one sparse entry per 64 records

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn put_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    put_u32(buf, b.len() as u32);
    buf.extend_from_slice(b);
}

/// Write `records` (which **must be sorted by key, ascending, no duplicates**) to a
/// new segment at `path`, atomically. Returns an error if the records are unsorted.
pub fn write_segment(path: &Path, records: &[(&str, &[u8])]) -> io::Result<()> {
    for w in records.windows(2) {
        if w[0].0 >= w[1].0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segment records must be strictly ascending by key",
            ));
        }
    }
    let mut index_bytes = 4u64;
    for (i, (key, value)) in records.iter().enumerate() {
        check_field_limits(key, value.len())?;
        if i % STRIDE == 0 {
            index_bytes = index_bytes
                .checked_add(12 + key.len() as u64)
                .ok_or_else(|| corrupt("sparse index size overflow"))?;
        }
    }
    if index_bytes > MAX_SPARSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sparse index is too large",
        ));
    }
    let mut buf = Vec::new();
    let mut sparse: Vec<(&str, u64)> = Vec::new();
    for (i, (k, v)) in records.iter().enumerate() {
        if i % STRIDE == 0 {
            sparse.push((k, buf.len() as u64));
        }
        put_bytes(&mut buf, k.as_bytes());
        put_bytes(&mut buf, v);
    }
    let sparse_offset = buf.len() as u64;
    put_u32(&mut buf, sparse.len() as u32);
    for (k, off) in &sparse {
        put_bytes(&mut buf, k.as_bytes());
        buf.extend_from_slice(&off.to_le_bytes());
    }
    buf.extend_from_slice(&sparse_offset.to_le_bytes());
    buf.extend_from_slice(&MAGIC.to_le_bytes());
    write_durable(path, &buf)
}

/// A read handle over a written segment: the sparse index lives in RAM, the records
/// stay on disk and are read on demand.
#[derive(Debug, Clone)]
pub struct Segment {
    path: PathBuf,
    sparse: Vec<(String, u64)>,
    records_end: u64,
}

impl Segment {
    /// Open an immutable segment, checking its sparse index against all record
    /// boundaries and keys. Values stay on disk: validation skips their payloads.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_inner(path.into(), false)
    }

    fn open_tagged(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_inner(path.into(), true)
    }

    fn open_inner(path: PathBuf, tagged: bool) -> io::Result<Self> {
        let mut f = BufReader::new(std::fs::File::open(&path)?);
        let len = f.seek(SeekFrom::End(0))?;
        let footer = len
            .checked_sub(16)
            .ok_or_else(|| corrupt("segment shorter than its footer"))?;
        f.seek(SeekFrom::Start(footer))?;
        let sparse_offset = read_u64(&mut f)?;
        if read_u64(&mut f)? != MAGIC {
            return Err(corrupt("bad segment magic"));
        }
        let index_bytes = footer
            .checked_sub(sparse_offset)
            .ok_or_else(|| corrupt("sparse offset past end"))?;
        if !(4..=MAX_SPARSE_BYTES).contains(&index_bytes) {
            return Err(corrupt("invalid sparse index size"));
        }
        f.seek(SeekFrom::Start(sparse_offset))?;
        let count = read_u32(&mut f)? as usize;
        if count as u64 > (index_bytes - 4) / 12 {
            return Err(corrupt("sparse count exceeds index bytes"));
        }
        let mut sparse = Vec::new();
        sparse
            .try_reserve_exact(count)
            .map_err(|_| corrupt("sparse index allocation refused"))?;
        let mut pos = sparse_offset + 4;
        for _ in 0..count {
            let key = read_string(&mut f, &mut pos, footer)?;
            if remaining(pos, footer)? < 8 {
                return Err(corrupt("truncated sparse offset"));
            }
            let off = read_u64(&mut f)?;
            pos += 8;
            if off >= sparse_offset
                || sparse
                    .last()
                    .is_some_and(|(previous, offset): &(String, u64)| {
                        previous >= &key || *offset >= off
                    })
            {
                return Err(corrupt("sparse keys or offsets out of order"));
            }
            sparse.push((key, off));
        }
        if pos != footer {
            return Err(corrupt("unexpected bytes after sparse index"));
        }
        f.seek(SeekFrom::Start(0))?;
        let mut records = 0usize;
        let mut sparse_index = 0usize;
        let mut previous: Option<String> = None;
        pos = 0;
        while pos < sparse_offset {
            let offset = pos;
            let key = read_string(&mut f, &mut pos, sparse_offset)?;
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(corrupt("record keys out of order"));
            }
            if records % STRIDE == 0 {
                if !sparse
                    .get(sparse_index)
                    .is_some_and(|(k, off)| k == &key && *off == offset)
                {
                    return Err(corrupt("sparse entry does not match record boundary"));
                }
                sparse_index += 1;
            }
            if tagged {
                let length = field_len(&mut f, &mut pos, sparse_offset, MAX_VALUE_BYTES)?;
                if length == 0 {
                    return Err(corrupt("missing husk tag"));
                }
                let mut tag = [0u8; 1];
                f.read_exact(&mut tag)?;
                if tag[0] != TAG_PRESENT && !(tag[0] == TAG_TOMBSTONE && length == 1) {
                    return Err(corrupt("invalid husk record tag"));
                }
                f.seek_relative((length - 1) as i64)?;
                pos += length as u64;
            } else {
                skip_bytes(&mut f, &mut pos, sparse_offset, MAX_VALUE_BYTES)?;
            }
            previous = Some(key);
            records += 1;
        }
        if pos != sparse_offset || sparse_index != sparse.len() {
            return Err(corrupt("inconsistent record and sparse index boundaries"));
        }
        Ok(Segment {
            path,
            sparse,
            records_end: sparse_offset,
        })
    }

    /// Number of sparse-index entries (≈ `record_count / STRIDE`) — the resident cost.
    pub fn sparse_len(&self) -> usize {
        self.sparse.len()
    }

    /// Fetch the value for `key`, or `None` if absent. One sparse binary search plus
    /// a scan of at most `STRIDE` records.
    pub fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        if self.sparse.is_empty() {
            return Ok(None);
        }
        // Find the only candidate block; the validated next sparse offset caps the scan.
        let block = match self.sparse.binary_search_by(|(k, _)| k.as_str().cmp(key)) {
            Ok(i) => i,
            Err(0) => return Ok(None),
            Err(i) => i - 1,
        };
        let end = self
            .sparse
            .get(block + 1)
            .map_or(self.records_end, |entry| entry.1);
        self.read_at(self.sparse[block].1, end, key)
    }

    fn read_at(&self, start: u64, end: u64, key: &str) -> io::Result<Option<Vec<u8>>> {
        let mut f = BufReader::new(std::fs::File::open(&self.path)?);
        f.seek(SeekFrom::Start(start))?;
        let mut pos = start;
        while pos < end {
            let k = read_string(&mut f, &mut pos, end)?;
            match k.as_str().cmp(key) {
                std::cmp::Ordering::Equal => {
                    return read_bytes(&mut f, &mut pos, end, MAX_VALUE_BYTES).map(Some)
                }
                std::cmp::Ordering::Greater => return Ok(None),
                std::cmp::Ordering::Less => skip_bytes(&mut f, &mut pos, end, MAX_VALUE_BYTES)?,
            }
        }
        Ok(None)
    }

    /// Every `(key, value)` record in ascending key order — a full scan, used by
    /// compaction to merge segments.
    pub fn records(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut f = BufReader::new(std::fs::File::open(&self.path)?);
        let mut out = Vec::new();
        let mut pos = 0u64;
        while pos < self.records_end {
            let k = read_string(&mut f, &mut pos, self.records_end)?;
            let v = read_bytes(&mut f, &mut pos, self.records_end, MAX_VALUE_BYTES)?;
            out.push((k, v));
        }
        Ok(out)
    }

    /// Every `(key, value)` whose key starts with `prefix`, in key order — a binary
    /// search to the prefix then a forward scan (`O(matches + STRIDE)`), not a full
    /// segment read.
    pub fn scan_prefix(&self, prefix: &str) -> io::Result<Vec<(String, Vec<u8>)>> {
        if self.sparse.is_empty() {
            return Ok(Vec::new());
        }
        let start = match self
            .sparse
            .binary_search_by(|(k, _)| k.as_str().cmp(prefix))
        {
            Ok(i) => self.sparse[i].1,
            Err(0) => 0,
            Err(i) => self.sparse[i - 1].1,
        };
        let mut f = BufReader::new(std::fs::File::open(&self.path)?);
        f.seek(SeekFrom::Start(start))?;
        let mut pos = start;
        let mut out = Vec::new();
        while pos < self.records_end {
            let k = read_string(&mut f, &mut pos, self.records_end)?;
            let v = read_bytes(&mut f, &mut pos, self.records_end, MAX_VALUE_BYTES)?;
            if k.as_str() < prefix {
                continue; // still before the prefix range
            }
            if k.starts_with(prefix) {
                out.push((k, v));
            } else {
                break; // sorted: past the prefix range
            }
        }
        Ok(out)
    }

    /// The segment's on-disk path (used by compaction to delete a merged-away file).
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn read_u32(f: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64(f: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    f.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn check_field_limits(key: &str, value_len: usize) -> io::Result<()> {
    if key.len() > MAX_KEY_BYTES || value_len > MAX_VALUE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "segment field exceeds size limit",
        ));
    }
    Ok(())
}

fn remaining(pos: u64, end: u64) -> io::Result<u64> {
    end.checked_sub(pos)
        .ok_or_else(|| corrupt("read beyond segment boundary"))
}

fn field_len(f: &mut impl Read, pos: &mut u64, end: u64, limit: usize) -> io::Result<usize> {
    if remaining(*pos, end)? < 4 {
        return Err(corrupt("truncated field length"));
    }
    let len = read_u32(f)? as usize;
    *pos += 4;
    if len > limit || len as u64 > remaining(*pos, end)? {
        return Err(corrupt("field length exceeds bounds"));
    }
    Ok(len)
}

fn read_bytes(f: &mut impl Read, pos: &mut u64, end: u64, limit: usize) -> io::Result<Vec<u8>> {
    let len = field_len(f, pos, end, limit)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| corrupt("field allocation refused"))?;
    bytes.resize(len, 0);
    f.read_exact(&mut bytes)?;
    *pos += len as u64;
    Ok(bytes)
}

fn skip_bytes(
    f: &mut BufReader<std::fs::File>,
    pos: &mut u64,
    end: u64,
    limit: usize,
) -> io::Result<()> {
    let len = field_len(f, pos, end, limit)?;
    f.seek_relative(len as i64)?;
    *pos += len as u64;
    Ok(())
}

fn read_string(f: &mut impl Read, pos: &mut u64, end: u64) -> io::Result<String> {
    String::from_utf8(read_bytes(f, pos, end, MAX_KEY_BYTES)?).map_err(|_| corrupt("non-utf8 key"))
}

/// Lever 2, brick 2 — a staged on-disk key→bytes store: a resident write buffer
/// (the "memtable", a `BTreeMap`) flushed to an immutable sorted [`Segment`] once it
/// grows past `buffer_limit`, with reads layered **newest-first** (buffer, then
/// segments newest→oldest). Updates are last-write-wins; a re-`open` reloads the
/// segments, so the store survives a restart.
///
/// Resident cost is the buffer (bounded by `buffer_limit`) plus each segment's
/// sparse index — `O(total / STRIDE)` overall, not one entry per key, which is what
/// will let the COLD tier hold far more husks than fit in RAM. Updates are
/// last-write-wins; a delete leaves a **tombstone** (`None`) that shadows older
/// segments until [`compact`](Self::compact) merges them and drops it.
///
/// `Clone` duplicates the handle (same directory, a fresh buffer/cache) — the same
/// shape as [`ColdSpill`](crate::memory) cloning; a cloned store is for snapshotting,
/// not concurrent independent mutation.
#[derive(Debug, Clone)]
pub struct HuskStore {
    dir: PathBuf,
    buffer: std::collections::BTreeMap<String, Option<Vec<u8>>>, // None = tombstone
    buffer_limit: usize,
    segments: Vec<Segment>, // oldest → newest
    next_seq: u64,
    /// Bounded read cache for values fetched from segments, so a hot key isn't
    /// re-read from disk. `RefCell` so `get` stays `&self`; invalidated on the only
    /// thing that changes a value — `put`/`delete` of that key.
    cache: RefCell<Lru>,
}

/// A tiny bounded LRU: a `HashMap` of `key → (value, last-access clock)`; when full,
/// the entry with the smallest clock is evicted (an `O(cap)` scan, fine for a small
/// cap). Holds only present values — never tombstones or misses — so a hit is always
/// a real value.
#[derive(Debug, Clone)]
struct Lru {
    cap: usize,
    clock: u64,
    map: HashMap<String, (Vec<u8>, u64)>,
}

impl Lru {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            clock: 0,
            map: HashMap::new(),
        }
    }
    fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        self.clock += 1;
        let now = self.clock;
        self.map.get_mut(key).map(|(v, ts)| {
            *ts = now;
            v.clone()
        })
    }
    fn insert(&mut self, key: String, value: Vec<u8>) {
        if self.cap == 0 {
            return;
        }
        self.clock += 1;
        if !self.map.contains_key(&key) && self.map.len() >= self.cap {
            if let Some(victim) = self
                .map
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&victim);
            }
        }
        self.map.insert(key, (value, self.clock));
    }
    fn remove(&mut self, key: &str) {
        self.map.remove(key);
    }
    fn resident_bytes(&self) -> usize {
        self.map.iter().map(|(k, (v, _))| k.len() + v.len()).sum()
    }
}

/// A stored value is tagged so a delete can shadow an older value across segments:
/// `[1] ++ bytes` for a live value, a single `[0]` for a tombstone.
const TAG_PRESENT: u8 = 1;
const TAG_TOMBSTONE: u8 = 0;

fn encode_value(v: Option<&[u8]>) -> Vec<u8> {
    match v {
        Some(b) => {
            let mut out = Vec::with_capacity(b.len() + 1);
            out.push(TAG_PRESENT);
            out.extend_from_slice(b);
            out
        }
        None => vec![TAG_TOMBSTONE],
    }
}

/// Live value or exact tombstone. A malformed record is an error, never a miss.
fn decode_value(raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
    match raw.split_first() {
        Some((&TAG_PRESENT, rest)) => Ok(Some(rest.to_vec())),
        Some((&TAG_TOMBSTONE, [])) => Ok(None),
        _ => Err(corrupt("invalid husk record tag")),
    }
}

impl HuskStore {
    /// Open (creating if needed) a store under `dir`, reloading any segments left by
    /// a previous run. `buffer_limit` is the memtable size that triggers a flush;
    /// `cache_cap` bounds the resident read cache (0 disables it).
    pub fn open(
        dir: impl Into<PathBuf>,
        buffer_limit: usize,
        cache_cap: usize,
    ) -> io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if let Some(seq) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("seg-"))
                .and_then(|n| n.parse::<u64>().ok())
            {
                found.push((seq, path));
            }
        }
        found.sort_by_key(|(seq, _)| *seq);
        if found.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(corrupt("duplicate segment sequence"));
        }
        let next_seq = match found.last() {
            Some((seq, _)) => seq
                .checked_add(1)
                .ok_or_else(|| corrupt("segment sequence exhausted"))?,
            None => 0,
        };
        let segments = found
            .iter()
            .map(|(_, p)| Segment::open_tagged(p))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            dir,
            buffer: std::collections::BTreeMap::new(),
            buffer_limit: buffer_limit.max(1),
            segments,
            next_seq,
            cache: RefCell::new(Lru::new(cache_cap)),
        })
    }

    /// Insert/update `key`, flushing the memtable to a segment if it is now full.
    pub fn put(&mut self, key: &str, value: Vec<u8>) -> io::Result<()> {
        let tagged_len = value
            .len()
            .checked_add(1)
            .ok_or_else(|| corrupt("value size overflow"))?;
        check_field_limits(key, tagged_len)?;
        self.buffer.insert(key.to_string(), Some(value));
        self.cache.get_mut().remove(key); // the only thing that can stale the cache
        self.maybe_flush()
    }

    /// Delete `key` — a tombstone shadows any older value until [`compact`](Self::compact).
    pub fn delete(&mut self, key: &str) -> io::Result<()> {
        check_field_limits(key, 1)?;
        self.buffer.insert(key.to_string(), None);
        self.cache.get_mut().remove(key);
        self.maybe_flush()
    }

    fn maybe_flush(&mut self) -> io::Result<()> {
        if self.buffer.len() >= self.buffer_limit {
            self.flush()
        } else {
            Ok(())
        }
    }

    /// Fetch the current value for `key`, or `None` if absent **or deleted** — the
    /// memtable wins, else the newest segment that has the key (a tombstone there
    /// means deleted).
    pub fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        if let Some(slot) = self.buffer.get(key) {
            return Ok(slot.clone()); // Some(v) = live, None = tombstone ⇒ deleted
        }
        if let Some(v) = self.cache.borrow_mut().get(key) {
            return Ok(Some(v)); // cached segment value (never stale: put/delete evict)
        }
        for seg in self.segments.iter().rev() {
            if let Some(raw) = seg.get(key)? {
                let result = decode_value(&raw)?; // first segment wins (newest)
                if let Some(v) = &result {
                    self.cache.borrow_mut().insert(key.to_string(), v.clone());
                }
                return Ok(result);
            }
        }
        Ok(None)
    }

    /// Flush the memtable to a new immutable segment (a no-op if empty). Tombstones
    /// are written too, so a delete persists across the flush.
    pub fn flush(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let encoded: Vec<(String, Vec<u8>)> = self
            .buffer
            .iter()
            .map(|(k, v)| (k.clone(), encode_value(v.as_deref())))
            .collect();
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| corrupt("segment sequence exhausted"))?;
        let path = self.dir.join(format!("seg-{:020}", self.next_seq));
        let recs: Vec<(&str, &[u8])> = encoded
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        write_segment(&path, &recs)?;
        self.segments.push(Segment::open_tagged(&path)?);
        self.next_seq = next_seq;
        self.buffer.clear();
        Ok(())
    }

    /// Compact immutable segments with a durable replacement before retiring old
    /// files. Keep tombstones until every older segment is retired and the
    /// directory update is synced. On non-Unix, retain tombstones conservatively:
    /// directory durability is not established by the portable writer.
    pub fn compact(&mut self) -> io::Result<()> {
        self.compact_with_io(
            |path| std::fs::remove_file(path),
            |dir| {
                #[cfg(unix)]
                {
                    std::fs::File::open(dir)?.sync_all()
                }
                #[cfg(not(unix))]
                {
                    let _ = dir;
                    Ok(())
                }
            },
        )
    }

    fn compact_with_io(
        &mut self,
        mut remove: impl FnMut(&Path) -> io::Result<()>,
        mut sync_dir: impl FnMut(&Path) -> io::Result<()>,
    ) -> io::Result<()> {
        self.flush()?;
        if self.segments.len() < 2 {
            return Ok(());
        }
        let mut latest = std::collections::BTreeMap::new();
        for seg in &self.segments {
            for (key, raw) in seg.records()? {
                latest.insert(key, decode_value(&raw)?);
            }
        }

        // Publish every latest value, including deletes. If any unlink fails,
        // this replacement still shadows the surviving old files.
        let old_count = self.segments.len();
        self.publish_compaction(&latest)?;
        let mut removed = 0;
        let cleanup = (|| {
            for seg in &self.segments[..old_count] {
                remove(seg.path())?;
                removed += 1;
            }
            Ok::<(), io::Error>(())
        })();
        self.segments.drain(..removed);
        cleanup?;

        // Never drop tombstones before the older directory entries are durable.
        // On unsupported platforms the first replacement is the final one.
        sync_dir(&self.dir)?;
        #[cfg(unix)]
        if latest.values().any(Option::is_none) {
            latest.retain(|_, value| value.is_some());
            if !latest.is_empty() {
                self.publish_compaction(&latest)?;
            }
            remove(self.segments[0].path())?;
            self.segments.remove(0);
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn publish_compaction(
        &mut self,
        records: &std::collections::BTreeMap<String, Option<Vec<u8>>>,
    ) -> io::Result<()> {
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| corrupt("segment sequence exhausted"))?;
        let encoded: Vec<_> = records
            .iter()
            .map(|(key, value)| (key.as_str(), encode_value(value.as_deref())))
            .collect();
        let refs: Vec<_> = encoded
            .iter()
            .map(|(key, value)| (*key, value.as_slice()))
            .collect();
        let path = self.dir.join(format!("seg-{:020}", self.next_seq));
        write_segment(&path, &refs)?;
        self.segments.push(Segment::open_tagged(&path)?);
        self.next_seq = next_seq;
        Ok(())
    }

    /// Total resident index entries: the memtable plus every segment's sparse index —
    /// the bounded `O(total / STRIDE)` footprint, not one per key.
    pub fn resident_index_len(&self) -> usize {
        self.buffer.len() + self.segments.iter().map(Segment::sparse_len).sum::<usize>()
    }

    /// Number of flushed segments (for tests/observability).
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Every live `(key, value)` pair in key order — the memtable and all segments
    /// merged newest-first, with tombstones and shadowed duplicates dropped. A full
    /// scan (`O(total records)`); for callers that must enumerate the whole store
    /// (e.g. a cold-neighbour sweep) until a keyed index makes that unnecessary.
    pub fn live_entries(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut merged: std::collections::BTreeMap<String, Option<Vec<u8>>> = Default::default();
        for seg in &self.segments {
            // oldest → newest, so a newer write (or tombstone) overwrites an older.
            for (k, raw) in seg.records()? {
                merged.insert(k, decode_value(&raw)?);
            }
        }
        for (k, slot) in &self.buffer {
            merged.insert(k.clone(), slot.clone()); // the memtable is newest
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect())
    }

    /// Every live `(key, value)` whose key starts with `prefix`, in key order. Unlike
    /// [`live_entries`](Self::live_entries) this only touches the prefix range of each
    /// segment (binary search + bounded scan), so a keyed lookup is `O(matches)`, not
    /// `O(total)` — the basis for an on-disk adjacency index.
    pub fn scan_prefix(&self, prefix: &str) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut merged: std::collections::BTreeMap<String, Option<Vec<u8>>> = Default::default();
        for seg in &self.segments {
            for (k, raw) in seg.scan_prefix(prefix)? {
                merged.insert(k, decode_value(&raw)?);
            }
        }
        for (k, slot) in self.buffer.range(prefix.to_string()..) {
            if !k.starts_with(prefix) {
                break;
            }
            merged.insert(k.clone(), slot.clone());
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect())
    }

    /// Rough resident-byte estimate: the memtable values + the sparse indices + the
    /// read cache. Bounded by `buffer_limit`, `cache_cap`, and `O(total / STRIDE)` —
    /// the whole point of the tier. Used by the COLD budget loop, where a heuristic
    /// is fine.
    pub fn resident_bytes(&self) -> usize {
        let buffer: usize = self
            .buffer
            .iter()
            .map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
            .sum();
        // ~key + 8-byte offset per sparse entry (keys are short ids).
        let sparse: usize = self.segments.iter().map(|s| s.sparse_len() * 48).sum();
        buffer + sparse + self.cache.borrow().resident_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ccos_coldidx_{}_{}", tag, std::process::id()))
    }

    #[test]
    fn round_trips_and_misses() {
        let path = tmp("rt");
        let recs: Vec<(&str, &[u8])> = vec![
            ("file:a", b"husk-a"),
            ("file:b", b""),
            ("sym:a:f", b"\x00\x01\x02longer-value"),
        ];
        write_segment(&path, &recs).unwrap();
        let seg = Segment::open(&path).unwrap();
        for (k, v) in &recs {
            assert_eq!(seg.get(k).unwrap().as_deref(), Some(*v), "get {k}");
        }
        assert_eq!(seg.get("file:zzz").unwrap(), None, "absent key past end");
        assert_eq!(seg.get("aaa").unwrap(), None, "absent key before start");
        assert_eq!(
            seg.get("file:aa").unwrap(),
            None,
            "absent key in the middle"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn rejects_unsorted_and_bad_magic() {
        let path = tmp("bad");
        assert!(write_segment(&path, &[("b", b"1"), ("a", b"2")]).is_err());
        // A truncated / non-segment file is a clean error, not a panic.
        write_durable(&path, b"not a segment at all").unwrap();
        assert!(Segment::open(&path).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn sparse_index_matches_every_record_block_and_empty_segment() {
        let path = tmp("block-boundaries");
        let records: Vec<_> = (0u32..137)
            .map(|i| (format!("key:{i:03}"), i.to_le_bytes()))
            .collect::<Vec<(String, [u8; 4])>>();
        let refs: Vec<_> = records
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_slice()))
            .collect();
        write_segment(&path, &refs).unwrap();
        let seg = Segment::open(&path).unwrap();
        assert_eq!(seg.sparse_len(), 3);
        for (key, value) in &refs {
            assert_eq!(seg.get(key).unwrap().as_deref(), Some(*value));
            assert_eq!(seg.get(&format!("{key}x")).unwrap(), None);
        }
        let expected: Vec<_> = refs
            .iter()
            .filter(|(k, _)| k.starts_with("key:06"))
            .map(|(k, v)| (k.to_string(), v.to_vec()))
            .collect();
        assert_eq!(seg.scan_prefix("key:06").unwrap(), expected);
        write_segment(&path, &[]).unwrap();
        let empty = Segment::open(&path).unwrap();
        assert!(empty.records().unwrap().is_empty());
        assert_eq!(empty.get("key:000").unwrap(), None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn inconsistent_segment_metadata_is_rejected_at_open() {
        let path = tmp("bad-metadata");
        write_segment(&path, &[("a", b"x"), ("b", b"y")]).unwrap();
        let original = std::fs::read(&path).unwrap();
        let footer = original.len() - 16;
        let sparse = u64::from_le_bytes(original[footer..footer + 8].try_into().unwrap()) as usize;
        for mutation in 0..5 {
            let mut bytes = original.clone();
            match mutation {
                0 => bytes[sparse..sparse + 4].copy_from_slice(&0u32.to_le_bytes()),
                1 => bytes[sparse..sparse + 4].copy_from_slice(&u32::MAX.to_le_bytes()),
                2 => bytes[sparse + 8] = b'z', // first sparse key must equal the first record key
                3 => bytes[sparse + 9..sparse + 17].copy_from_slice(&1u64.to_le_bytes()),
                4 => bytes[0..4].copy_from_slice(&u32::MAX.to_le_bytes()),
                _ => unreachable!(),
            }
            write_durable(&path, &bytes).unwrap();
            assert!(Segment::open(&path).is_err(), "mutation {mutation}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_husk_value_is_neither_a_miss_nor_a_tombstone() {
        let dir = store_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seg-00000000000000000000");
        write_segment(&path, &[("a", b"\x00extra"), ("b", b"")]).unwrap();
        assert!(HuskStore::open(&dir, 8, 0).is_err());
        write_segment(&path, &[("a", b"\x01extra"), ("b", b"\x01")]).unwrap();
        let mut store = HuskStore::open(&dir, 8, 0).unwrap();
        // Simulate file corruption after opening the immutable handle, in a throwaway directory.
        write_segment(&path, &[("a", b"\x00extra"), ("b", b"\x02")]).unwrap();
        assert!(store.get("a").is_err());
        assert!(store.get("b").is_err());
        assert!(store.live_entries().is_err());
        assert!(store.scan_prefix("a").is_err());
        store.put("c", b"valid".to_vec()).unwrap();
        store.flush().unwrap();
        assert!(store.compact().is_err());
        assert_eq!(store.get("c").unwrap(), Some(b"valid".to_vec()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn field_limits_apply_before_store_mutation() {
        let dir = store_dir();
        let mut store = HuskStore::open(&dir, 8, 0).unwrap();
        let oversized = "a".repeat(MAX_KEY_BYTES + 1);
        assert!(store.put(&oversized, b"valid".to_vec()).is_err());
        assert!(store.delete(&oversized).is_err());
        assert_eq!(store.resident_index_len(), 0);
        assert!(check_field_limits("key", MAX_VALUE_BYTES + 1).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn compaction_io_failures_preserve_live_state_and_deletes() {
        // Four unlink positions (three input segments plus the tombstone
        // replacement), two directory sync positions, plus a no-fault control.
        for all_deleted in [false, true] {
            for fault_at in 0..=6 {
                let dir = store_dir();
                let mut store = HuskStore::open(&dir, 16, 2).unwrap();
                store.put("gone", b"v1".to_vec()).unwrap();
                store.put("keep", b"v1".to_vec()).unwrap();
                store.flush().unwrap();
                store.put("keep", b"v2".to_vec()).unwrap();
                store.put("gone", b"v2".to_vec()).unwrap();
                store.flush().unwrap();
                store.delete("gone").unwrap();
                if all_deleted {
                    store.delete("keep").unwrap();
                }
                store.flush().unwrap();
                let expected = store.live_entries().unwrap();
                assert_eq!(
                    expected,
                    if all_deleted {
                        vec![]
                    } else {
                        vec![("keep".to_string(), b"v2".to_vec())]
                    }
                );
                let steps = std::cell::Cell::new(0);
                let before_io = || {
                    let k = steps.get();
                    steps.set(k + 1);
                    if k == fault_at {
                        Err(io::Error::other("injected compaction I/O failure"))
                    } else {
                        Ok(())
                    }
                };
                let result = store.compact_with_io(
                    |path| {
                        before_io()?;
                        std::fs::remove_file(path)
                    },
                    |path| {
                        before_io()?;
                        std::fs::File::open(path)?.sync_all()
                    },
                );
                assert_eq!(result.is_err(), fault_at < 6, "fault={fault_at}");
                if result.is_ok() {
                    assert_eq!(store.segment_count(), usize::from(!all_deleted));
                }
                assert_eq!(store.live_entries().unwrap(), expected);
                assert_eq!(store.get("gone").unwrap(), None);
                assert_eq!(store.scan_prefix("").unwrap(), expected);
                drop(store);

                let mut reopened = HuskStore::open(&dir, 16, 2).unwrap();
                assert_eq!(reopened.live_entries().unwrap(), expected);
                assert_eq!(reopened.get("gone").unwrap(), None);
                reopened.compact().unwrap();
                drop(reopened);
                let final_store = HuskStore::open(&dir, 16, 2).unwrap();
                assert_eq!(final_store.live_entries().unwrap(), expected);
                assert_eq!(final_store.get("gone").unwrap(), None);
                assert_eq!(final_store.scan_prefix("").unwrap(), expected);
                drop(final_store);
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn compaction_without_deletes_preserves_latest_and_retires_old_segments() {
        let dir = store_dir();
        let mut store = HuskStore::open(&dir, 16, 0).unwrap();
        store.put("same", b"v1".to_vec()).unwrap();
        store.flush().unwrap();
        store.put("same", b"v2".to_vec()).unwrap();
        store.put("new", b"n".to_vec()).unwrap();
        store.flush().unwrap();
        let expected = vec![
            ("new".to_string(), b"n".to_vec()),
            ("same".to_string(), b"v2".to_vec()),
        ];
        store.next_seq = u64::MAX;
        assert!(store.compact().is_err());
        assert_eq!(store.segment_count(), 2);
        assert_eq!(store.live_entries().unwrap(), expected);
        drop(store);
        let mut store = HuskStore::open(&dir, 16, 0).unwrap();
        store.compact().unwrap();
        assert_eq!(store.segment_count(), 1);
        assert_eq!(store.live_entries().unwrap(), expected);
        drop(store);
        let store = HuskStore::open(&dir, 16, 0).unwrap();
        assert_eq!(store.live_entries().unwrap(), expected);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(120))]

        /// For any sorted, deduped key set (well past STRIDE so the sparse index has
        /// many entries), every key reads back its exact value and absent keys miss.
        #[test]
        fn segment_round_trips_any_sorted_map(
            map in prop::collection::btree_map(
                "[a-z][a-z0-9:]{0,12}",
                prop::collection::vec(any::<u8>(), 0..40),
                0..400,
            )
        ) {
            let path = tmp("prop");
            let recs: Vec<(&str, &[u8])> =
                map.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
            write_segment(&path, &recs).unwrap();
            let seg = Segment::open(&path).unwrap();
            for (k, v) in &map {
                let got = seg.get(k).unwrap();
                prop_assert_eq!(got.as_deref(), Some(v.as_slice()), "key {}", k);
            }
            prop_assert_eq!(seg.get("\u{7f}absent").unwrap(), None);
            std::fs::remove_file(&path).ok();
        }
    }

    use std::sync::atomic::{AtomicU64, Ordering};
    static CASE: AtomicU64 = AtomicU64::new(0);
    fn store_dir() -> PathBuf {
        let n = CASE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ccos_huskstore_{}_{}", std::process::id(), n))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(80))]

        /// HuskStore must behave as a last-write-wins map under any
        /// put/delete/flush/compact/get stream — including across a re-open, which
        /// reloads the segments from disk.
        #[test]
        fn husk_store_matches_a_btreemap_model(
            ops in prop::collection::vec(
                (0u8..5u8, "[a-z]{1,3}", prop::collection::vec(any::<u8>(), 0..16)),
                1..200,
            )
        ) {
            let dir = store_dir();
            // tiny buffer ⇒ frequent flushes; tiny cache ⇒ frequent evictions
            let mut store = HuskStore::open(&dir, 8, 4).unwrap();
            let mut model: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
            for (op, k, v) in &ops {
                match op % 5 {
                    0 | 1 => {
                        store.put(k, v.clone()).unwrap();
                        model.insert(k.clone(), v.clone());
                    }
                    2 => {
                        store.delete(k).unwrap();
                        model.remove(k);
                    }
                    3 => store.flush().unwrap(),
                    _ => store.compact().unwrap(),
                }
                let got = store.get(k).unwrap();
                prop_assert_eq!(got.as_ref(), model.get(k), "get {} after op {}", k, op);
            }
            for (k, v) in &model {
                let got = store.get(k).unwrap();
                prop_assert_eq!(got.as_ref(), Some(v), "live get {}", k);
            }
            // live_entries() enumerates exactly the live model, in key order.
            let live = store.live_entries().unwrap();
            let model_vec: Vec<(String, Vec<u8>)> =
                model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            prop_assert_eq!(&live, &model_vec, "live_entries mismatch");
            // scan_prefix() matches the model's prefix range, for every letter prefix.
            for c in 'a'..='z' {
                let p = c.to_string();
                let got = store.scan_prefix(&p).unwrap();
                let want: Vec<(String, Vec<u8>)> = model
                    .range(p.clone()..)
                    .take_while(|(k, _)| k.starts_with(&p))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                prop_assert_eq!(&got, &want, "scan_prefix({}) mismatch", p);
            }
            // Survives compaction + re-open (segments reloaded from disk).
            store.compact().unwrap();
            let reopened = HuskStore::open(&dir, 8, 4).unwrap();
            for (k, v) in &model {
                let got = reopened.get(k).unwrap();
                prop_assert_eq!(got.as_ref(), Some(v), "post-compact-reopen get {}", k);
            }
            let live2 = reopened.live_entries().unwrap();
            prop_assert_eq!(&live2, &model_vec, "live_entries mismatch after compact+reopen");
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}
