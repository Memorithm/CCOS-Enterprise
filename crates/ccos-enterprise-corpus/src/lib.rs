//! # Encrypted document corpus
//!
//! Stores far more text than a model can hold in its context and gives a
//! connected model four ways to use all of it: ranked search, reading at any
//! position, exact occurrences, and a complete sequential sweep.
//!
//! * **Volume.** Text and index live on disk in segments of about 32 MiB of
//!   text. Memory use does not grow with the corpus, apart from a small table
//!   per segment.
//! * **Interruptions.** Segments never change. One sealed manifest names them,
//!   and replacing it atomically is the only commit. A process stopped at any
//!   point leaves the previous corpus intact, plus files nobody refers to that
//!   the next writer removes.
//! * **Confidentiality.** Every byte of text, index, name and review is
//!   encrypted and authenticated. The keys of the segments are in the manifest,
//!   which is sealed by the tenant's [`EnvelopeCipher`].
//! * **Trust.** A source is served only after a review. Reviews, their author
//!   and their reason are part of the corpus.
//!
//! One [`Writer`] at a time; any number of [`Corpus`] readers, in any process,
//! which see each commit as soon as it is made.

mod container;
mod manifest;
mod pages;
mod read;
mod search;
mod segment;
mod text;
mod write;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use ccos_enterprise_envelope::{EnvelopeCipher, EnvelopeError};

use manifest::{Manifest, SegmentEntry, State, Trust, Version, SEGMENTS};
use pages::{PageCache, Pages};
use segment::{BlockIndex, Segment};

pub use manifest::Review;
pub use read::{
    Cursor, Excerpt, FindPage, FindRequest, Occurrence, SourceInfo, SourcePage, Status,
};
pub use search::{Hit, SearchRequest};
pub use write::{Change, Content, ImportOptions, ImportReport, Input, Progress, Selection, Writer};

/// Longest accepted source name.
pub const MAX_NAME_BYTES: usize = 1024;
/// Decrypted pages kept in memory by one [`Corpus`].
const CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_THREADS: usize = 8;

#[derive(Debug)]
pub enum CorpusError {
    Io {
        path: PathBuf,
        error: io::Error,
    },
    /// The key service or the sealed manifest.
    Envelope(EnvelopeError),
    /// Something on disk is not what this corpus wrote.
    Damaged(&'static str),
    /// The request itself is wrong.
    Invalid(&'static str),
    /// Another writer owns the corpus.
    Busy,
    Entropy,
}

impl CorpusError {
    fn io(path: &Path, error: io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            error,
        }
    }

    fn damaged(reason: &'static str) -> Self {
        Self::Damaged(reason)
    }

    fn is_missing_file(&self) -> bool {
        matches!(self, Self::Io { error, .. } if error.kind() == io::ErrorKind::NotFound)
    }
}

impl From<EnvelopeError> for CorpusError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Self::Envelope(EnvelopeError::Authentication) => {
                f.write_str("the corpus cannot be opened with this key")
            }
            Self::Envelope(error) => write!(f, "corpus encryption: {error}"),
            Self::Damaged(reason) => write!(f, "the corpus is damaged: {reason}"),
            Self::Invalid(reason) => f.write_str(reason),
            Self::Busy => f.write_str("another command is changing the corpus"),
            Self::Entropy => f.write_str("the system has no random numbers"),
        }
    }
}

impl std::error::Error for CorpusError {}

/// Tables of one segment that are kept once read.
#[derive(Default)]
struct Loaded {
    blocks: OnceLock<BlockIndex>,
    states: OnceLock<Vec<State>>,
}

/// One committed version of the corpus.
struct Snapshot {
    version: Option<Version>,
    manifest: Manifest,
    /// The manifest was damaged and its copy is in use.
    from_copy: bool,
    loaded: Vec<Arc<Loaded>>,
}

impl Snapshot {
    fn load(
        root: &Path,
        cipher: &EnvelopeCipher,
        previous: Option<&Self>,
    ) -> Result<Self, CorpusError> {
        // Taken first: a commit made meanwhile is noticed by the next request.
        let version = Version::of(root);
        let (manifest, from_copy) = Manifest::load(root, cipher)?;
        let known: std::collections::HashMap<Vec<String>, &Arc<Loaded>> = previous
            .into_iter()
            .flat_map(|old| old.manifest.segments.iter().zip(&old.loaded))
            .map(|(segment, loaded)| (segment.files().collect(), loaded))
            .collect();
        let loaded = manifest
            .segments
            .iter()
            .map(|segment| {
                let files: Vec<String> = segment.files().collect();
                known
                    .get(&files)
                    .map(|kept| Arc::clone(kept))
                    .unwrap_or_default()
            })
            .collect();
        Ok(Self {
            version,
            manifest,
            from_copy,
            loaded,
        })
    }
}

/// States of the parts of a segment.
enum States<'a> {
    Uniform(State),
    Mixed(&'a [State]),
}

impl States<'_> {
    fn of(&self, part: u32) -> State {
        match self {
            Self::Uniform(state) => *state,
            // A part without a state cannot be served.
            Self::Mixed(states) => states.get(part as usize).copied().unwrap_or(State::Removed),
        }
    }
}

/// Read access to a corpus. Safe to share between threads.
pub struct Corpus {
    root: PathBuf,
    cipher: Arc<EnvelopeCipher>,
    cache: PageCache,
    current: RwLock<Arc<Snapshot>>,
}

impl fmt::Debug for Corpus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Corpus")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl Corpus {
    pub fn open(root: &Path, cipher: Arc<EnvelopeCipher>) -> Result<Self, CorpusError> {
        let snapshot = Snapshot::load(root, &cipher, None)?;
        Ok(Self {
            root: root.to_path_buf(),
            cipher,
            cache: PageCache::new(CACHE_BYTES),
            current: RwLock::new(Arc::new(snapshot)),
        })
    }

    fn current(&self) -> Arc<Snapshot> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The latest commit, reading it again only when it changed.
    fn refreshed(&self, force: bool) -> Result<Arc<Snapshot>, CorpusError> {
        let current = self.current();
        let version = Version::of(&self.root);
        if !force && version.is_some() && version == current.version {
            return Ok(current);
        }
        let next = Arc::new(Snapshot::load(&self.root, &self.cipher, Some(&current))?);
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&next);
        Ok(next)
    }

    /// Answer a request from one commit. A writer may delete a segment that it
    /// just replaced; the request then starts over on the new commit.
    fn answer<T>(
        &self,
        request: impl Fn(&Snapshot) -> Result<T, CorpusError>,
    ) -> Result<T, CorpusError> {
        let mut snapshot = self.refreshed(false)?;
        for _ in 0..4 {
            match request(&snapshot) {
                Err(error) if error.is_missing_file() => {
                    let next = self.refreshed(true)?;
                    if next.manifest.generation == snapshot.manifest.generation {
                        return Err(error);
                    }
                    snapshot = next;
                }
                answer => return answer,
            }
        }
        request(&snapshot)
    }

    fn segment<'a>(&'a self, entry: &'a SegmentEntry) -> Result<Segment<'a>, CorpusError> {
        Ok(Segment {
            info: &entry.info,
            pages: Pages::open(
                &self.root.join(SEGMENTS),
                &entry.info.file,
                entry.info.length,
                &self.cache,
            )?,
        })
    }

    fn states<'a>(
        &self,
        entry: &SegmentEntry,
        loaded: &'a Loaded,
    ) -> Result<States<'a>, CorpusError> {
        let key = match &entry.trust {
            Trust::Uniform(state) => return Ok(States::Uniform(*state)),
            Trust::Mixed(key) => key,
        };
        if loaded.states.get().is_none() {
            let length = u64::from(entry.info.parts) * 4;
            let bytes = Pages::open(&self.root.join(SEGMENTS), key, length, &self.cache)?
                .read(0..length)?;
            let (codes, _) = bytes.as_chunks::<4>();
            let states = codes
                .iter()
                .map(|code| State::from_code(u32::from_le_bytes(*code)))
                .collect();
            // Another thread may have set the same value.
            let _ = loaded.states.set(states);
        }
        Ok(States::Mixed(
            loaded.states.get().map(Vec::as_slice).unwrap_or_default(),
        ))
    }

    fn block_index<'a>(
        segment: &mut Segment<'_>,
        loaded: &'a Loaded,
    ) -> Result<&'a BlockIndex, CorpusError> {
        if loaded.blocks.get().is_none() {
            let _ = loaded.blocks.set(segment.block_index()?);
        }
        loaded
            .blocks
            .get()
            .ok_or_else(|| CorpusError::damaged("a dictionary cannot be read"))
    }

    /// Run `work` on every segment, several at a time. Results keep the order of
    /// the segments.
    fn for_segments<T: Send>(
        snapshot: &Snapshot,
        work: impl Fn(usize, &SegmentEntry, &Loaded) -> Result<T, CorpusError> + Sync,
    ) -> Result<Vec<T>, CorpusError> {
        let segments = &snapshot.manifest.segments;
        let threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(MAX_THREADS)
            .min(segments.len());
        if threads <= 1 {
            return segments
                .iter()
                .zip(&snapshot.loaded)
                .enumerate()
                .map(|(number, (segment, loaded))| work(number, segment, loaded))
                .collect();
        }
        let next = AtomicUsize::new(0);
        let mut done: Vec<(usize, Result<T, CorpusError>)> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut done = Vec::new();
                        loop {
                            let number = next.fetch_add(1, Ordering::Relaxed);
                            let Some(segment) = segments.get(number) else {
                                return done;
                            };
                            let result = work(number, segment, &snapshot.loaded[number]);
                            let failed = result.is_err();
                            done.push((number, result));
                            if failed {
                                next.store(segments.len(), Ordering::Relaxed);
                                return done;
                            }
                        }
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join())
                .collect::<Result<Vec<_>, _>>()
                .map(|parts| parts.into_iter().flatten().collect())
                .map_err(|_| CorpusError::damaged("a reading thread stopped"))
        })?;
        done.sort_unstable_by_key(|(number, _)| *number);
        done.into_iter().map(|(_, result)| result).collect()
    }
}
