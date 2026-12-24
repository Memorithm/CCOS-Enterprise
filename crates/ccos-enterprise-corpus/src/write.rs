//! Import, review, removal and maintenance.
//!
//! Every change follows the same order: new files are written and made durable,
//! the manifest that names them is replaced, then files that nothing names any
//! more are deleted. Stopping between two steps loses at most the change in
//! progress.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};

use ccos_enterprise_envelope::EnvelopeCipher;
use sha2::{Digest, Sha256};

use crate::container::ContainerWriter;
use crate::manifest::{
    sync_directory, Manifest, Review, SegmentEntry, State, Trust, MANIFEST, MANIFEST_COPY, SEGMENTS,
};
use crate::segment::{Part, SegmentBuilder, SegmentInfo, SourceMeta, MAX_SOURCES};
use crate::text::Outline;
use crate::{Corpus, CorpusError, Loaded, Snapshot, MAX_NAME_BYTES};

const LOCK: &str = "writer.lock";
const PART_BATCH: u32 = 4096;
/// Segments built at the same time. Each needs a few times its text in memory.
const MAX_BUILDERS: usize = 4;
/// Text per segment unless [`Writer::set_segment_bytes`] says otherwise.
const SEGMENT_BYTES: usize = 32 * 1024 * 1024;
const SEGMENT_BYTES_RANGE: std::ops::RangeInclusive<usize> = 64 * 1024..=256 * 1024 * 1024;
/// Neighbouring small segments are merged once there are this many.
const MERGE: usize = 8;
/// Skipped inputs reported one by one.
const MAX_REPORTED: usize = 1000;

/// Something to import.
#[derive(Debug)]
pub struct Input {
    pub name: String,
    pub content: Content,
}

#[derive(Debug)]
pub enum Content {
    File(PathBuf),
    Text(String),
    /// Found but unusable; reported with this reason.
    Refused(String),
}

impl Input {
    pub fn file(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            content: Content::File(path.into()),
        }
    }

    pub fn text(name: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            content: Content::Text(text.into()),
        }
    }

    pub fn refused(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            content: Content::Refused(reason.into()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Accept the imported sources at once, under this review.
    pub review: Option<Review>,
    /// Refuse to store more text than this.
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// New sources, and their text.
    pub added: u64,
    pub added_bytes: u64,
    /// Sources already stored with the same name and content.
    pub unchanged: u64,
    /// Unchanged sources that this import let be served.
    pub reviewed: u64,
    /// Earlier versions that are not served any more.
    pub replaced: u64,
    pub skipped: u64,
    /// Name and reason of the first skipped inputs.
    pub skipped_inputs: Vec<(String, String)>,
}

/// State of a running import, after each commit.
#[derive(Debug, Clone, Copy)]
pub struct Progress<'a> {
    pub report: &'a ImportReport,
    pub generation: u64,
}

/// Which stored sources a change concerns.
#[derive(Debug, Clone, Copy)]
pub enum Selection<'a> {
    All,
    Sources(&'a BTreeSet<u64>),
}

impl Selection<'_> {
    fn contains(&self, source: u64) -> bool {
        match self {
            Self::All => true,
            Self::Sources(sources) => sources.contains(&source),
        }
    }

    fn touches(&self, info: &SegmentInfo) -> bool {
        match self {
            Self::All => true,
            Self::Sources(sources) => sources
                .range(info.first.source..=info.last.source)
                .next()
                .is_some(),
        }
    }
}

/// Outcome of a review or a removal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Change {
    /// Sources concerned.
    pub sources: u64,
    /// Earlier versions that are not served any more.
    pub replaced: u64,
}

/// The only owner that may change a corpus.
pub struct Writer {
    corpus: Corpus,
    current: Arc<Snapshot>,
    /// Live sources by name.
    names: HashMap<[u8; 16], Vec<Known>>,
    segment_bytes: usize,
    _lock: File,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("corpus", &self.corpus)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
struct Known {
    source: u64,
    sha256: [u8; 32],
    verified: bool,
}

impl Writer {
    /// Create an empty corpus in a directory that does not exist yet.
    pub fn create(root: &Path, cipher: &EnvelopeCipher) -> Result<(), CorpusError> {
        private_directory(root)?;
        private_directory(&root.join(SEGMENTS))?;
        let mut manifest = Manifest::empty(cipher.tenant().as_str());
        manifest.generation = 1;
        manifest.publish(root, cipher)
    }

    /// Take the corpus, removing what an interrupted change left behind.
    pub fn open(root: &Path, cipher: Arc<EnvelopeCipher>) -> Result<Self, CorpusError> {
        let path = root.join(LOCK);
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(&path)
            .map_err(|error| CorpusError::io(&path, error))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(CorpusError::Busy),
            Err(TryLockError::Error(error)) => return Err(CorpusError::io(&path, error)),
        }
        let corpus = Corpus::open(root, cipher)?;
        let current = corpus.current();
        let mut writer = Self {
            corpus,
            current,
            names: HashMap::new(),
            segment_bytes: SEGMENT_BYTES,
            _lock: lock,
        };
        if writer.current.from_copy {
            // Every file is still there: the copy lags by one commit at most.
            writer.corpus.verify()?;
            let manifest = writer.current.manifest.clone();
            manifest.publish(root, &writer.corpus.cipher)?;
            writer.current = writer.corpus.refreshed(true)?;
        } else {
            writer.settle()?;
        }
        writer.names = writer.known_sources()?;
        Ok(writer)
    }

    /// Read access to the same corpus.
    pub fn corpus(&self) -> &Corpus {
        &self.corpus
    }

    /// Every file that makes up the corpus now, relative to its root. They stay
    /// as they are while this writer is open and unused.
    pub fn files(&self) -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from(MANIFEST), PathBuf::from(MANIFEST_COPY)];
        paths.extend(
            files(&self.current.manifest)
                .into_iter()
                .map(|name| Path::new(SEGMENTS).join(name)),
        );
        paths
    }

    /// Text per new segment, from 64 KiB to 256 MiB. Building one needs a few
    /// times this much memory, up to four at a time.
    pub fn set_segment_bytes(&mut self, bytes: usize) -> Result<(), CorpusError> {
        if !SEGMENT_BYTES_RANGE.contains(&bytes) {
            return Err(CorpusError::Invalid(
                "segments hold 64 KiB to 256 MiB of text",
            ));
        }
        self.segment_bytes = bytes;
        Ok(())
    }

    fn segments(&self) -> PathBuf {
        self.corpus.root.join(SEGMENTS)
    }

    fn known_sources(&self) -> Result<HashMap<[u8; 16], Vec<Known>>, CorpusError> {
        let mut names: HashMap<_, Vec<Known>> = HashMap::new();
        self.for_each_part(&self.current, Selection::All, |_, state, part| {
            if part.offset == 0 && state != State::Removed {
                names.entry(name_key(&part.name)).or_default().push(Known {
                    source: part.source,
                    sha256: part.sha256,
                    verified: matches!(state, State::Verified(_)),
                });
            }
            Ok(())
        })?;
        Ok(names)
    }

    /// Visit every part of the selected segments in order.
    fn for_each_part(
        &self,
        snapshot: &Snapshot,
        selection: Selection<'_>,
        mut each: impl FnMut((usize, u32), State, &Part) -> Result<(), CorpusError>,
    ) -> Result<(), CorpusError> {
        for (number, entry) in snapshot.manifest.segments.iter().enumerate() {
            if !selection.touches(&entry.info) {
                continue;
            }
            let states = self.corpus.states(entry, &snapshot.loaded[number])?;
            let mut segment = self.corpus.segment(entry)?;
            let mut at = 0;
            while at < entry.info.parts {
                for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                    each((number, at), states.of(at), &part)?;
                    at += 1;
                }
            }
        }
        Ok(())
    }

    /// Take up the commit that the disk holds, which may be newer than the last
    /// one known here when its publication failed half-way, and delete what an
    /// interruption left: files with the names this crate gives that no manifest
    /// names.
    fn settle(&mut self) -> Result<(), CorpusError> {
        self.current = self.corpus.refreshed(true)?;
        if self.current.from_copy {
            // Which commit is the last one is for the next `open` to verify.
            return Ok(());
        }
        let root = &self.corpus.root;
        let cipher = &self.corpus.cipher;
        let manifest = &self.current.manifest;
        let mut named = files(manifest);
        let copy = Manifest::load_copy(root, cipher);
        let same = copy
            .as_ref()
            .is_some_and(|copy| copy.generation == manifest.generation);
        if !same && manifest.publish(root, cipher).is_err() {
            // Without room to publish, the previous commit may be the one that
            // survives a power cut: it keeps its files.
            named.extend(copy.iter().flat_map(files));
        }
        // The manifest may have been renamed and not made durable.
        sync_directory(root)?;
        let directory = self.segments();
        let entries = fs::read_dir(&directory).map_err(|e| CorpusError::io(&directory, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| CorpusError::io(&directory, e))?;
            let name = entry.file_name();
            let ours = name.to_str().is_some_and(|name| {
                name.strip_suffix(".ccs")
                    .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                    && !named.contains(name)
            });
            if ours {
                let path = entry.path();
                fs::remove_file(&path).map_err(|e| CorpusError::io(&path, e))?;
            }
        }
        Ok(())
    }

    /// Make `manifest` the current one, then delete the files it replaces.
    fn commit(&mut self, mut manifest: Manifest) -> Result<(), CorpusError> {
        let directory = self.segments();
        sync_directory(&directory)?;
        manifest.generation = self.current.manifest.generation + 1;
        manifest.publish(&self.corpus.root, &self.corpus.cipher)?;
        let replaced = files(&self.current.manifest);
        self.current = self.corpus.refreshed(true)?;
        for name in replaced.difference(&files(&self.current.manifest)) {
            let path = directory.join(name);
            fs::remove_file(&path).map_err(|e| CorpusError::io(&path, e))?;
        }
        Ok(())
    }

    /// Import sources. Those that are complete are committed as the import goes,
    /// so that an interrupted import resumes by running it again.
    pub fn import(
        &mut self,
        inputs: impl Iterator<Item = Input>,
        options: &ImportOptions,
        mut progress: impl FnMut(Progress<'_>),
    ) -> Result<ImportReport, CorpusError> {
        if options.review.as_ref().is_some_and(|r| !valid_review(r)) {
            return Err(CorpusError::Invalid("a review needs an actor and a reason"));
        }
        let directory = self.segments();
        let builders = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(MAX_BUILDERS);
        let status = self.corpus.status()?;
        let mut import = Import {
            options,
            report: ImportReport::default(),
            review: None,
            stored: status.bytes + status.pending_bytes,
            next_source: self.current.manifest.next_source,
            batch: Vec::new(),
            batch_bytes: 0,
            accepted: BTreeSet::new(),
            incoming: HashMap::new(),
            pending: BTreeMap::new(),
            sent: 0,
            committed: 0,
        };
        let outcome = std::thread::scope(|scope| {
            let (jobs, queue) = sync_channel::<Job>(0);
            let (results, finished) = channel();
            let queue = Arc::new(Mutex::new(queue));
            for _ in 0..builders {
                let (queue, results) = (Arc::clone(&queue), results.clone());
                let directory = &directory;
                scope.spawn(move || build_jobs(directory, &queue, &results));
            }
            drop(results);
            // Without this owner a stopped builder is noticed as a closed queue.
            drop(queue);
            let outcome = self.run_import(inputs, &mut import, &jobs, &finished, &mut progress);
            drop(jobs);
            outcome
        });
        if let Err(error) = outcome {
            // What was not committed is not part of the corpus. Failing to clean
            // up now is harmless: the next writer does it.
            let _ = self.settle();
            self.names = self.known_sources()?;
            return Err(error);
        }
        self.review_unchanged(&mut import)?;
        self.maintain()?;
        Ok(import.report)
    }

    fn run_import(
        &mut self,
        inputs: impl Iterator<Item = Input>,
        import: &mut Import<'_>,
        jobs: &SyncSender<Job>,
        finished: &Receiver<Built>,
        progress: &mut impl FnMut(Progress<'_>),
    ) -> Result<(), CorpusError> {
        for input in inputs {
            if input.name.is_empty()
                || input.name.len() > MAX_NAME_BYTES
                || input.name.chars().any(char::is_control)
            {
                import.skip(input.name, "the name is empty, too long or not printable");
                continue;
            }
            let mut opened = match open_input(input.content, self.segment_bytes) {
                Ok(opened) => opened,
                Err(reason) => {
                    import.skip(input.name, reason);
                    continue;
                }
            };
            let key = name_key(&input.name);
            let known = self.names.get(&key).into_iter().flatten();
            if let Some(same) = known.clone().find(|k| k.sha256 == opened.sha256) {
                import.report.unchanged += 1;
                if !same.verified {
                    import.accepted.insert(same.source);
                }
                continue;
            }
            if import
                .incoming
                .get(&key)
                .is_some_and(|last| last.1 == opened.sha256)
            {
                import.report.unchanged += 1;
                continue;
            }
            if let Some(max) = import.options.max_bytes {
                if import.stored + opened.total > max {
                    return Err(CorpusError::Invalid(
                        "the storage limit of this installation is reached",
                    ));
                }
            }
            import.stored += opened.total;
            let meta = SourceMeta {
                source: import.next_source,
                name: input.name,
                sha256: opened.sha256,
                total: opened.total,
            };
            import.next_source += 1;
            import.incoming.insert(key, (meta.source, meta.sha256));
            if opened.total <= self.segment_bytes as u64 {
                let text = match opened.whole() {
                    Ok(text) => text,
                    Err(reason) => {
                        import.incoming.remove(&key);
                        import.skip(meta.name, reason);
                        continue;
                    }
                };
                if import.batch_bytes + text.len() > self.segment_bytes
                    || import.batch.len() == MAX_SOURCES
                {
                    self.send_batch(import, jobs, finished, progress)?;
                }
                import.batch_bytes += text.len();
                import.batch.push(Piece {
                    meta,
                    offset: 0,
                    text,
                    outline: Outline::default(),
                });
                continue;
            }
            // A long source has segments of its own, committed all together.
            self.send_batch(import, jobs, finished, progress)?;
            let mut offset = 0;
            let mut outline = Outline::default();
            while let Some(text) = opened.next_part(self.segment_bytes)? {
                let after = {
                    let mut after = outline.clone();
                    after.leave(&text);
                    after
                };
                let length = text.len() as u64;
                let piece = Piece {
                    meta: meta.clone(),
                    offset,
                    text,
                    outline: std::mem::replace(&mut outline, after),
                };
                offset += length;
                let job = Job {
                    number: import.sent,
                    pieces: vec![piece],
                    closes: offset == meta.total,
                };
                self.send(import, job, jobs, finished, progress)?;
            }
        }
        self.send_batch(import, jobs, finished, progress)?;
        while import.committed < import.sent {
            let built = finished
                .recv()
                .map_err(|_| CorpusError::damaged("an indexing thread stopped"))?;
            self.receive(import, built, progress)?;
        }
        Ok(())
    }

    fn send_batch(
        &mut self,
        import: &mut Import<'_>,
        jobs: &SyncSender<Job>,
        finished: &Receiver<Built>,
        progress: &mut impl FnMut(Progress<'_>),
    ) -> Result<(), CorpusError> {
        if import.batch.is_empty() {
            return Ok(());
        }
        import.batch_bytes = 0;
        let job = Job {
            number: import.sent,
            pieces: std::mem::take(&mut import.batch),
            closes: true,
        };
        self.send(import, job, jobs, finished, progress)
    }

    fn send(
        &mut self,
        import: &mut Import<'_>,
        job: Job,
        jobs: &SyncSender<Job>,
        finished: &Receiver<Built>,
        progress: &mut impl FnMut(Progress<'_>),
    ) -> Result<(), CorpusError> {
        jobs.send(job)
            .map_err(|_| CorpusError::damaged("an indexing thread stopped"))?;
        import.sent += 1;
        while let Ok(built) = finished.try_recv() {
            self.receive(import, built, progress)?;
        }
        Ok(())
    }

    /// Commit finished segments in order, up to the last complete source.
    fn receive(
        &mut self,
        import: &mut Import<'_>,
        built: Built,
        progress: &mut impl FnMut(Progress<'_>),
    ) -> Result<(), CorpusError> {
        let (number, built) = (built.number, built.segment?);
        import.pending.insert(number, built);
        let mut end = import.committed;
        let mut closed = end;
        while let Some(segment) = import.pending.get(&end) {
            end += 1;
            if segment.closes {
                closed = end;
            }
        }
        if closed == import.committed {
            return Ok(());
        }
        let mut manifest = self.current.manifest.clone();
        let state = import.state(&mut manifest)?;
        let mut replaced = BTreeSet::new();
        let mut added = Vec::new();
        for number in import.committed..closed {
            let segment = import
                .pending
                .remove(&number)
                .ok_or_else(|| CorpusError::damaged("a segment was not built"))?;
            manifest.next_source = manifest.next_source.max(segment.info.last.source + 1);
            for source in segment.sources {
                let older = self.names.entry(source.key).or_default();
                // A served version stays until its successor is reviewed.
                older.retain(|known| {
                    let obsolete = import.options.review.is_some() || !known.verified;
                    if obsolete {
                        replaced.insert(known.source);
                    }
                    !obsolete
                });
                older.push(Known {
                    source: source.source,
                    sha256: source.sha256,
                    verified: import.options.review.is_some(),
                });
                import.report.added += 1;
                import.report.added_bytes += source.bytes;
            }
            added.push(SegmentEntry {
                info: segment.info,
                trust: Trust::Uniform(state),
            });
        }
        manifest.segments.extend(added);
        import.report.replaced += replaced.len() as u64;
        self.set_states(&mut manifest, Selection::Sources(&replaced), |_| {
            State::Removed
        })?;
        self.commit(manifest)?;
        import.committed = closed;
        progress(Progress {
            report: &import.report,
            generation: self.current.manifest.generation,
        });
        Ok(())
    }

    fn review_unchanged(&mut self, import: &mut Import<'_>) -> Result<(), CorpusError> {
        if import.options.review.is_none() || import.accepted.is_empty() {
            return Ok(());
        }
        let mut manifest = self.current.manifest.clone();
        let state = import.state(&mut manifest)?;
        let accepted = std::mem::take(&mut import.accepted);
        let change = self.accept(manifest, Selection::Sources(&accepted), state)?;
        import.report.reviewed += change.sources;
        import.report.replaced += change.replaced;
        Ok(())
    }

    /// Let the selected pending sources be served, in place of earlier versions.
    pub fn review(
        &mut self,
        selection: Selection<'_>,
        review: Review,
    ) -> Result<Change, CorpusError> {
        if !valid_review(&review) {
            return Err(CorpusError::Invalid("a review needs an actor and a reason"));
        }
        let mut manifest = self.current.manifest.clone();
        let state = add_review(&mut manifest, review)?;
        let change = self.accept(manifest, selection, state)?;
        self.maintain()?;
        Ok(change)
    }

    fn accept(
        &mut self,
        mut manifest: Manifest,
        selection: Selection<'_>,
        state: State,
    ) -> Result<Change, CorpusError> {
        let mut accepted = BTreeSet::new();
        let mut replaced = BTreeSet::new();
        for versions in self.names.values() {
            // The newest selected version wins over every older one.
            let newest = versions
                .iter()
                .filter(|known| !known.verified && selection.contains(known.source))
                .map(|known| known.source)
                .max();
            if let Some(newest) = newest {
                accepted.insert(newest);
                let older = versions.iter().map(|known| known.source);
                replaced.extend(older.filter(|source| *source < newest));
            }
        }
        if accepted.is_empty() {
            return Ok(Change::default());
        }
        self.set_states(&mut manifest, Selection::Sources(&accepted), |_| state)?;
        self.set_states(&mut manifest, Selection::Sources(&replaced), |_| {
            State::Removed
        })?;
        self.commit(manifest)?;
        for versions in self.names.values_mut() {
            versions.retain(|known| !replaced.contains(&known.source));
            for known in versions {
                known.verified |= accepted.contains(&known.source);
            }
        }
        Ok(Change {
            sources: accepted.len() as u64,
            replaced: replaced.len() as u64,
        })
    }

    /// Erase sources: their text and index entries leave the corpus files.
    pub fn purge(&mut self, sources: &BTreeSet<u64>) -> Result<Change, CorpusError> {
        let mut found = BTreeSet::new();
        for versions in self.names.values_mut() {
            versions.retain(|known| {
                let purged = sources.contains(&known.source);
                if purged {
                    found.insert(known.source);
                }
                !purged
            });
        }
        if found.is_empty() {
            return Ok(Change::default());
        }
        let selection = Selection::Sources(&found);
        let mut manifest = self.current.manifest.clone();
        self.set_states(&mut manifest, selection, |_| State::Removed)?;
        // One commit for all: the sources disappear and are erased together.
        let mut segments = Vec::with_capacity(manifest.segments.len());
        for entry in std::mem::take(&mut manifest.segments) {
            if selection.touches(&entry.info) {
                segments.extend(self.rewrite(std::slice::from_ref(&entry))?);
            } else {
                segments.push(entry);
            }
        }
        manifest.segments = segments;
        self.commit(manifest)?;
        self.maintain()?;
        Ok(Change {
            sources: found.len() as u64,
            replaced: 0,
        })
    }

    /// Seal the manifest, which holds every other key, with the active key.
    /// Returns whether another key was in use.
    pub fn rewrap(&mut self) -> Result<bool, CorpusError> {
        if Manifest::uses_active_key(&self.corpus.root, &self.corpus.cipher)? {
            return Ok(false);
        }
        self.commit(self.current.manifest.clone())?;
        Ok(true)
    }

    /// Give the selected sources the state that `next` computes from theirs.
    /// Segments without any live part are left out of the manifest.
    fn set_states(
        &self,
        manifest: &mut Manifest,
        selection: Selection<'_>,
        next: impl Fn(State) -> State,
    ) -> Result<(), CorpusError> {
        let mut segments = Vec::with_capacity(manifest.segments.len());
        for mut entry in std::mem::take(&mut manifest.segments) {
            if !selection.touches(&entry.info) {
                segments.push(entry);
                continue;
            }
            let loaded = Loaded::default();
            let current = self.corpus.states(&entry, &loaded)?;
            let mut segment = self.corpus.segment(&entry)?;
            let mut states = Vec::with_capacity(entry.info.parts as usize);
            let mut changed = false;
            while (states.len() as u32) < entry.info.parts {
                let at = states.len() as u32;
                for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                    let before = current.of(states.len() as u32);
                    let after = if selection.contains(part.source) {
                        next(before)
                    } else {
                        before
                    };
                    changed |= before != after;
                    states.push(after);
                }
            }
            if changed {
                entry.trust = self.store_states(&states)?;
            }
            if !matches!(entry.trust, Trust::Uniform(State::Removed)) {
                segments.push(entry);
            }
        }
        manifest.segments = segments;
        Ok(())
    }

    fn store_states(&self, states: &[State]) -> Result<Trust, CorpusError> {
        if let Some(first) = states.first() {
            if states.iter().all(|state| state == first) {
                return Ok(Trust::Uniform(*first));
            }
        }
        let mut file = ContainerWriter::create(&self.segments())?;
        for state in states {
            file.write(&state.code().to_le_bytes())?;
        }
        Ok(Trust::Mixed(file.finish()?.0))
    }

    /// Erase obsolete text and merge small segments.
    fn maintain(&mut self) -> Result<(), CorpusError> {
        loop {
            let live = self.live_text()?;
            let Some(group) = next_group(&live, self.segment_bytes as u64) else {
                return Ok(());
            };
            let mut manifest = self.current.manifest.clone();
            let rewritten = self.rewrite(&manifest.segments[group.clone()])?;
            manifest.segments.splice(group, rewritten);
            self.commit(manifest)?;
        }
    }

    /// Text still in use and text to erase, for each segment.
    fn live_text(&self) -> Result<Vec<(u64, u64)>, CorpusError> {
        let segments = &self.current.manifest.segments;
        let mut live: Vec<(u64, u64)> = segments
            .iter()
            .map(|entry| (entry.info.text.length, 0))
            .collect();
        for (number, entry) in segments.iter().enumerate() {
            if matches!(entry.trust, Trust::Uniform(_)) {
                continue;
            }
            let states = self.corpus.states(entry, &self.current.loaded[number])?;
            let mut segment = self.corpus.segment(entry)?;
            let mut at = 0;
            while at < entry.info.parts {
                for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                    if states.of(at) == State::Removed {
                        live[number].0 -= part.text.len() as u64;
                        live[number].1 += part.text.len() as u64;
                    }
                    at += 1;
                }
            }
        }
        Ok(live)
    }

    /// Build new segments with what is still in use in consecutive old ones.
    fn rewrite(&self, group: &[SegmentEntry]) -> Result<Vec<SegmentEntry>, CorpusError> {
        let directory = self.segments();
        let mut rewritten = Vec::new();
        let mut open: Option<(SegmentBuilder, Vec<State>)> = None;
        for entry in group {
            let loaded = Loaded::default();
            let states = self.corpus.states(entry, &loaded)?;
            let mut segment = self.corpus.segment(entry)?;
            let mut at = 0;
            while at < entry.info.parts {
                for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                    let state = states.of(at);
                    at += 1;
                    if state == State::Removed {
                        continue;
                    }
                    if open.as_ref().is_some_and(|(builder, _)| {
                        !builder.accepts(part.text.len(), self.segment_bytes)
                    }) {
                        rewritten.extend(self.close(open.take())?);
                    }
                    let (builder, kept) = match &mut open {
                        Some(open) => open,
                        none => none.insert((SegmentBuilder::create(&directory)?, Vec::new())),
                    };
                    let text = segment.text(part.text.clone())?;
                    let meta = SourceMeta {
                        source: part.source,
                        name: part.name,
                        sha256: part.sha256,
                        total: part.total,
                    };
                    builder.add(&meta, part.offset, &text, part.outline)?;
                    kept.push(state);
                }
            }
        }
        rewritten.extend(self.close(open.take())?);
        Ok(rewritten)
    }

    fn close(
        &self,
        open: Option<(SegmentBuilder, Vec<State>)>,
    ) -> Result<Option<SegmentEntry>, CorpusError> {
        let Some((builder, states)) = open else {
            return Ok(None);
        };
        Ok(Some(SegmentEntry {
            info: builder.finish()?,
            trust: self.store_states(&states)?,
        }))
    }
}

fn files(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .segments
        .iter()
        .flat_map(SegmentEntry::files)
        .collect()
}

/// Consecutive segments to rewrite now, from their live and obsolete text.
fn next_group(live: &[(u64, u64)], limit: u64) -> Option<std::ops::Range<usize>> {
    let small = |(text, _): &(u64, u64)| *text < limit / 2;
    let mut start = 0;
    while start < live.len() {
        let mut text = 0;
        let end = live[start..]
            .iter()
            .position(|segment| {
                text += segment.0;
                !small(segment) || text > limit
            })
            .map_or(live.len(), |length| start + length);
        if end - start >= MERGE {
            return Some(start..end);
        }
        start = end.max(start + 1);
    }
    let wasteful = |(text, obsolete): &(u64, u64)| *obsolete * 4 > *text;
    live.iter().position(wasteful).map(|at| at..at + 1)
}

/// One source, or a part of it, to index.
struct Piece {
    meta: SourceMeta,
    offset: u64,
    text: String,
    outline: Outline,
}

struct Job {
    number: u64,
    pieces: Vec<Piece>,
    /// The last source of the job ends in it.
    closes: bool,
}

struct Built {
    number: u64,
    segment: Result<BuiltSegment, CorpusError>,
}

struct BuiltSegment {
    info: SegmentInfo,
    closes: bool,
    sources: Vec<NewSource>,
}

struct NewSource {
    key: [u8; 16],
    source: u64,
    sha256: [u8; 32],
    bytes: u64,
}

fn build_jobs(
    directory: &Path,
    queue: &Mutex<Receiver<Job>>,
    results: &std::sync::mpsc::Sender<Built>,
) {
    loop {
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = job else {
            return;
        };
        let number = job.number;
        let segment = build(directory, job);
        if results.send(Built { number, segment }).is_err() {
            return;
        }
    }
}

fn build(directory: &Path, job: Job) -> Result<BuiltSegment, CorpusError> {
    let mut builder = SegmentBuilder::create(directory)?;
    let mut sources = Vec::new();
    for piece in job.pieces {
        builder.add(&piece.meta, piece.offset, &piece.text, piece.outline)?;
        if piece.offset == 0 {
            sources.push(NewSource {
                key: name_key(&piece.meta.name),
                source: piece.meta.source,
                sha256: piece.meta.sha256,
                bytes: piece.meta.total,
            });
        }
    }
    Ok(BuiltSegment {
        info: builder.finish()?,
        closes: job.closes,
        sources,
    })
}

/// Everything one import remembers.
struct Import<'a> {
    options: &'a ImportOptions,
    report: ImportReport,
    /// Number of the review, once it is in the manifest.
    review: Option<State>,
    stored: u64,
    next_source: u64,
    batch: Vec<Piece>,
    batch_bytes: usize,
    /// Pending sources that this import found again.
    accepted: BTreeSet<u64>,
    /// Last version of each name in this import.
    incoming: HashMap<[u8; 16], (u64, [u8; 32])>,
    pending: BTreeMap<u64, BuiltSegment>,
    sent: u64,
    committed: u64,
}

impl Import<'_> {
    fn skip(&mut self, name: String, reason: impl Into<String>) {
        self.report.skipped += 1;
        if self.report.skipped_inputs.len() < MAX_REPORTED {
            self.report.skipped_inputs.push((name, reason.into()));
        }
    }

    fn state(&mut self, manifest: &mut Manifest) -> Result<State, CorpusError> {
        let Some(review) = &self.options.review else {
            return Ok(State::Pending);
        };
        if let Some(state) = self.review {
            return Ok(state);
        }
        let state = add_review(manifest, review.clone())?;
        self.review = Some(state);
        Ok(state)
    }
}

fn add_review(manifest: &mut Manifest, review: Review) -> Result<State, CorpusError> {
    let number = u32::try_from(manifest.reviews.len())
        .ok()
        .filter(|number| *number < u32::MAX - 2)
        .ok_or(CorpusError::Invalid("too many reviews"))?;
    manifest.reviews.push(review);
    Ok(State::Verified(number))
}

fn valid_review(review: &Review) -> bool {
    [&review.actor, &review.reason]
        .into_iter()
        .all(|text| !text.trim().is_empty() && text.len() <= 1000)
}

fn name_key(name: &str) -> [u8; 16] {
    let digest = Sha256::digest(name.as_bytes());
    let mut key = [0; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

fn private_directory(path: &Path) -> Result<(), CorpusError> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(|error| CorpusError::io(path, error))
}

/// An input whose content was read once, to identify it.
struct Opened {
    sha256: [u8; 32],
    total: u64,
    rest: Rest,
}

enum Rest {
    /// In memory, given out from this offset on.
    Text(String, usize),
    /// A long file, read again in parts.
    File {
        path: PathBuf,
        file: File,
        hasher: Sha256,
        left: u64,
        carried: Vec<u8>,
    },
}

const NOT_TEXT: &str = "not a text file";
const EMPTY: &str = "empty";

fn open_input(content: Content, short: usize) -> Result<Opened, String> {
    let path = match content {
        Content::Refused(reason) => return Err(reason),
        Content::Text(text) => return whole_text(text.as_bytes().to_vec()),
        Content::File(path) => path,
    };
    let failed = |error: std::io::Error| match error.kind() {
        ErrorKind::PermissionDenied => "not readable by this user".to_owned(),
        _ => error.to_string(),
    };
    let mut file = File::open(&path).map_err(failed)?;
    if !file.metadata().map_err(failed)?.is_file() {
        return Err("not a regular file".into());
    }
    let mut start = Vec::new();
    let mut reader = (&mut file).take(short as u64 + 1);
    reader.read_to_end(&mut start).map_err(failed)?;
    if start.len() <= short {
        return whole_text(start);
    }
    // Too long to keep: identify it now, read it again while indexing.
    let mut hasher = Sha256::new();
    let mut total = 0;
    let mut check = Utf8Check::default();
    let mut block = start;
    while !block.is_empty() {
        hasher.update(&block);
        total += block.len() as u64;
        check.push(&block)?;
        block.clear();
        (&mut file)
            .take(4 * 1024 * 1024)
            .read_to_end(&mut block)
            .map_err(failed)?;
    }
    check.finish()?;
    Ok(Opened {
        sha256: hasher.finalize().into(),
        total,
        rest: Rest::File {
            file: File::open(&path).map_err(failed)?,
            path,
            hasher: Sha256::new(),
            left: total,
            carried: Vec::new(),
        },
    })
}

fn whole_text(bytes: Vec<u8>) -> Result<Opened, String> {
    let sha256 = Sha256::digest(&bytes).into();
    let text = decode_text(bytes).ok_or(NOT_TEXT)?;
    if text.trim().is_empty() {
        return Err(EMPTY.into());
    }
    Ok(Opened {
        sha256,
        total: text.len() as u64,
        rest: Rest::Text(text, 0),
    })
}

/// UTF-8, or the encodings that older Windows software writes.
fn decode_text(bytes: Vec<u8>) -> Option<String> {
    let bytes = match String::from_utf8(bytes) {
        Ok(text) => return (!text.contains('\0')).then_some(text),
        Err(error) => error.into_bytes(),
    };
    let wide = |parse: fn([u8; 2]) -> u16| {
        let (pairs, odd) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| parse(*pair)).collect();
        String::from_utf16(&units)
            .ok()
            .filter(|text| odd.is_empty() && !text.contains('\0'))
    };
    match bytes.get(..2) {
        Some([0xFF, 0xFE]) => return wide(u16::from_le_bytes),
        Some([0xFE, 0xFF]) => return wide(u16::from_be_bytes),
        _ => {}
    }
    bytes.into_iter().map(windows_1252).collect()
}

fn windows_1252(byte: u8) -> Option<char> {
    const HIGH: [char; 32] = [
        '€', '\0', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\0', 'Ž', '\0', '\0',
        '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\0', 'ž', 'Ÿ',
    ];
    match byte {
        b'\t' | b'\n' | b'\r' | 0x0C | 0x20..=0x7E | 0xA0..=0xFF => Some(char::from(byte)),
        0x80..=0x9F => Some(HIGH[usize::from(byte - 0x80)]).filter(|c| *c != '\0'),
        _ => None,
    }
}

/// Checks that a stream is UTF-8 text.
#[derive(Default)]
struct Utf8Check(Vec<u8>);

impl Utf8Check {
    fn push(&mut self, block: &[u8]) -> Result<(), String> {
        if block.contains(&0) {
            return Err(NOT_TEXT.into());
        }
        self.0.extend_from_slice(block);
        match std::str::from_utf8(&self.0) {
            Ok(_) => self.0.clear(),
            Err(error) if error.error_len().is_none() => {
                self.0.drain(..error.valid_up_to());
            }
            Err(_) => return Err("a file this long must be UTF-8 text".into()),
        }
        Ok(())
    }

    fn finish(self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(NOT_TEXT.into())
        }
    }
}

const CHANGED: &str = "the file changed while it was read";

/// Where to cut `piece`, the start of a text of `total` bytes: after a line if
/// one ends in its second half, else between two characters.
fn good_cut(piece: &[u8], total: usize) -> usize {
    if piece.len() == total {
        return total;
    }
    let half = piece.len() / 2;
    if let Some(at) = memchr::memrchr(b'\n', &piece[half..]) {
        return half + at + 1;
    }
    match std::str::from_utf8(piece) {
        Ok(_) => piece.len(),
        Err(error) => error.valid_up_to(),
    }
}

impl Opened {
    fn whole(self) -> Result<String, String> {
        match self.rest {
            Rest::Text(text, _) => Ok(text),
            Rest::File { .. } => Err("too long".into()),
        }
    }

    /// The next part of a long file, at most `limit` bytes, cut at a line if
    /// possible.
    fn next_part(&mut self, limit: usize) -> Result<Option<String>, CorpusError> {
        let (path, file, hasher, left, carried) = match &mut self.rest {
            Rest::Text(text, at) => {
                let rest = &text.as_bytes()[*at..];
                let part = &rest[..good_cut(&rest[..rest.len().min(limit)], rest.len())];
                *at += part.len();
                let part = String::from_utf8_lossy(part).into_owned();
                return Ok(Some(part).filter(|part| !part.is_empty()));
            }
            Rest::File {
                path,
                file,
                hasher,
                left,
                carried,
            } => (path, file, hasher, left, carried),
        };
        let changed = || CorpusError::io(path, std::io::Error::other(CHANGED));
        let mut part = std::mem::take(carried);
        let wanted = (limit - part.len()) as u64;
        let kept = part.len();
        file.take(wanted)
            .read_to_end(&mut part)
            .map_err(|error| CorpusError::io(path, error))?;
        hasher.update(&part[kept..]);
        *left = left
            .checked_sub((part.len() - kept) as u64)
            .ok_or_else(changed)?;
        if *left == 0 {
            if part.is_empty() {
                return Ok(None);
            }
            if hasher.clone().finalize()[..] != self.sha256 {
                return Err(changed());
            }
        } else if part.len() < limit {
            return Err(changed());
        } else {
            let cut = good_cut(&part, usize::MAX);
            *carried = part.split_off(cut);
        }
        String::from_utf8(part).map(Some).map_err(|_| changed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_encodings_are_read_and_binary_files_are_not() {
        let read = |bytes: &[u8]| decode_text(bytes.to_vec());
        assert_eq!(read("déjà".as_bytes()).unwrap(), "déjà");
        assert_eq!(read(b"d\xe9j\xe0 \x80 \x93x\x94").unwrap(), "déjà € “x”");
        assert_eq!(read(b"\xff\xfeh\0i\0").unwrap(), "hi");
        assert_eq!(read(b"\xfe\xff\0h\0i").unwrap(), "hi");
        assert_eq!(read(b"\x7fELF\x02\x01\xff"), None);
        assert_eq!(read(b"a\0b"), None);
        assert_eq!(read(b"\xff\xfeh\0i"), None);
    }

    #[test]
    fn small_and_wasteful_segments_are_rewritten() {
        const LARGE: u64 = 1 << 20;
        let next_group = |live: &[(u64, u64)]| next_group(live, LARGE);
        assert_eq!(next_group(&[]), None);
        assert_eq!(next_group(&[(LARGE, 0); 20]), None);
        assert_eq!(next_group(&[(10, 0); MERGE - 1]), None);
        assert_eq!(next_group(&[(10, 0); MERGE]), Some(0..MERGE));
        let mut mixed = vec![(LARGE, 0), (LARGE, LARGE / 5)];
        mixed.extend([(1000, 0); MERGE + 2]);
        assert_eq!(next_group(&mixed), Some(2..mixed.len()));
        mixed.truncate(4);
        assert_eq!(next_group(&mixed), None);
        mixed[1].1 = LARGE / 3;
        assert_eq!(next_group(&mixed), Some(1..2));
        // A group never exceeds what one segment holds by more than a segment.
        assert_eq!(next_group(&[(LARGE / 3, 0); 30]), None);
    }
}
