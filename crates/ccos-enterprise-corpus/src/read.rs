//! Reading by position, complete sweep, exact occurrences and listings.

use std::ops::Range;

use memchr::memmem;

use crate::manifest::{Review, State, Trust};
use crate::segment::{Part, Position, Segment};
use crate::{Corpus, CorpusError, Snapshot};

/// Source records decrypted together.
const PART_BATCH: u32 = 512;
/// Text decrypted together by a scan.
const SCAN_BYTES: u32 = 1024 * 1024;
pub(crate) const MAX_NEEDLE_BYTES: usize = 1024;

/// A position in the corpus: a source, then a byte offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor {
    pub source: u64,
    pub offset: u64,
}

/// Consecutive text of one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    pub source: u64,
    pub name: String,
    /// Where the text starts in the source.
    pub offset: u64,
    pub text: String,
    /// Length of the whole source.
    pub total: u64,
}

impl Excerpt {
    pub fn end(&self) -> u64 {
        self.offset + self.text.len() as u64
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FindRequest<'a> {
    /// Text to look for. A space in it matches any run of white space.
    pub text: &'a str,
    pub ignore_case: bool,
    /// Occurrences to return. All of them are counted.
    pub limit: usize,
    /// Bytes of text to return on each side of an occurrence.
    pub context: usize,
    /// Return occurrences that start at or after this position.
    pub from: Option<Cursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    pub source: u64,
    pub name: String,
    /// Where the occurrence starts in the source.
    pub offset: u64,
    /// The occurrence and what surrounds it.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindPage {
    /// Occurrences in the whole corpus, whatever the limit.
    pub total: u64,
    /// Sources that hold at least one.
    pub sources: u64,
    pub occurrences: Vec<Occurrence>,
    /// Where to continue when more remain.
    pub next: Option<Cursor>,
}

/// One stored source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub source: u64,
    pub name: String,
    pub bytes: u64,
    pub sha256: [u8; 32],
    /// The review that let it be served; `None` while it waits for one.
    pub review: Option<Review>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePage {
    pub sources: Vec<SourceInfo>,
    pub next: Option<u64>,
}

/// Size and state of the corpus.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    /// Number of the last commit.
    pub generation: u64,
    /// Sources that are served, and their text.
    pub sources: u64,
    pub bytes: u64,
    /// Sources that wait for a review, and their text.
    pub pending_sources: u64,
    pub pending_bytes: u64,
    /// Text no longer served that a later rewrite erases.
    pub obsolete_bytes: u64,
    pub segments: usize,
    pub passages: u64,
    /// Size of the segment files.
    pub stored_bytes: u64,
    /// The manifest was unreadable and its copy is in use.
    pub from_copy: bool,
}

impl Corpus {
    /// Read up to `max_bytes` of a served source. The excerpt may be shorter:
    /// continue at [`Excerpt::end`]. `None` when no such source is served.
    pub fn read(&self, from: Cursor, max_bytes: usize) -> Result<Option<Excerpt>, CorpusError> {
        self.read_state(from, max_bytes, false)
    }

    /// Like [`Corpus::read`], including sources that wait for a review.
    pub fn read_for_review(
        &self,
        from: Cursor,
        max_bytes: usize,
    ) -> Result<Option<Excerpt>, CorpusError> {
        self.read_state(from, max_bytes, true)
    }

    fn read_state(
        &self,
        from: Cursor,
        max_bytes: usize,
        pending: bool,
    ) -> Result<Option<Excerpt>, CorpusError> {
        let position = Position {
            source: from.source,
            offset: from.offset,
        };
        self.answer(|snapshot| {
            let segments = &snapshot.manifest.segments;
            let after = segments.partition_point(|segment| segment.info.first <= position);
            let Some(number) = after.checked_sub(1) else {
                return Ok(None);
            };
            let entry = &segments[number];
            let mut segment = self.segment(entry)?;
            let Some(at) = segment.part_at(position)? else {
                return Ok(None);
            };
            let state = self.states(entry, &snapshot.loaded[number])?.of(at);
            let part = one(segment.parts(at, 1)?)?;
            if part.source != from.source || !served(state, pending) {
                return Ok(None);
            }
            if from.offset >= part.total {
                return Err(CorpusError::Invalid("the offset is past the end"));
            }
            excerpt(&mut segment, &part, from.offset, max_bytes).map(Some)
        })
    }

    /// Read every served source in order, `max_bytes` at a time. Following the
    /// returned cursor until it is `None` reads the whole corpus exactly once.
    pub fn sweep(
        &self,
        from: Option<Cursor>,
        max_bytes: usize,
    ) -> Result<(Vec<Excerpt>, Option<Cursor>), CorpusError> {
        let from = from.map_or(
            Position {
                source: 0,
                offset: 0,
            },
            |cursor| Position {
                source: cursor.source,
                offset: cursor.offset,
            },
        );
        self.answer(|snapshot| {
            let mut left = max_bytes;
            let mut excerpts: Vec<Excerpt> = Vec::new();
            let segments = &snapshot.manifest.segments;
            let first = segments
                .partition_point(|segment| segment.info.first <= from)
                .saturating_sub(1);
            for (entry, loaded) in segments.iter().zip(&snapshot.loaded).skip(first) {
                if matches!(entry.trust, Trust::Uniform(state) if !served(state, false)) {
                    continue;
                }
                let states = self.states(entry, loaded)?;
                let mut segment = self.segment(entry)?;
                let mut at = segment.part_at(from)?.unwrap_or(0);
                while at < entry.info.parts {
                    let batch = segment.parts(at, PART_BATCH.min(entry.info.parts - at))?;
                    for part in &batch {
                        let state = states.of(at);
                        at += 1;
                        let mut offset = part.offset;
                        if part.source == from.source {
                            offset = offset.max(from.offset);
                        }
                        if part.source < from.source
                            || !served(state, false)
                            || offset >= part_end(part)
                        {
                            continue;
                        }
                        let cursor = Cursor {
                            source: part.source,
                            offset,
                        };
                        if left == 0 {
                            return Ok((excerpts, Some(cursor)));
                        }
                        let read = excerpt(&mut segment, part, offset, left)?;
                        if read.text.is_empty() {
                            // Less room than one character needs.
                            return Ok((excerpts, Some(cursor)));
                        }
                        left -= read.text.len();
                        let end = read.end();
                        match excerpts.last_mut() {
                            Some(last) if last.source == read.source && last.end() == offset => {
                                last.text.push_str(&read.text);
                            }
                            _ => excerpts.push(read),
                        }
                        if end < part_end(part) {
                            return Ok((
                                excerpts,
                                Some(Cursor {
                                    source: part.source,
                                    offset: end,
                                }),
                            ));
                        }
                    }
                }
            }
            Ok((excerpts, None))
        })
    }

    /// Find every occurrence of a text in the served sources.
    pub fn find(&self, request: FindRequest<'_>) -> Result<FindPage, CorpusError> {
        let matcher = Matcher::new(request.text, request.ignore_case)?;
        let from = request.from.unwrap_or(Cursor {
            source: 0,
            offset: 0,
        });
        self.answer(|snapshot| {
            let start = Cursor {
                source: 0,
                offset: 0,
            };
            let mut found = Self::for_segments(snapshot, |number, _, _| {
                self.find_in_segment(snapshot, number, &matcher, start, from, request.limit)
            })?;
            // Each segment was searched on its own. An occurrence that ends in
            // a later one rules out those that overlap it there.
            let mut clear = start;
            for (number, found) in found.iter_mut().enumerate() {
                if found.earliest.is_some_and(|earliest| earliest < clear) {
                    *found = self.find_in_segment(
                        snapshot,
                        number,
                        &matcher,
                        clear,
                        from,
                        request.limit,
                    )?;
                }
                clear = clear.max(found.clear.unwrap_or(start));
            }
            let mut page = FindPage {
                total: 0,
                sources: 0,
                occurrences: Vec::new(),
                next: None,
            };
            let mut previous = None;
            for (number, found) in found.into_iter().enumerate() {
                page.total += found.total;
                // A source that continues in the next segment counts once.
                let first = found.earliest.map(|earliest| earliest.source);
                let repeated = first.is_some() && first == previous;
                page.sources += found.sources - u64::from(repeated);
                previous = found.last.or(previous);
                let mut segment = None;
                for place in found.places {
                    if page.occurrences.len() == request.limit {
                        page.next.get_or_insert(place.at);
                        break;
                    }
                    let segment = match &mut segment {
                        Some(open) => open,
                        closed => closed.insert(self.segment(&snapshot.manifest.segments[number])?),
                    };
                    page.occurrences.push(Occurrence {
                        source: place.at.source,
                        offset: place.at.offset,
                        text: self.surroundings(
                            snapshot,
                            number,
                            segment,
                            &place,
                            request.context,
                        )?,
                        name: place.part.name,
                    });
                }
            }
            Ok(page)
        })
    }

    /// Find the occurrences that start in one segment, at `clear` or after.
    /// Those at or after `from` are kept, up to one more than `limit`.
    fn find_in_segment(
        &self,
        snapshot: &Snapshot,
        number: usize,
        matcher: &Matcher<'_>,
        clear: Cursor,
        from: Cursor,
        limit: usize,
    ) -> Result<Found, CorpusError> {
        let entry = &snapshot.manifest.segments[number];
        let mut found = Found::default();
        if matches!(entry.trust, Trust::Uniform(state) if !served(state, false)) {
            return Ok(found);
        }
        let states = self.states(entry, &snapshot.loaded[number])?;
        let mut segment = self.segment(entry)?;
        let mut window = Window::default();
        let mut clear = clear;
        let mut at = 0;
        while at < entry.info.parts {
            let batch = segment.parts(at, PART_BATCH.min(entry.info.parts - at))?;
            for part in &batch {
                let state = states.of(at);
                at += 1;
                if !served(state, false) {
                    continue;
                }
                let skipped = if clear.source == part.source {
                    clear.offset.saturating_sub(part.offset)
                } else {
                    0
                };
                if skipped >= part.text.len() as u64 {
                    continue;
                }
                let following = self.following(snapshot, number, at, part, Matcher::LONGEST)?;
                let before = found.total;
                let end = find_in_part(
                    &mut segment,
                    &mut window,
                    part,
                    skipped as u32,
                    &following,
                    matcher,
                    |offset, length| {
                        found.total += 1;
                        let here = Cursor {
                            source: part.source,
                            offset: part.offset + u64::from(offset - part.text.start),
                        };
                        found.earliest.get_or_insert(here);
                        // One more than the limit tells where to continue.
                        if here >= from && found.places.len() <= limit {
                            found.places.push(Place {
                                at: here,
                                part: part.clone(),
                                next_part: at,
                                offset,
                                length,
                            });
                        }
                    },
                )?;
                clear = Cursor {
                    source: part.source,
                    offset: part.offset + u64::from(end - part.text.start),
                };
                found.clear = Some(clear);
                if found.total > before && found.last != Some(part.source) {
                    found.sources += 1;
                    found.last = Some(part.source);
                }
            }
        }
        Ok(found)
    }

    /// Up to `length` bytes of the same source after `part`, wherever they are
    /// stored. The next part is part `at` of segment `number`, or the first of
    /// the next segment.
    fn following(
        &self,
        snapshot: &Snapshot,
        number: usize,
        mut at: u32,
        part: &Part,
        length: u32,
    ) -> Result<Vec<u8>, CorpusError> {
        let mut text = Vec::new();
        let mut offset = part_end(part);
        for entry in snapshot.manifest.segments.iter().skip(number) {
            let mut segment = None;
            while at < entry.info.parts {
                let left = length - text.len() as u32;
                if left == 0 || offset >= part.total {
                    return Ok(text);
                }
                let segment = match &mut segment {
                    Some(open) => open,
                    closed => closed.insert(self.segment(entry)?),
                };
                let next = one(segment.parts(at, 1)?)?;
                if next.source != part.source || next.offset != offset {
                    return Ok(text);
                }
                let end = next.text.start.saturating_add(left).min(next.text.end);
                text.extend(segment.text_bytes(next.text.start..end)?);
                offset = part_end(&next);
                at += 1;
            }
            at = 0;
        }
        Ok(text)
    }

    /// The occurrence and up to `context` bytes on each side of it.
    fn surroundings(
        &self,
        snapshot: &Snapshot,
        number: usize,
        segment: &mut Segment<'_>,
        place: &Place,
        context: usize,
    ) -> Result<String, CorpusError> {
        let part = &place.part;
        let context = u32::try_from(context).unwrap_or(u32::MAX);
        let start = place.offset.saturating_sub(context).max(part.text.start);
        let end = place
            .offset
            .saturating_add(place.length)
            .saturating_add(context);
        let mut text = segment.text_bytes(start..end.min(part.text.end))?;
        if end > part.text.end {
            let missing = end - part.text.end;
            text.extend(self.following(snapshot, number, place.next_part, part, missing)?);
        }
        Ok(whole_characters(&text).1)
    }

    /// List sources in order, at most `limit`, from the source `from`.
    pub fn sources(
        &self,
        name_contains: Option<&str>,
        pending: bool,
        from: u64,
        limit: usize,
    ) -> Result<SourcePage, CorpusError> {
        let wanted = name_contains.map(str::to_lowercase);
        self.answer(|snapshot| {
            let mut sources = Vec::new();
            for (number, entry) in snapshot.manifest.segments.iter().enumerate() {
                if entry.info.last.source < from {
                    continue;
                }
                let states = self.states(entry, &snapshot.loaded[number])?;
                let mut segment = self.segment(entry)?;
                let mut at = 0;
                while at < entry.info.parts {
                    for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                        let state = states.of(at);
                        at += 1;
                        if part.offset > 0
                            || part.source < from
                            || !served(state, pending)
                            || wanted
                                .as_ref()
                                .is_some_and(|wanted| !part.name.to_lowercase().contains(wanted))
                        {
                            continue;
                        }
                        if sources.len() == limit {
                            return Ok(SourcePage {
                                sources,
                                next: Some(part.source),
                            });
                        }
                        sources.push(info(snapshot, &part, state));
                    }
                }
            }
            Ok(SourcePage {
                sources,
                next: None,
            })
        })
    }

    pub fn status(&self) -> Result<Status, CorpusError> {
        self.answer(|snapshot| {
            let mut status = Status {
                generation: snapshot.manifest.generation,
                segments: snapshot.manifest.segments.len(),
                from_copy: snapshot.from_copy,
                ..Status::default()
            };
            let parts = Self::for_segments(snapshot, |_, entry, loaded| {
                let mut counted = Status {
                    passages: entry.info.passages.into(),
                    stored_bytes: entry.info.length,
                    ..Status::default()
                };
                let mut count = |state, sources: u64, bytes| match state {
                    State::Verified(_) => {
                        counted.sources += sources;
                        counted.bytes += bytes;
                    }
                    State::Pending => {
                        counted.pending_sources += sources;
                        counted.pending_bytes += bytes;
                    }
                    State::Removed => counted.obsolete_bytes += bytes,
                };
                if let Trust::Uniform(state) = entry.trust {
                    count(state, entry.info.sources.into(), entry.info.text.length);
                    return Ok(counted);
                }
                let states = self.states(entry, loaded)?;
                let mut segment = self.segment(entry)?;
                let mut at = 0;
                while at < entry.info.parts {
                    for part in segment.parts(at, PART_BATCH.min(entry.info.parts - at))? {
                        let sources = u64::from(part.offset == 0);
                        count(states.of(at), sources, part.text.len() as u64);
                        at += 1;
                    }
                }
                Ok(counted)
            })?;
            for part in parts {
                status.sources += part.sources;
                status.bytes += part.bytes;
                status.pending_sources += part.pending_sources;
                status.pending_bytes += part.pending_bytes;
                status.obsolete_bytes += part.obsolete_bytes;
                status.passages += part.passages;
                status.stored_bytes += part.stored_bytes;
            }
            Ok(status)
        })
    }

    /// Read and authenticate every file. Returns the number of bytes checked.
    pub fn verify(&self) -> Result<u64, CorpusError> {
        self.answer(|snapshot| {
            let checked = Self::for_segments(snapshot, |_, entry, loaded| {
                self.states(entry, loaded)?;
                self.segment(entry)?.pages.verify()?;
                Ok(entry.info.length)
            })?;
            Ok(checked.into_iter().sum())
        })
    }
}

pub(crate) fn served(state: State, pending: bool) -> bool {
    match state {
        State::Verified(_) => true,
        State::Pending => pending,
        State::Removed => false,
    }
}

fn info(snapshot: &Snapshot, part: &Part, state: State) -> SourceInfo {
    SourceInfo {
        source: part.source,
        name: part.name.clone(),
        bytes: part.total,
        sha256: part.sha256,
        review: match state {
            State::Verified(review) => snapshot.manifest.reviews.get(review as usize).cloned(),
            _ => None,
        },
    }
}

pub(crate) fn one<T>(records: Vec<T>) -> Result<T, CorpusError> {
    records
        .into_iter()
        .next()
        .ok_or_else(|| CorpusError::damaged("a record is missing"))
}

fn part_end(part: &Part) -> u64 {
    part.offset + part.text.len() as u64
}

/// Text of `part` from `offset` in its source, cut between characters.
fn excerpt(
    segment: &mut Segment<'_>,
    part: &Part,
    offset: u64,
    max_bytes: usize,
) -> Result<Excerpt, CorpusError> {
    let skipped = u32::try_from(offset.saturating_sub(part.offset))
        .map_err(|_| CorpusError::damaged("a source record is inconsistent"))?;
    let start = part.text.start.saturating_add(skipped).min(part.text.end);
    let length = u32::try_from(max_bytes).unwrap_or(u32::MAX);
    let end = start.saturating_add(length).min(part.text.end);
    let bytes = segment.text_bytes(start..end)?;
    let (lead, text) = whole_characters(&bytes);
    Ok(Excerpt {
        source: part.source,
        name: part.name.clone(),
        offset: part.offset + u64::from(start - part.text.start) + lead as u64,
        text,
        total: part.total,
    })
}

/// Drop the characters cut at both ends; tells how many bytes were dropped at
/// the beginning.
fn whole_characters(bytes: &[u8]) -> (usize, String) {
    let lead = bytes
        .iter()
        .take(3)
        .take_while(|byte| **byte & 0xC0 == 0x80)
        .count();
    let bytes = &bytes[lead..];
    let whole = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap_or_default(),
    };
    (lead, whole.to_owned())
}

#[derive(Default)]
struct Found {
    total: u64,
    sources: u64,
    /// The first occurrence.
    earliest: Option<Cursor>,
    /// The source of the last occurrence.
    last: Option<u64>,
    /// Where the search stopped: the end of the text, or of an occurrence that
    /// goes past it.
    clear: Option<Cursor>,
    places: Vec<Place>,
}

/// An occurrence and where it is stored.
struct Place {
    at: Cursor,
    part: Part,
    /// Number of the part after `part`.
    next_part: u32,
    offset: u32,
    length: u32,
}

/// Consecutive decrypted text, moved forward by a scan.
#[derive(Default)]
struct Window {
    range: Range<u32>,
    bytes: Vec<u8>,
}

impl Window {
    /// The text of `wanted`, reading ahead for the parts that follow.
    fn cover(
        &mut self,
        segment: &mut Segment<'_>,
        wanted: Range<u32>,
    ) -> Result<&[u8], CorpusError> {
        if wanted.start < self.range.start || wanted.end > self.range.end {
            let last = segment.info.text.length as u32;
            let end = wanted
                .end
                .max(wanted.start.saturating_add(SCAN_BYTES))
                .min(last);
            self.bytes = segment.text_bytes(wanted.start..end)?;
            self.range = wanted.start..end;
        }
        let start = (wanted.start - self.range.start) as usize;
        self.bytes
            .get(start..start + wanted.len())
            .ok_or_else(|| CorpusError::damaged("a source record is inconsistent"))
    }
}

/// Call `each` with the place and length of every occurrence that starts in one
/// part, after its first `skipped` bytes. It may end in the `following` text of
/// the source. Returns where the search stopped, which may be past the part.
fn find_in_part(
    segment: &mut Segment<'_>,
    window: &mut Window,
    part: &Part,
    skipped: u32,
    following: &[u8],
    matcher: &Matcher<'_>,
    mut each: impl FnMut(u32, u32),
) -> Result<u32, CorpusError> {
    let mut at = part.text.start + skipped;
    while at < part.text.end {
        let end = at.saturating_add(SCAN_BYTES).min(part.text.end);
        // An occurrence that starts in this piece may end in the next one.
        let reach = end.saturating_add(Matcher::LONGEST);
        let mut text = window.cover(segment, at..reach.min(part.text.end))?;
        let joined;
        if reach > part.text.end && !following.is_empty() {
            joined = [text, following].concat();
            text = &joined;
        }
        let mut from = 0;
        while let Some((start, length)) = matcher.next(text, from) {
            if at + start as u32 >= end {
                break;
            }
            each(at + start as u32, length as u32);
            from = start + length.max(1);
        }
        at = end.max(at + from as u32);
    }
    Ok(at)
}

/// Looks for one text, exactly or without regard to case and line breaks.
enum Matcher<'a> {
    Exact(Box<memmem::Finder<'a>>),
    Loose {
        characters: Vec<char>,
        ignore_case: bool,
        /// First bytes an occurrence can start with.
        starts: [u8; 2],
    },
}

impl<'a> Matcher<'a> {
    /// An occurrence is not followed further than this.
    const LONGEST: u32 = 8 * 1024;

    fn new(text: &'a str, ignore_case: bool) -> Result<Self, CorpusError> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_NEEDLE_BYTES {
            return Err(CorpusError::Invalid(
                "the text to find must hold 1 to 1024 bytes",
            ));
        }
        if !ignore_case && !text.contains(char::is_whitespace) {
            return Ok(Self::Exact(Box::new(memmem::Finder::new(text))));
        }
        let mut characters = Vec::new();
        for word in text.split_whitespace() {
            if !characters.is_empty() {
                characters.push(' ');
            }
            if ignore_case {
                characters.extend(word.chars().flat_map(char::to_lowercase));
            } else {
                characters.extend(word.chars());
            }
        }
        let first = characters[0];
        let lead = |c: char| c.encode_utf8(&mut [0; 4]).as_bytes()[0];
        let upper = if ignore_case {
            first.to_uppercase().next().unwrap_or(first)
        } else {
            first
        };
        Ok(Self::Loose {
            starts: [lead(first), lead(upper)],
            characters,
            ignore_case,
        })
    }

    /// The first occurrence at or after `from`: its place and its length.
    fn next(&self, text: &[u8], mut from: usize) -> Option<(usize, usize)> {
        match self {
            Self::Exact(finder) => finder
                .find(text.get(from..)?)
                .map(|at| (from + at, finder.needle().len())),
            Self::Loose {
                characters,
                ignore_case,
                starts,
            } => loop {
                from += memchr::memchr2(starts[0], starts[1], text.get(from..)?)?;
                if let Some(length) = matches_at(&text[from..], characters, *ignore_case) {
                    return Some((from, length));
                }
                from += 1;
            },
        }
    }
}

/// Length of the occurrence of `wanted` at the start of `text`.
fn matches_at(text: &[u8], wanted: &[char], ignore_case: bool) -> Option<usize> {
    let mut at = 0;
    let mut wanted = wanted.iter().copied().peekable();
    while let Some(next) = wanted.peek().copied() {
        let (c, length) = decode(text.get(at..)?)?;
        if next == ' ' {
            if !c.is_whitespace() {
                return None;
            }
            at += length;
            while let Some((space, length)) = decode(text.get(at..)?) {
                if !space.is_whitespace() {
                    break;
                }
                at += length;
            }
            wanted.next();
            continue;
        }
        at += length;
        if ignore_case {
            for folded in c.to_lowercase() {
                if wanted.next() != Some(folded) {
                    return None;
                }
            }
        } else if wanted.next() != Some(c) {
            return None;
        }
    }
    Some(at)
}

fn decode(bytes: &[u8]) -> Option<(char, usize)> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return Some((char::from(first), 1));
    }
    let length = match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(bytes.get(..length)?)
        .ok()?
        .chars()
        .next()?;
    Some((c, length))
}
