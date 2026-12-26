//! One immutable part of the corpus: text, source and passage tables, index.
//!
//! A segment is a single container of consecutive sections. Tables hold fixed
//! size little-endian records, so that a reader only decrypts what it uses.
//! Everything read from disk is authenticated, but lengths and offsets are
//! still checked: a defect must surface as an error, never as a panic.

use std::collections::HashMap;
use std::ops::Range;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::container::{ContainerKey, ContainerWriter, PAGE};
use crate::pages::Pages;
use crate::text::{for_each_term, passages, Outline};
use crate::CorpusError;

/// A segment is closed when it holds this many sources, or enough text.
pub(crate) const MAX_SOURCES: usize = 65_536;

const SOURCE_RECORD: usize = 76;
const PASSAGE_RECORD: usize = 14;
const NONE: u32 = u32::MAX;
/// Dictionary entries between two entries of the block index.
const BLOCK_TERMS: usize = 128;

/// A plaintext range of the container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Section {
    pub start: u64,
    pub length: u64,
}

impl Section {
    pub(crate) fn range(self, within: Range<u64>) -> Result<Range<u64>, CorpusError> {
        if within.start > within.end || within.end > self.length {
            return Err(CorpusError::damaged("a record is outside its section"));
        }
        Ok(self.start + within.start..self.start + within.end)
    }
}

/// Position of a source part: its source, then its offset in that source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Position {
    pub source: u64,
    pub offset: u64,
}

/// What the manifest records about a segment.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SegmentInfo {
    pub file: ContainerKey,
    pub length: u64,
    pub first: Position,
    pub last: Position,
    pub parts: u32,
    /// Sources whose first byte is in this segment.
    pub sources: u32,
    pub passages: u32,
    /// Index terms, for the average passage length.
    pub terms: u64,
    pub text: Section,
    pub source_table: Section,
    pub names: Section,
    pub passage_table: Section,
    pub lengths: Section,
    pub postings: Section,
    pub dictionary: Section,
    pub blocks: Section,
}

/// One source, or one part of a source that spans several segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Part {
    pub source: u64,
    /// Offset of this part in the source.
    pub offset: u64,
    /// Length of the whole source.
    pub total: u64,
    pub sha256: [u8; 32],
    pub name: String,
    /// Where the text of this part lies in the text section.
    pub text: Range<u32>,
    /// Headings in force where this part starts, when it is not the first.
    pub outline: Outline,
}

/// One passage of the text section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passage {
    pub text: Range<u32>,
    pub part: u32,
    /// Start of the nearest heading above it in the same part.
    pub heading: Option<u32>,
}

/// Identity of the source being added.
#[derive(Debug, Clone)]
pub(crate) struct SourceMeta {
    pub source: u64,
    pub name: String,
    pub sha256: [u8; 32],
    pub total: u64,
}

#[derive(Default)]
struct Postings {
    last: u32,
    documents: u32,
    data: Vec<u8>,
}

/// Builds a segment file. The text is written as it comes; the index stays in
/// memory until [`SegmentBuilder::finish`].
pub(crate) struct SegmentBuilder {
    file: ContainerWriter,
    text: u32,
    sources: Vec<u8>,
    source_count: u32,
    parts: u32,
    names: Vec<u8>,
    passages: Vec<u8>,
    passage_count: u32,
    lengths: Vec<u8>,
    total_terms: u64,
    ids: HashMap<Box<[u8]>, u32>,
    postings: Vec<Postings>,
    bounds: Option<(Position, Position)>,
}

impl SegmentBuilder {
    pub(crate) fn create(directory: &Path) -> Result<Self, CorpusError> {
        Ok(Self {
            file: ContainerWriter::create(directory)?,
            text: 0,
            sources: Vec::new(),
            source_count: 0,
            parts: 0,
            names: Vec::new(),
            passages: Vec::new(),
            passage_count: 0,
            lengths: Vec::new(),
            total_terms: 0,
            ids: HashMap::new(),
            postings: Vec::new(),
            bounds: None,
        })
    }

    /// Whether another part of `length` bytes keeps the text under `limit`.
    pub(crate) fn accepts(&self, length: usize, limit: usize) -> bool {
        self.parts == 0
            || (self.text as usize + length <= limit && (self.parts as usize) < MAX_SOURCES)
    }

    /// Add `text`, which starts at `offset` in its source, under the headings of
    /// `outline`.
    pub(crate) fn add(
        &mut self,
        meta: &SourceMeta,
        offset: u64,
        text: &str,
        mut outline: Outline,
    ) -> Result<(), CorpusError> {
        let position = Position {
            source: meta.source,
            offset,
        };
        let length = u32::try_from(text.len())
            .ok()
            .filter(|length| self.text.checked_add(*length).is_some())
            .ok_or(CorpusError::Invalid("a source part is too long"))?;
        if self.bounds.is_some_and(|(_, last)| position <= last) {
            return Err(CorpusError::Invalid("sources must be added in order"));
        }
        self.bounds = Some((self.bounds.map_or(position, |(first, _)| first), position));

        let name = u32::try_from(self.names.len())
            .map_err(|_| CorpusError::Invalid("too many source names"))?;
        self.names.extend_from_slice(meta.name.as_bytes());
        let mut carried = Vec::new();
        if offset > 0 {
            serde_json::to_writer(&mut carried, &outline)
                .map_err(|_| CorpusError::damaged("an outline cannot be encoded"))?;
            self.names.extend_from_slice(&carried);
        }
        for number in [meta.source, offset, meta.total] {
            self.sources.extend_from_slice(&number.to_le_bytes());
        }
        let (name_length, carried) = (meta.name.len() as u32, carried.len() as u32);
        for number in [self.text, length, name, name_length, carried] {
            self.sources.extend_from_slice(&number.to_le_bytes());
        }
        self.sources.extend_from_slice(&meta.sha256);
        if offset == 0 {
            self.source_count += 1;
        }

        let mut heading = NONE;
        let mut terms = Vec::new();
        for range in passages(text) {
            let passage = &text[range.clone()];
            let start = self.text + range.start as u32;
            let (rest, leading) = outline.enter(passage);
            heading = leading.map_or(heading, |at| start + at as u32);
            terms.clear();
            for_each_term(&meta.name, |term| terms.push(self.id(term)));
            for line in outline.context() {
                for_each_term(line, |term| terms.push(self.id(term)));
            }
            // A context term counts once, however often the context repeats it.
            terms.sort_unstable();
            terms.dedup();
            for_each_term(passage, |term| terms.push(self.id(term)));
            self.index(&mut terms)?;
            for number in [start, self.parts, heading] {
                self.passages.extend_from_slice(&number.to_le_bytes());
            }
            self.passages
                .extend_from_slice(&(range.len() as u16).to_le_bytes());
            if let Some(at) = outline.leave(&passage[rest..]) {
                heading = start + (rest + at) as u32;
            }
        }
        self.file.write(text.as_bytes())?;
        self.text += length;
        self.parts += 1;
        Ok(())
    }

    fn id(&mut self, term: &[u8]) -> u32 {
        if let Some(id) = self.ids.get(term) {
            return *id;
        }
        let id = self.postings.len() as u32;
        self.ids.insert(term.into(), id);
        self.postings.push(Postings::default());
        id
    }

    /// Record the terms of the next passage.
    fn index(&mut self, terms: &mut [u32]) -> Result<(), CorpusError> {
        let passage = self.passage_count;
        self.passage_count = passage
            .checked_add(1)
            .ok_or(CorpusError::Invalid("too many passages"))?;
        let length = terms.len().min(u16::MAX as usize) as u16;
        self.lengths.extend_from_slice(&length.to_le_bytes());
        self.total_terms += u64::from(length);
        terms.sort_unstable();
        for same in terms.chunk_by(|a, b| a == b) {
            let postings = &mut self.postings[same[0] as usize];
            // Passage numbers are stored as gaps; the low bit says "once".
            let gap = u64::from(passage - postings.last) << 1;
            if same.len() == 1 {
                put_varint(&mut postings.data, gap | 1);
            } else {
                put_varint(&mut postings.data, gap);
                put_varint(&mut postings.data, same.len() as u64);
            }
            postings.last = passage;
            postings.documents += 1;
        }
        Ok(())
    }

    /// Write the index and make the file durable.
    pub(crate) fn finish(mut self) -> Result<SegmentInfo, CorpusError> {
        let (first, last) = self
            .bounds
            .ok_or(CorpusError::Invalid("a segment cannot be empty"))?;
        let text = Section {
            start: 0,
            length: self.file.position(),
        };
        let mut terms: Vec<(&[u8], u32)> =
            self.ids.iter().map(|(term, id)| (&**term, *id)).collect();
        terms.sort_unstable();
        let start = self.file.position();
        let mut dictionary = Dictionary::default();
        for (term, id) in terms {
            let postings = &self.postings[id as usize];
            self.file.write(&postings.data)?;
            dictionary.push(term, postings.documents, postings.data.len() as u64);
        }
        let postings = Section {
            start,
            length: self.file.position() - start,
        };
        let mut section = |bytes: &[u8]| {
            let start = self.file.position();
            self.file.write(bytes).map(|()| Section {
                start,
                length: bytes.len() as u64,
            })
        };
        let info = |file, length| SegmentInfo {
            file,
            length,
            first,
            last,
            parts: self.parts,
            sources: self.source_count,
            passages: self.passage_count,
            terms: self.total_terms,
            text,
            postings,
            source_table: Section::default(),
            names: Section::default(),
            passage_table: Section::default(),
            lengths: Section::default(),
            dictionary: Section::default(),
            blocks: Section::default(),
        };
        let source_table = section(&self.sources)?;
        let names = section(&self.names)?;
        let passage_table = section(&self.passages)?;
        let lengths = section(&self.lengths)?;
        let blocks = section(&dictionary.blocks)?;
        let dictionary = section(&dictionary.entries)?;
        let (file, length) = self.file.finish()?;
        Ok(SegmentInfo {
            source_table,
            names,
            passage_table,
            lengths,
            blocks,
            dictionary,
            ..info(file, length)
        })
    }
}

/// Sorted terms in blocks. Within a block a term only stores what differs from
/// the previous one.
#[derive(Default)]
struct Dictionary {
    entries: Vec<u8>,
    blocks: Vec<u8>,
    previous: Vec<u8>,
    count: usize,
    postings: u64,
}

impl Dictionary {
    fn push(&mut self, term: &[u8], documents: u32, length: u64) {
        let shared = if self.count % BLOCK_TERMS == 0 {
            // First term, then where its entry and its postings start.
            put_varint(&mut self.blocks, term.len() as u64);
            self.blocks.extend_from_slice(term);
            put_varint(&mut self.blocks, self.entries.len() as u64);
            put_varint(&mut self.blocks, self.postings);
            0
        } else {
            self.previous
                .iter()
                .zip(term)
                .take_while(|(a, b)| a == b)
                .count()
        };
        put_varint(&mut self.entries, shared as u64);
        put_varint(&mut self.entries, (term.len() - shared) as u64);
        self.entries.extend_from_slice(&term[shared..]);
        put_varint(&mut self.entries, u64::from(documents));
        put_varint(&mut self.entries, length);
        self.previous.clear();
        self.previous.extend_from_slice(term);
        self.count += 1;
        self.postings += length;
    }
}

/// Where the postings of a term are, and how many passages hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Term {
    pub documents: u32,
    pub start: u64,
    pub length: u64,
}

/// First term of each dictionary block, kept in memory while a segment is used.
#[derive(Debug)]
pub(crate) struct BlockIndex(Vec<Block>);

#[derive(Debug)]
struct Block {
    first: Box<[u8]>,
    entry: u64,
    postings: u64,
}

/// Read access to a segment through shared decrypted pages.
pub(crate) struct Segment<'a> {
    pub info: &'a SegmentInfo,
    pub pages: Pages<'a>,
}

impl Segment<'_> {
    fn bytes(&mut self, section: Section, range: Range<u64>) -> Result<Vec<u8>, CorpusError> {
        let range = section.range(range)?;
        self.pages.read(range)
    }

    fn records<const N: usize>(
        &mut self,
        section: Section,
        first: u32,
        count: u32,
    ) -> Result<Vec<[u8; N]>, CorpusError> {
        let start = u64::from(first) * N as u64;
        let bytes = self.bytes(section, start..start + u64::from(count) * N as u64)?;
        let (records, _) = bytes.as_chunks::<N>();
        Ok(records.to_vec())
    }

    pub(crate) fn text(&mut self, range: Range<u32>) -> Result<String, CorpusError> {
        let bytes = self.bytes(self.info.text, range.start.into()..range.end.into())?;
        String::from_utf8(bytes).map_err(|_| CorpusError::damaged("a passage is not text"))
    }

    pub(crate) fn text_bytes(&mut self, range: Range<u32>) -> Result<Vec<u8>, CorpusError> {
        self.bytes(self.info.text, range.start.into()..range.end.into())
    }

    /// `count` parts starting at the `first` one.
    pub(crate) fn parts(&mut self, first: u32, count: u32) -> Result<Vec<Part>, CorpusError> {
        let records = self.records::<SOURCE_RECORD>(self.info.source_table, first, count)?;
        let Some((head, tail)) = records.first().zip(records.last()) else {
            return Ok(Vec::new());
        };
        let damaged = || CorpusError::damaged("a source record is inconsistent");
        let name_range = |record: &[u8]| {
            let start = u64::from(u32_at(record, 32));
            let name = start + u64::from(u32_at(record, 36));
            (start, name, name + u64::from(u32_at(record, 40)))
        };
        let names_start = name_range(head).0;
        let names = self.bytes(self.info.names, names_start..name_range(tail).2)?;
        let slice = |start: u64, end: u64| {
            let start = start.checked_sub(names_start).ok_or_else(damaged)? as usize;
            let end = end.checked_sub(names_start).ok_or_else(damaged)? as usize;
            names.get(start..end).ok_or_else(damaged)
        };
        records
            .iter()
            .map(|record| {
                let (start, middle, end) = name_range(record);
                let name = std::str::from_utf8(slice(start, middle)?).map_err(|_| damaged())?;
                let outline = match slice(middle, end)? {
                    [] => Outline::default(),
                    carried => serde_json::from_slice(carried).map_err(|_| damaged())?,
                };
                let text = u32_at(record, 24);
                let mut sha256 = [0; 32];
                sha256.copy_from_slice(&record[44..76]);
                Ok(Part {
                    source: u64_at(record, 0),
                    offset: u64_at(record, 8),
                    total: u64_at(record, 16),
                    sha256,
                    name: name.to_owned(),
                    text: text..text.checked_add(u32_at(record, 28)).ok_or_else(damaged)?,
                    outline,
                })
            })
            .collect()
    }

    /// Number of the last part that starts at or before `position`.
    pub(crate) fn part_at(&mut self, position: Position) -> Result<Option<u32>, CorpusError> {
        let mut range = 0..self.info.parts;
        while !range.is_empty() {
            let middle = range.start + range.len() as u32 / 2;
            let record = self.records::<SOURCE_RECORD>(self.info.source_table, middle, 1)?[0];
            let start = Position {
                source: u64_at(&record, 0),
                offset: u64_at(&record, 8),
            };
            if start <= position {
                range.start = middle + 1;
            } else {
                range.end = middle;
            }
        }
        Ok(range.start.checked_sub(1))
    }

    pub(crate) fn passage(&mut self, number: u32) -> Result<Passage, CorpusError> {
        let record = self.records::<PASSAGE_RECORD>(self.info.passage_table, number, 1)?[0];
        let start = u32_at(&record, 0);
        let length = u32::from(u16::from_le_bytes([record[12], record[13]]));
        Ok(Passage {
            text: start
                ..start
                    .checked_add(length)
                    .ok_or_else(|| CorpusError::damaged("a passage record is inconsistent"))?,
            part: u32_at(&record, 4),
            heading: Some(u32_at(&record, 8)).filter(|at| *at != NONE),
        })
    }

    /// Terms in each passage.
    pub(crate) fn lengths(&mut self) -> Result<Vec<u16>, CorpusError> {
        Ok(self
            .records::<2>(self.info.lengths, 0, self.info.passages)?
            .into_iter()
            .map(u16::from_le_bytes)
            .collect())
    }

    pub(crate) fn block_index(&mut self) -> Result<BlockIndex, CorpusError> {
        let bytes = self.bytes(self.info.blocks, 0..self.info.blocks.length)?;
        let mut reader = Reader(&bytes);
        let mut blocks = Vec::new();
        while !reader.0.is_empty() {
            let length = reader.varint()? as usize;
            blocks.push(Block {
                first: reader.take(length)?.into(),
                entry: reader.varint()?,
                postings: reader.varint()?,
            });
        }
        Ok(BlockIndex(blocks))
    }

    pub(crate) fn term(
        &mut self,
        index: &BlockIndex,
        term: &[u8],
    ) -> Result<Option<Term>, CorpusError> {
        let after = index.0.partition_point(|block| &*block.first <= term);
        let Some(block) = after.checked_sub(1).and_then(|at| index.0.get(at)) else {
            return Ok(None);
        };
        let end = index
            .0
            .get(after)
            .map_or(self.info.dictionary.length, |next| next.entry);
        let bytes = self.bytes(self.info.dictionary, block.entry..end)?;
        let mut reader = Reader(&bytes);
        let mut current = Vec::new();
        let mut start = block.postings;
        while !reader.0.is_empty() {
            let shared = reader.varint()? as usize;
            let added = reader.varint()? as usize;
            if shared > current.len() {
                return Err(CorpusError::damaged("a dictionary entry is inconsistent"));
            }
            current.truncate(shared);
            current.extend_from_slice(reader.take(added)?);
            let documents = u32::try_from(reader.varint()?)
                .map_err(|_| CorpusError::damaged("a dictionary entry is inconsistent"))?;
            let length = reader.varint()?;
            match (*current).cmp(term) {
                std::cmp::Ordering::Less => start += length,
                std::cmp::Ordering::Equal => {
                    return Ok(Some(Term {
                        documents,
                        start,
                        length,
                    }))
                }
                std::cmp::Ordering::Greater => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Call `each` with every passage that holds the term, and how often.
    pub(crate) fn postings(
        &mut self,
        term: Term,
        mut each: impl FnMut(usize, u32),
    ) -> Result<(), CorpusError> {
        // Long lists are read piecewise; an entry never exceeds 20 bytes.
        const PIECE: u64 = 16 * PAGE as u64;
        const LONGEST: usize = 20;
        let end = term
            .start
            .checked_add(term.length)
            .ok_or_else(|| CorpusError::damaged("a dictionary entry is inconsistent"))?;
        let mut at = term.start;
        let mut pending = Vec::new();
        let mut passage = 0u64;
        while at < end {
            let next = end.min(at + PIECE);
            pending.extend(self.bytes(self.info.postings, at..next)?);
            at = next;
            let mut reader = Reader(&pending);
            while reader.0.len() >= LONGEST || (at == end && !reader.0.is_empty()) {
                let gap = reader.varint()?;
                passage += gap >> 1;
                let count = if gap & 1 == 1 { 1 } else { reader.varint()? };
                if passage >= u64::from(self.info.passages) {
                    return Err(CorpusError::damaged("a posting is out of range"));
                }
                each(passage as usize, count.min(u32::MAX.into()) as u32);
            }
            let rest = reader.0.len();
            pending.drain(..pending.len() - rest);
        }
        Ok(())
    }
}

fn u32_at(record: &[u8], at: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&record[at..at + 4]);
    u32::from_le_bytes(bytes)
}

fn u64_at(record: &[u8], at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&record[at..at + 8]);
    u64::from_le_bytes(bytes)
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, CorpusError> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (byte, rest) = self
                .0
                .split_first()
                .ok_or_else(|| CorpusError::damaged("a number is cut short"))?;
            self.0 = rest;
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(CorpusError::damaged("a number is too long"))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CorpusError> {
        let (taken, rest) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| CorpusError::damaged("a term is cut short"))?;
        self.0 = rest;
        Ok(taken)
    }
}
