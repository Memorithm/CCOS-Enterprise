//! Ranked search: BM25 over every segment, then a closer look at the best.

use std::cmp::{Ordering, Reverse};
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap, HashSet};

use crate::manifest::{SegmentEntry, Trust};
use crate::read::{one, served};
use crate::segment::{Part, Passage, Segment, Term};
use crate::text::{for_each_term, is_stem};
use crate::{Corpus, CorpusError, Loaded, Snapshot};

// Chosen on questions that the published figures do not use.
const K1: f32 = 0.9;
const B: f32 = 0.6;
/// Weight of a stem compared to a whole word.
const STEM: f32 = 0.4;
/// Distinct terms looked up, and the most informative ones that are scored.
const MAX_LOOKUPS: usize = 256;
const MAX_TERMS: usize = 48;
/// Best passages whose text is read to refine their order.
const RERANKED: usize = 200;
/// Weight of query words that follow each other in the passage too.
const PROXIMITY: f32 = 1.0;
/// Farthest distance, in words, that still counts as close.
const NEAR: usize = 8;
pub(crate) const MAX_QUERY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct SearchRequest<'a> {
    pub query: &'a str,
    /// Passages to return at most.
    pub limit: usize,
    /// Text to return at most.
    pub max_bytes: usize,
    /// Search this source only.
    pub source: Option<u64>,
    /// Search the sources whose name contains this text only.
    pub name_contains: Option<&'a str>,
    /// Also search the sources that wait for a review.
    pub pending: bool,
}

impl<'a> SearchRequest<'a> {
    pub fn new(query: &'a str, limit: usize) -> Self {
        Self {
            query,
            limit,
            max_bytes: usize::MAX,
            source: None,
            name_contains: None,
            pending: false,
        }
    }
}

/// A passage that answers a search. Read around it with
/// [`Corpus::read`](crate::Corpus::read).
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub source: u64,
    pub name: String,
    /// Nearest heading above the passage, unless the passage starts with it.
    pub heading: Option<String>,
    /// Where the passage starts in the source.
    pub offset: u64,
    pub text: String,
    /// Length of the whole source.
    pub total: u64,
    pub score: f32,
}

/// A scored passage, ordered so that the greatest is the best.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Candidate {
    score: f32,
    segment: u32,
    passage: u32,
}

impl Eq for Candidate {}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            // Earlier passages win ties, so that results are stable.
            .then_with(|| (other.segment, other.passage).cmp(&(self.segment, self.passage)))
    }
}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The query: its words in order, and each distinct term once.
struct Query {
    sequence: Vec<usize>,
    distinct: Vec<Vec<u8>>,
}

impl Query {
    fn new(text: &str) -> Self {
        let mut numbers = HashMap::new();
        let mut query = Self {
            sequence: Vec::new(),
            distinct: Vec::new(),
        };
        for_each_term(text, |term| {
            let known = numbers.get(term).copied();
            let number = match known {
                Some(number) => number,
                None if query.distinct.len() < MAX_LOOKUPS => {
                    numbers.insert(term.to_vec(), query.distinct.len());
                    query.distinct.push(term.to_vec());
                    query.distinct.len() - 1
                }
                None => return,
            };
            if !is_stem(term) {
                query.sequence.push(number);
            }
        });
        query
    }
}

impl Corpus {
    /// The passages that best match a query, best first.
    pub fn search(&self, request: SearchRequest<'_>) -> Result<Vec<Hit>, CorpusError> {
        if request.query.len() > MAX_QUERY_BYTES {
            return Err(CorpusError::Invalid("the query is too long"));
        }
        let query = Query::new(request.query);
        if query.distinct.is_empty() || request.limit == 0 {
            return Ok(Vec::new());
        }
        self.answer(|snapshot| self.search_snapshot(snapshot, &query, &request))
    }

    fn search_snapshot(
        &self,
        snapshot: &Snapshot,
        query: &Query,
        request: &SearchRequest<'_>,
    ) -> Result<Vec<Hit>, CorpusError> {
        let segments = &snapshot.manifest.segments;
        let terms = Self::for_segments(snapshot, |_, entry, loaded| {
            let mut segment = self.segment(entry)?;
            let index = Self::block_index(&mut segment, loaded)?;
            query
                .distinct
                .iter()
                .map(|term| segment.term(index, term))
                .collect::<Result<Vec<_>, _>>()
        })?;
        let passages: u64 = segments.iter().map(|s| u64::from(s.info.passages)).sum();
        let total_terms: u64 = segments.iter().map(|s| s.info.terms).sum();
        let average = total_terms as f32 / passages.max(1) as f32;
        let weights = weights(&terms, &query.distinct, passages);

        let kept = request.limit.max(RERANKED);
        let best = Self::for_segments(snapshot, |number, entry, loaded| {
            self.best_in_segment(
                (number, entry, loaded),
                &terms[number],
                &weights,
                average,
                request,
                kept,
            )
        })?;
        let mut best: Vec<Candidate> = best.into_iter().flatten().collect();
        best.sort_unstable_by(|a, b| b.cmp(a));
        best.truncate(kept);
        self.present(snapshot, best, query, &weights, request)
    }

    fn best_in_segment(
        &self,
        (number, entry, loaded): (usize, &SegmentEntry, &Loaded),
        terms: &[Option<Term>],
        weights: &[f32],
        average: f32,
        request: &SearchRequest<'_>,
        kept: usize,
    ) -> Result<Vec<Candidate>, CorpusError> {
        let found = terms
            .iter()
            .zip(weights)
            .any(|(t, w)| t.is_some() && *w > 0.0);
        let outside = request.source.is_some_and(|source| {
            source < entry.info.first.source || source > entry.info.last.source
        });
        if !found
            || outside
            || matches!(entry.trust, Trust::Uniform(state) if !served(state, request.pending))
        {
            return Ok(Vec::new());
        }
        let mut segment = self.segment(entry)?;
        let states = self.states(entry, loaded)?;
        let everything = matches!(entry.trust, Trust::Uniform(_))
            && request.source.is_none()
            && request.name_contains.is_none();
        let allowed = if everything {
            None
        } else {
            let wanted = request.name_contains.map(str::to_lowercase);
            let mut allowed = Vec::with_capacity(entry.info.parts as usize);
            while (allowed.len() as u32) < entry.info.parts {
                let at = allowed.len() as u32;
                for part in segment.parts(at, (entry.info.parts - at).min(512))? {
                    allowed.push(
                        served(states.of(allowed.len() as u32), request.pending)
                            && request.source.is_none_or(|source| source == part.source)
                            && wanted
                                .as_ref()
                                .is_none_or(|wanted| part.name.to_lowercase().contains(wanted)),
                    );
                }
            }
            if !allowed.contains(&true) {
                return Ok(Vec::new());
            }
            Some(allowed)
        };

        let lengths = segment.lengths()?;
        let mut scores = vec![0.0f32; entry.info.passages as usize];
        for (term, weight) in terms.iter().zip(weights) {
            let Some(term) = term.filter(|_| *weight > 0.0) else {
                continue;
            };
            segment.postings(term, |passage, count| {
                let count = count as f32;
                let length = f32::from(lengths[passage]) / average;
                scores[passage] +=
                    weight * count * (K1 + 1.0) / (count + K1 * (1.0 - B + B * length));
            })?;
        }

        let mut best = BinaryHeap::with_capacity(kept.min(scores.len()) + 1);
        for (passage, score) in scores.into_iter().enumerate() {
            if score <= 0.0 {
                continue;
            }
            let candidate = Candidate {
                score,
                segment: number as u32,
                passage: passage as u32,
            };
            let worst = best.peek().map(|Reverse(worst)| *worst);
            if best.len() == kept && worst.is_some_and(|worst| candidate < worst) {
                continue;
            }
            if let Some(allowed) = &allowed {
                let part = segment.passage(candidate.passage)?.part;
                if !allowed.get(part as usize).copied().unwrap_or(false) {
                    continue;
                }
            }
            best.push(Reverse(candidate));
            if best.len() > kept {
                best.pop();
            }
        }
        Ok(best.into_iter().map(|Reverse(c)| c).collect())
    }

    /// Read the text of the best passages, refine their order and return them.
    fn present(
        &self,
        snapshot: &Snapshot,
        mut ranked: Vec<Candidate>,
        query: &Query,
        weights: &[f32],
        request: &SearchRequest<'_>,
    ) -> Result<Vec<Hit>, CorpusError> {
        let mut open = OpenSegments {
            corpus: self,
            snapshot,
            segments: HashMap::new(),
        };
        let mut texts = HashMap::new();
        let refined = ranked.len().min(RERANKED);
        for candidate in &mut ranked[..refined] {
            let (passage, text) = open.passage(candidate)?;
            candidate.score += PROXIMITY * closeness(&text, query, weights);
            texts.insert((candidate.segment, candidate.passage), (passage, text));
        }
        ranked[..refined].sort_unstable_by(|a, b| b.cmp(a));

        let mut hits = Vec::new();
        let mut seen = HashSet::new();
        let mut left = request.max_bytes;
        for candidate in ranked {
            if hits.len() == request.limit {
                break;
            }
            let (passage, text) = match texts.remove(&(candidate.segment, candidate.passage)) {
                Some(known) => known,
                None => open.passage(&candidate)?,
            };
            // The same boilerplate in many sources is worth one place.
            if text.trim().is_empty() || !seen.insert(text.trim().to_owned()) {
                continue;
            }
            if text.len() > left {
                break;
            }
            left -= text.len();
            let segment = open.segment(candidate.segment)?;
            let part: Part = one(segment.parts(passage.part, 1)?)?;
            hits.push(Hit {
                heading: match passage.heading {
                    Some(at) if at < passage.text.start => Some(heading(segment, at)?),
                    _ => None,
                },
                offset: part.offset + u64::from(passage.text.start.saturating_sub(part.text.start)),
                source: part.source,
                name: part.name,
                total: part.total,
                text,
                score: candidate.score,
            });
        }
        Ok(hits)
    }
}

/// Segments opened to read the best passages.
struct OpenSegments<'a> {
    corpus: &'a Corpus,
    snapshot: &'a Snapshot,
    segments: HashMap<u32, Segment<'a>>,
}

impl<'a> OpenSegments<'a> {
    fn segment(&mut self, number: u32) -> Result<&mut Segment<'a>, CorpusError> {
        Ok(match self.segments.entry(number) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let segments = &self.snapshot.manifest.segments;
                entry.insert(self.corpus.segment(&segments[number as usize])?)
            }
        })
    }

    fn passage(&mut self, candidate: &Candidate) -> Result<(Passage, String), CorpusError> {
        let segment = self.segment(candidate.segment)?;
        let passage = segment.passage(candidate.passage)?;
        let text = segment.text(passage.text.clone())?;
        Ok((passage, text))
    }
}

/// How much information each term carries; zero for terms not worth scoring.
fn weights(terms: &[Vec<Option<Term>>], distinct: &[Vec<u8>], passages: u64) -> Vec<f32> {
    let passages = passages as f32;
    let mut weights: Vec<f32> = distinct
        .iter()
        .enumerate()
        .map(|(number, term)| {
            let documents: u64 = terms
                .iter()
                .filter_map(|segment| segment[number].map(|t| u64::from(t.documents)))
                .sum();
            if documents == 0 {
                return 0.0;
            }
            let documents = documents as f32;
            let rarity = (passages - documents + 0.5).max(0.5) / (documents + 0.5);
            (1.0 + rarity).ln() * if is_stem(term) { STEM } else { 1.0 }
        })
        .collect();
    if distinct.len() > MAX_TERMS {
        let mut order = weights.clone();
        order.sort_unstable_by(|a, b| b.total_cmp(a));
        let least = order[MAX_TERMS - 1];
        for weight in &mut weights {
            if *weight < least {
                *weight = 0.0;
            }
        }
    }
    weights
}

/// Reward passages where neighbouring words of the query are close together.
fn closeness(text: &str, query: &Query, weights: &[f32]) -> f32 {
    let numbers: HashMap<&[u8], usize> = query
        .distinct
        .iter()
        .enumerate()
        .filter(|(number, _)| weights[*number] > 0.0)
        .map(|(number, term)| (term.as_slice(), number))
        .collect();
    let mut places: Vec<Vec<usize>> = vec![Vec::new(); query.distinct.len()];
    let mut at = 0;
    for_each_term(text, |term| {
        if is_stem(term) {
            return;
        }
        if let Some(number) = numbers.get(term) {
            places[*number].push(at);
        }
        at += 1;
    });
    query
        .sequence
        .windows(2)
        .filter(|pair| pair[0] != pair[1])
        .filter_map(|pair| {
            let distance = nearest(&places[pair[0]], &places[pair[1]])?;
            (distance <= NEAR)
                .then(|| weights[pair[0]].min(weights[pair[1]]) / (distance * distance) as f32)
        })
        .sum()
}

/// Smallest distance between two sorted lists of places.
fn nearest(a: &[usize], b: &[usize]) -> Option<usize> {
    let (mut i, mut j) = (0, 0);
    let mut best = None;
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        let distance = x.abs_diff(*y).max(1);
        best = Some(best.map_or(distance, |known: usize| known.min(distance)));
        if x < y {
            i += 1;
        } else {
            j += 1;
        }
    }
    best
}

/// The heading line that starts at `at` in the text section.
fn heading(segment: &mut Segment<'_>, at: u32) -> Result<String, CorpusError> {
    let last = segment.info.text.length as u32;
    let bytes = segment.text_bytes(at..at.saturating_add(400).min(last))?;
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    Ok(String::from_utf8_lossy(line)
        .trim_start_matches('#')
        .trim()
        .to_owned())
}
