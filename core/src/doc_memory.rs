//! # Flat document memory — a ranked-document recall path (not causal-region expansion).
//!
//! [`CcosMemory`](crate::CcosMemory) answers `recall` with the *causal region* around one entry
//! node. That is the right shape for a code graph and the wrong shape for a corpus of prose: the
//! 2026-10-27 BEIR campaign measured it at nDCG@10 ≈ 0 on SciFact because the region of a node in an
//! edge-less corpus is roughly one document. [`DocumentMemory`] is the dedicated path for that task:
//! every stored document is scored against the query and the result is a **flat ranking**.
//!
//! * **Lexical**: BM25 over the shared [`bm25_tokenize`] tokenizer, optionally with RM3-style
//!   pseudo-relevance feedback ([`PrfConfig`]).
//! * **Dense**: exact cosine search with an **injected** [`Encoder`], so a campaign can hand the
//!   memory arm the very same fitted encoder its dense baselines use (no opaque internal encoder).
//! * **Fused**: a convex combination of per-query min-max-normalised lexical and dense scores over the
//!   union of both candidate pools.
//!
//! Everything is deterministic: ties break on ascending id, iteration is over ordered maps. Deletes
//! and replacements take effect immediately (once built, the lexical index updates only affected
//! postings; corpus statistics never include removed text). No governance (tenant, ACL, lineage) is applied
//! here; callers must filter the corpus they insert.

use crate::retrieval::{bm25_tokenize, vector, Encoder, EncodingError, Scored};
use std::collections::{BTreeMap, BTreeSet};

/// RM3-style pseudo-relevance feedback for the lexical path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PrfConfig {
    /// Feedback documents taken from the first-pass ranking.
    pub fb_docs: usize,
    /// Expansion terms added to the query.
    pub fb_terms: usize,
    /// Weight of the original query in `[0, 1]`; `1 - orig_weight` goes to the expansion terms.
    pub orig_weight: f32,
    /// Terms whose document frequency exceeds this fraction of the corpus are never expansion terms
    /// (a stopword proxy, since the tokenizer keeps stopwords).
    pub max_df_ratio: f32,
}

/// How [`DocumentMemory::rank`] scores documents.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RankMode {
    /// BM25 only.
    Lexical,
    /// Injected encoder only (exact cosine).
    Dense,
    /// `(1 - alpha)·lexical + alpha·dense`, both min-max normalised over the candidate union of
    /// each side's top `pool`.
    Fused {
        /// Dense weight in `[0, 1]`.
        alpha: f32,
        /// Candidates taken from each side before fusion.
        pool: usize,
    },
}

/// Configuration for a [`DocumentMemory`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DocRankConfig {
    /// BM25 `k1`.
    pub k1: f32,
    /// BM25 `b`.
    pub b: f32,
    /// Scoring mode.
    pub mode: RankMode,
    /// Optional pseudo-relevance feedback on the lexical side.
    pub prf: Option<PrfConfig>,
}

impl Default for DocRankConfig {
    fn default() -> Self {
        Self {
            k1: 1.2,
            b: 0.75,
            mode: RankMode::Lexical,
            prf: None,
        }
    }
}

/// A document encoding, scoring configuration, or derived-index failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentRankError {
    Encoding(EncodingError),
    EmptyDimension,
    DimensionMismatch { expected: usize, actual: usize },
    NonFiniteEmbedding,
    InvalidFusionWeight,
    LexicalIndexCapacity,
}

impl std::fmt::Display for DocumentRankError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encoding(error) => write!(f, "{error}"),
            Self::EmptyDimension => f.write_str("dense embedding dimension must be positive"),
            Self::DimensionMismatch { expected, actual } => {
                write!(f, "embedding dimension {actual} does not match {expected}")
            }
            Self::NonFiniteEmbedding => f.write_str("embedding contains a non-finite value"),
            Self::InvalidFusionWeight => f.write_str("fusion weight must be finite and in [0, 1]"),
            Self::LexicalIndexCapacity => f.write_str("lexical index could not be rebuilt safely"),
        }
    }
}

impl std::error::Error for DocumentRankError {}

fn checked_embedding<E: Encoder>(
    encoder: &mut E,
    dimension: usize,
    text: &str,
) -> Result<Vec<f32>, DocumentRankError> {
    if dimension == 0 {
        return Err(DocumentRankError::EmptyDimension);
    }
    let raw = encoder
        .try_encode(text)
        .map_err(DocumentRankError::Encoding)?;
    if raw.len() != dimension {
        return Err(DocumentRankError::DimensionMismatch {
            expected: dimension,
            actual: raw.len(),
        });
    }
    if raw.iter().any(|value| !value.is_finite()) {
        return Err(DocumentRankError::NonFiniteEmbedding);
    }
    let magnitude = vector::norm(&raw);
    if magnitude.is_finite() && magnitude > 0.0 {
        // Preserve the established f32 rounding on normal-sized embeddings.
        let inverse = 1.0 / magnitude;
        return Ok(raw.into_iter().map(|value| value * inverse).collect());
    }
    let scale = raw.iter().map(|value| value.abs()).fold(0.0, f32::max);
    if scale == 0.0 {
        return Ok(raw);
    }
    // A finite nonzero vector can underflow or overflow its squared norm.
    // Scale first in those exceptional cases; the result retains direction.
    let scaled: Vec<f32> = raw.iter().map(|value| value / scale).collect();
    Ok(vector::normalized(&scaled))
}

/// Mutable derived index private to DocumentMemory. The document map is the
/// sole owner of text and supplies the old body for removal. Retokenize only
/// that body; no duplicate vocabulary strings or per-document term list.
#[derive(Debug)]
struct MutableBm25Index {
    k1: f32,
    b: f32,
    postings: BTreeMap<String, Vec<(u64, u32, u32)>>, // id, tf, length
    document_count: usize,
    total_len: u64,
}

impl MutableBm25Index {
    fn new(k1: f32, b: f32) -> Self {
        Self {
            k1,
            b,
            postings: BTreeMap::new(),
            document_count: 0,
            total_len: 0,
        }
    }

    // A false return invalidates the entire disposable index; callers must
    // never keep a partially updated posting set. The authoritative text map
    // is not changed by this method.
    fn insert(&mut self, id: u64, text: &str) -> bool {
        let tokens = bm25_tokenize(text);
        let Ok(len) = u32::try_from(tokens.len()) else {
            return false;
        };
        let Some(document_count) = self.document_count.checked_add(1) else {
            return false;
        };
        let Some(total_len) = self.total_len.checked_add(u64::from(len)) else {
            return false;
        };
        let mut frequencies = BTreeMap::<String, u32>::new();
        for token in tokens {
            *frequencies.entry(token).or_default() += 1;
        }
        for (term, tf) in frequencies {
            let posting = self.postings.entry(term).or_default();
            if posting.last().is_none_or(|entry| entry.0 < id) {
                // Initial construction is in ascending document order.
                posting.push((id, tf, len));
            } else {
                let position = posting.partition_point(|entry| entry.0 < id);
                if posting.get(position).is_some_and(|entry| entry.0 == id) {
                    return false;
                }
                posting.insert(position, (id, tf, len));
            }
        }
        self.document_count = document_count;
        self.total_len = total_len;
        true
    }

    // Only the owning DocumentMemory calls this with the exact previous text.
    // Validate affected postings before retaining the updated derived index.
    fn remove(&mut self, id: u64, text: &str) -> bool {
        let tokens = bm25_tokenize(text);
        let Ok(len) = u32::try_from(tokens.len()) else {
            return false;
        };
        let Some(total_len) = self.total_len.checked_sub(u64::from(len)) else {
            return false;
        };
        let Some(document_count) = self.document_count.checked_sub(1) else {
            return false;
        };
        let mut frequencies = BTreeMap::<String, u32>::new();
        for token in tokens {
            *frequencies.entry(token).or_default() += 1;
        }
        for (term, tf) in frequencies {
            let Some(posting) = self.postings.get_mut(&term) else {
                return false;
            };
            let Ok(position) = posting.binary_search_by_key(&id, |entry| entry.0) else {
                return false;
            };
            if posting[position] != (id, tf, len) {
                return false;
            }
            posting.remove(position);
            if posting.is_empty() {
                self.postings.remove(&term);
            }
        }
        self.total_len = total_len;
        self.document_count = document_count;
        true
    }

    fn doc_freq(&self, term: &str) -> usize {
        self.postings.get(&term.to_lowercase()).map_or(0, Vec::len)
    }

    fn scores(
        &self,
        terms: impl IntoIterator<Item = (String, Option<f32>)>,
        k: usize,
    ) -> Vec<Scored> {
        if k == 0 || self.document_count == 0 {
            return Vec::new();
        }
        let n = self.document_count as f32;
        let avgdl = self.total_len as f32 / n;
        let mut acc = BTreeMap::<u64, f32>::new();
        for (term, weight) in terms {
            let Some(postings) = self.postings.get(&term) else {
                continue;
            };
            let df = postings.len() as f32;
            let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
            for &(id, tf, dl) in postings {
                let tf = tf as f32;
                let dl = dl as f32;
                let denom = tf + self.k1 * (1.0 - self.b + self.b * dl / avgdl);
                // Keep both legacy multiplication orders and f32 reductions.
                let contribution = match weight {
                    Some(w) => w * idf * tf * (self.k1 + 1.0) / denom,
                    None => idf * tf * (self.k1 + 1.0) / denom,
                };
                *acc.entry(id).or_default() += contribution;
            }
        }
        let mut ranked: Vec<_> = acc
            .into_iter()
            .map(|(id, score)| Scored { id, score })
            .collect();
        // A finite score and unique document id define a total order. Keep
        // only the selected k before sorting, without changing tie-breaks.
        // Preserve the established full-sort behavior for unusual nonfinite
        // configurations rather than applying a non-total partition relation.
        if k < ranked.len() && ranked.iter().all(|entry| entry.score.is_finite()) {
            ranked.select_nth_unstable_by(k, compare_scored);
            ranked.truncate(k);
            sort_scored(&mut ranked);
        } else {
            sort_scored(&mut ranked);
            ranked.truncate(k);
        }
        ranked
    }

    fn search(&self, query: &str, k: usize) -> Vec<Scored> {
        let mut seen = std::collections::BTreeSet::new();
        let terms = bm25_tokenize(query)
            .into_iter()
            .filter(|term| seen.insert(term.clone()))
            .map(|term| (term, None));
        self.scores(terms, k)
    }

    fn search_weighted(&self, terms: &[(String, f32)], k: usize) -> Vec<Scored> {
        let mut weights = BTreeMap::<String, f32>::new();
        for (term, w) in terms {
            let term = term.to_lowercase();
            if self.postings.contains_key(&term) {
                *weights.entry(term).or_default() += *w;
            }
        }
        // A rebuild inserts documents by ascending id, assigning new term ids
        // in lexical order within the first document containing each term.
        // Match that order, including after replacement/deletion, for bit parity.
        let mut ordered: Vec<_> = weights.into_iter().collect();
        ordered.sort_by(|(a, _), (b, _)| {
            self.postings[a]
                .first()
                .map(|entry| entry.0)
                .cmp(&self.postings[b].first().map(|entry| entry.0))
                .then(a.cmp(b))
        });
        self.scores(ordered.into_iter().map(|(term, w)| (term, Some(w))), k)
    }
}

#[cfg(test)]
mod mutable_bm25_tests {
    use super::*;

    fn bits(scores: Vec<Scored>) -> Vec<(u64, u32)> {
        scores
            .into_iter()
            .map(|s| (s.id, s.score.to_bits()))
            .collect()
    }

    #[test]
    fn mutation_parity_against_sorted_rebuild() {
        let docs = [
            "",
            "pompe pompe pression",
            "PRESSURE valve pompe",
            "pression fuite",
            "étanchéité pressure valve",
            "absence de fuite",
            "valve pressure valve valve",
            "pompe étanchéité cause",
            "Δ mesure 123",
            "unmatched",
        ];
        let queries = [
            "pompe pressure valve",
            "fuite absence pression",
            "étanchéité pompe pompe",
            "Δ 123",
            "valve PRESSURE",
            "",
            "impossible",
        ];
        let mut state = 0x9e3779b9_u32;
        let mut live = BTreeMap::<u64, &str>::new();
        let mut inc = MutableBm25Index::new(1.2, 0.75);
        for step in 0..1024_u64 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let id = u64::from((state >> 8) % 31);
            if state % 4 == 0 {
                if let Some(old) = live.remove(&id) {
                    assert!(inc.remove(id, old));
                }
            } else {
                let body = docs[((state >> 16) as usize) % docs.len()];
                if let Some(old) = live.insert(id, body) {
                    assert!(inc.remove(id, old));
                }
                assert!(inc.insert(id, body));
            }
            let mut reference = crate::retrieval::Bm25Index::default();
            for (&id, &body) in &live {
                reference.add(id, body);
            }
            assert_eq!(inc.document_count, live.len());
            assert_eq!(
                inc.total_len,
                live.values()
                    .map(|s| bm25_tokenize(s).len() as u64)
                    .sum::<u64>()
            );
            for q in queries {
                let mut terms: Vec<_> = bm25_tokenize(q)
                    .into_iter()
                    .enumerate()
                    .map(|(i, t)| (t, [0.11, 0.63, -0.07, 0.31][i % 4]))
                    .collect();
                terms.push(("POMPE".to_string(), 0.19));
                for (term, _) in &terms {
                    assert_eq!(inc.doc_freq(term), reference.doc_freq(term));
                }
                for k in [0, 1, 7, 100] {
                    assert_eq!(
                        bits(inc.search(q, k)),
                        bits(reference.search(q, k)),
                        "step={step}"
                    );
                    assert_eq!(
                        bits(inc.search_weighted(&terms, k)),
                        bits(reference.search_weighted(&terms, k)),
                        "step={step}"
                    );
                }
            }
        }
        for (&id, &text) in &live {
            assert!(inc.remove(id, text));
        }
        assert!(inc.postings.is_empty());
        assert_eq!(inc.document_count, 0);
        assert_eq!(inc.total_len, 0);
    }
}

/// A flat, deterministic document store that ranks its documents for a query.
pub struct DocumentMemory<E: Encoder> {
    encoder: E,
    dimension: usize,
    config: DocRankConfig,
    docs: BTreeMap<u64, String>,
    vectors: BTreeMap<u64, Vec<f32>>,
    lexical: Option<MutableBm25Index>,
}

impl<E: Encoder> DocumentMemory<E> {
    /// An empty memory using `encoder` for its dense side.
    pub fn new(encoder: E, config: DocRankConfig) -> Self {
        let dimension = encoder.embedding_dim();
        Self {
            encoder,
            dimension,
            config,
            docs: BTreeMap::new(),
            vectors: BTreeMap::new(),
            lexical: None,
        }
    }

    /// The injected encoder.
    pub fn encoder(&self) -> &E {
        &self.encoder
    }

    /// The active configuration.
    pub fn config(&self) -> DocRankConfig {
        self.config
    }

    /// Number of live documents.
    pub fn len(&self) -> usize {
        self.docs.len()
    }

    /// Whether no document is stored.
    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Borrow the original text for a live document in this index.
    ///
    /// The caller still owns any tenant/space admission and must not treat a
    /// ranked slot as authority. An absent slot has no text.
    pub fn text(&self, id: u64) -> Option<&str> {
        self.docs.get(&id).map(String::as_str)
    }

    /// Insert or replace document `id`. Invalid dense embeddings leave the index unchanged.
    pub fn upsert(&mut self, id: u64, text: &str) -> Result<(), DocumentRankError> {
        let dense = match self.config.mode {
            RankMode::Lexical => false,
            RankMode::Dense => true,
            RankMode::Fused { alpha, .. } => {
                if !(0.0..=1.0).contains(&alpha) {
                    return Err(DocumentRankError::InvalidFusionWeight);
                }
                alpha > 0.0
            }
        };
        if dense {
            let v = checked_embedding(&mut self.encoder, self.dimension, text)?;
            self.vectors.insert(id, v);
        }
        if let Some(index) = self.lexical.as_mut() {
            let valid = index.document_count == self.docs.len()
                && self.docs.get(&id).is_none_or(|old| index.remove(id, old))
                && index.insert(id, text);
            if !valid {
                // Never retain an incomplete derived index. Rebuild from
                // authoritative documents on the next lexical query.
                self.lexical = None;
            }
        }
        self.docs.insert(id, text.to_string());
        Ok(())
    }

    /// Remove document `id`; returns whether it was present.
    pub fn delete(&mut self, id: u64) -> bool {
        self.vectors.remove(&id);
        if let Some(old) = self.docs.remove(&id) {
            if let Some(index) = self.lexical.as_mut() {
                if index.document_count.checked_sub(1) != Some(self.docs.len())
                    || !index.remove(id, &old)
                {
                    self.lexical = None;
                }
            }
            true
        } else {
            false
        }
    }

    fn lexical_index(&mut self) -> Result<&MutableBm25Index, DocumentRankError> {
        if self
            .lexical
            .as_ref()
            .is_some_and(|index| index.document_count != self.docs.len())
        {
            self.lexical = None;
        }
        if self.lexical.is_none() {
            let mut idx = MutableBm25Index::new(self.config.k1, self.config.b);
            for (id, text) in &self.docs {
                if !idx.insert(*id, text) {
                    return Err(DocumentRankError::LexicalIndexCapacity);
                }
            }
            self.lexical = Some(idx);
        }
        self.lexical
            .as_ref()
            .ok_or(DocumentRankError::LexicalIndexCapacity)
    }

    fn lexical_rank(&mut self, query: &str, k: usize) -> Result<Vec<Scored>, DocumentRankError> {
        let prf = self.config.prf;
        let n_docs = self.docs.len();
        let first = self
            .lexical_index()?
            .search(query, k.max(prf.map_or(0, |p| p.fb_docs)));
        let Some(p) = prf else {
            return Ok(first.into_iter().take(k).collect());
        };
        if first.is_empty() || p.fb_docs == 0 || p.fb_terms == 0 {
            return Ok(first.into_iter().take(k).collect());
        }
        // Relevance model: P(t|R) ∝ Σ_d P(t|d)·score(d) over the feedback docs.
        let fb: Vec<Scored> = first.iter().take(p.fb_docs).copied().collect();
        let total: f32 = fb
            .iter()
            .map(|s| s.score.max(0.0))
            .sum::<f32>()
            .max(f32::MIN_POSITIVE);
        let mut rm: BTreeMap<String, f32> = BTreeMap::new();
        for s in &fb {
            let toks = bm25_tokenize(&self.docs[&s.id]);
            if toks.is_empty() {
                continue;
            }
            let w = s.score.max(0.0) / total / toks.len() as f32;
            for t in toks {
                *rm.entry(t).or_insert(0.0) += w;
            }
        }
        let max_df = (p.max_df_ratio * n_docs as f32).max(1.0) as usize;
        let idx = self.lexical_index()?;
        let mut cands: Vec<(String, f32)> = rm
            .into_iter()
            .filter(|(t, _)| idx.doc_freq(t) <= max_df)
            .collect();
        cands.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(core::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        cands.truncate(p.fb_terms);
        let exp_sum: f32 = cands
            .iter()
            .map(|c| c.1)
            .sum::<f32>()
            .max(f32::MIN_POSITIVE);
        let q: BTreeSet<String> = bm25_tokenize(query).into_iter().collect();
        let mut terms: Vec<(String, f32)> = q
            .iter()
            .map(|t| (t.clone(), p.orig_weight / q.len().max(1) as f32))
            .collect();
        terms.extend(
            cands
                .into_iter()
                .map(|(t, w)| (t, (1.0 - p.orig_weight) * w / exp_sum)),
        );
        Ok(self.lexical_index()?.search_weighted(&terms, k))
    }

    fn dense_rank(&mut self, query: &str, k: usize) -> Result<Vec<Scored>, DocumentRankError> {
        let q = checked_embedding(&mut self.encoder, self.dimension, query)?;
        // A zero embedding has no direction and therefore provides no dense evidence.
        if q.iter().all(|x| *x == 0.0) {
            return Ok(Vec::new());
        }
        let mut scored: Vec<Scored> = self
            .vectors
            .iter()
            .filter(|(_, v)| v.iter().any(|x| *x != 0.0))
            .map(|(id, v)| Scored {
                id: *id,
                score: vector::dot(&q, v),
            })
            .collect();
        sort_scored(&mut scored);
        scored.truncate(k);
        Ok(scored)
    }

    /// The top-`k` live documents for `query` under the configured [`RankMode`], score-descending
    /// with an ascending-id tie-break. A flat ranking: no causal expansion, no token budget.
    pub fn rank(&mut self, query: &str, k: usize) -> Result<Vec<Scored>, DocumentRankError> {
        if k == 0 || self.docs.is_empty() {
            return Ok(Vec::new());
        }
        match self.config.mode {
            RankMode::Lexical => self.lexical_rank(query, k),
            RankMode::Dense => self.dense_rank(query, k),
            RankMode::Fused { alpha, pool } => {
                // At the endpoints, neither unused scores nor candidates may influence
                // the result. In particular, lexical-only cannot pad a short ranking.
                if !(0.0..=1.0).contains(&alpha) {
                    return Err(DocumentRankError::InvalidFusionWeight);
                }
                if alpha == 0.0 {
                    return self.lexical_rank(query, k);
                }
                if alpha == 1.0 {
                    return self.dense_rank(query, k);
                }
                let pool = pool.max(k);
                let lex = minmax(&self.lexical_rank(query, pool)?);
                let den = minmax(&self.dense_rank(query, pool)?);
                let ids: BTreeSet<u64> = lex.keys().chain(den.keys()).copied().collect();
                let mut fused: Vec<Scored> = ids
                    .into_iter()
                    .map(|id| Scored {
                        id,
                        score: (1.0 - alpha) * lex.get(&id).copied().unwrap_or(0.0)
                            + alpha * den.get(&id).copied().unwrap_or(0.0),
                    })
                    .collect();
                sort_scored(&mut fused);
                fused.truncate(k);
                Ok(fused)
            }
        }
    }
}

fn compare_scored(a: &Scored, b: &Scored) -> std::cmp::Ordering {
    b.score
        .partial_cmp(&a.score)
        .unwrap_or(core::cmp::Ordering::Equal)
        .then(a.id.cmp(&b.id))
}

fn sort_scored(v: &mut [Scored]) {
    v.sort_by(compare_scored);
}

fn minmax(r: &[Scored]) -> BTreeMap<u64, f32> {
    let (lo, hi) = r
        .iter()
        .fold((f32::INFINITY, f32::NEG_INFINITY), |(l, h), s| {
            (l.min(s.score), h.max(s.score))
        });
    let span = hi - lo;
    r.iter()
        .map(|s| {
            (
                s.id,
                if span > 0.0 {
                    (s.score - lo) / span
                } else {
                    1.0
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retrieval::{CcosEncoder, SemanticRetriever};

    fn corpus() -> Vec<String> {
        [
            "database connection timeout retry backoff",
            "cooking pasta with tomato sauce and basil",
            "network socket timeout errors on reconnect",
            "tomato basil soup recipe",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    fn mem(mode: RankMode, prf: Option<PrfConfig>) -> DocumentMemory<CcosEncoder> {
        let c = corpus();
        let mut m = DocumentMemory::new(
            CcosEncoder::fit(&c, 64),
            DocRankConfig {
                mode,
                prf,
                ..Default::default()
            },
        );
        for (i, d) in c.iter().enumerate() {
            m.upsert(i as u64, d).unwrap();
        }
        m
    }

    fn ids(v: &[Scored]) -> Vec<u64> {
        v.iter().map(|s| s.id).collect()
    }

    #[test]
    fn ranks_every_matching_document_not_one_region() {
        let mut m = mem(RankMode::Lexical, None);
        let r = ids(&m.rank("timeout", 10).unwrap());
        assert_eq!(r.len(), 2);
        assert!(r.contains(&0) && r.contains(&2));
        assert_eq!(ids(&m.rank("pasta sauce", 1).unwrap()), vec![1]);
    }

    #[test]
    fn lexical_matches_plain_bm25() {
        let c = corpus();
        let mut b = crate::retrieval::Bm25Index::new(1.2, 0.75);
        for (i, d) in c.iter().enumerate() {
            b.add(i as u64, d);
        }
        let mut m = mem(RankMode::Lexical, None);
        assert_eq!(
            m.rank("tomato timeout", 10).unwrap(),
            b.search("tomato timeout", 10)
        );
    }

    #[test]
    fn lexical_and_fused_feedback_survive_incremental_mutation() {
        let config_prf = PrfConfig {
            fb_docs: 3,
            fb_terms: 5,
            orig_weight: 0.6,
            max_df_ratio: 0.8,
        };
        let texts = corpus();
        let states = [
            (10, texts[0].as_str()),
            (2, texts[1].as_str()),
            (7, texts[2].as_str()),
            (4, texts[3].as_str()),
        ];
        for mode in [
            RankMode::Lexical,
            RankMode::Fused {
                alpha: 0.55,
                pool: 8,
            },
        ] {
            let config = DocRankConfig {
                mode,
                prf: Some(config_prf),
                ..Default::default()
            };
            let mut active = DocumentMemory::new(CcosEncoder::fit(&texts, 64), config);
            let mut live: BTreeMap<u64, &str> = BTreeMap::new();
            for (id, text) in states {
                active.upsert(id, text).unwrap();
                live.insert(id, text);
            }
            // Build the mutable lexical cache before mutations.
            active.rank("timeout tomato", 4).unwrap();
            for (id, body) in [
                (2, None),
                (1, Some("tomato timeout basil")),
                (10, Some("")),
                (4, Some("socket retry tomato")),
                (99, None),
                (7, None),
                (2, Some("network basil")),
            ] {
                if let Some(text) = body {
                    active.upsert(id, text).unwrap();
                    live.insert(id, text);
                } else {
                    assert_eq!(active.delete(id), live.remove(&id).is_some());
                }
                let mut fresh = DocumentMemory::new(CcosEncoder::fit(&texts, 64), config);
                for (&id, &text) in &live {
                    fresh.upsert(id, text).unwrap();
                }
                for q in ["timeout tomato", "basil soup", "network", "missing", ""] {
                    for k in [1, 4, 10] {
                        let exact = |scores: Vec<Scored>| {
                            scores
                                .into_iter()
                                .map(|s| (s.id, s.score.to_bits()))
                                .collect::<Vec<_>>()
                        };
                        assert_eq!(
                            exact(active.rank(q, k).unwrap()),
                            exact(fresh.rank(q, k).unwrap())
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn affected_cache_inconsistency_rebuilds_from_authoritative_documents() {
        for fault in 0..5 {
            let mut active = mem(
                RankMode::Lexical,
                Some(PrfConfig {
                    fb_docs: 2,
                    fb_terms: 4,
                    orig_weight: 0.6,
                    max_df_ratio: 1.0,
                }),
            );
            active.rank("timeout tomato", 10).unwrap();
            let index = active.lexical.as_mut().unwrap();
            match fault {
                0 => {
                    index.postings.remove("timeout");
                }
                1 => {
                    index.postings.get_mut("timeout").unwrap()[0].1 += 1;
                }
                2 => {
                    index.total_len = 0;
                }
                3 => {
                    index.document_count = 0;
                }
                4 => {
                    let p = index.postings.get_mut("timeout").unwrap();
                    p.push((9, 1, 1));
                }
                _ => unreachable!(),
            }
            if fault == 4 {
                active.upsert(9, "timeout").unwrap();
            } else if fault == 1 {
                assert!(active.delete(0));
            } else {
                active.upsert(0, "fresh pump pressure").unwrap();
            }
            assert!(active.lexical.is_none(), "fault {fault}");
            let texts = corpus();
            let mut fresh = DocumentMemory::new(CcosEncoder::fit(&texts, 64), active.config);
            for (&id, text) in &active.docs {
                fresh.upsert(id, text).unwrap();
            }
            for q in ["timeout tomato", "fresh pressure", "pump", "", "pasta"] {
                assert_eq!(
                    active
                        .rank(q, 10)
                        .unwrap()
                        .iter()
                        .map(|s| (s.id, s.score.to_bits()))
                        .collect::<Vec<_>>(),
                    fresh
                        .rank(q, 10)
                        .unwrap()
                        .iter()
                        .map(|s| (s.id, s.score.to_bits()))
                        .collect::<Vec<_>>(),
                    "fault {fault}, query {q}"
                );
            }
        }
    }

    #[test]
    fn count_mismatch_without_mutation_discards_cache_before_ranking() {
        let mut active = mem(RankMode::Lexical, None);
        let expected = active.rank("timeout tomato", 10).unwrap();
        active.lexical.as_mut().unwrap().document_count += 1;
        assert_eq!(active.rank("timeout tomato", 10).unwrap(), expected);
        assert_eq!(
            active.lexical.as_ref().unwrap().document_count,
            active.docs.len()
        );
    }

    #[test]
    fn dense_uses_the_injected_encoder_like_a_dense_baseline() {
        let c = corpus();
        let mut base = SemanticRetriever::new(CcosEncoder::fit(&c, 64));
        for (i, d) in c.iter().enumerate() {
            base.index_text(i as u64, d).unwrap();
        }
        let mut m = mem(RankMode::Dense, None);
        assert_eq!(
            ids(&m.rank("basil tomato", 4).unwrap()),
            ids(&base.retrieve("basil tomato", 4))
        );
    }

    #[test]
    fn fused_endpoints_reduce_to_each_side() {
        let q = "timeout reconnect";
        let lex = ids(&mem(RankMode::Lexical, None).rank(q, 4).unwrap());
        let f0 = ids(&mem(
            RankMode::Fused {
                alpha: 0.0,
                pool: 10,
            },
            None,
        )
        .rank(q, 2)
        .unwrap());
        assert_eq!(f0, lex[..2].to_vec());
        let den = ids(&mem(RankMode::Dense, None).rank(q, 1).unwrap());
        assert_eq!(
            ids(&mem(
                RankMode::Fused {
                    alpha: 1.0,
                    pool: 10
                },
                None
            )
            .rank(q, 1)
            .unwrap()),
            den
        );
    }

    struct ZeroAwareEncoder;

    impl Encoder for ZeroAwareEncoder {
        fn embedding_dim(&self) -> usize {
            2
        }

        fn encode(&mut self, text: &str) -> Vec<f32> {
            match text {
                "positive" | "vector query" => vec![1.0, 0.0],
                "negative" => vec![-1.0, 0.0],
                "orthogonal" => vec![0.0, 1.0],
                _ => vec![0.0, 0.0],
            }
        }
    }

    fn zero_aware(mode: RankMode) -> DocumentMemory<ZeroAwareEncoder> {
        let mut m = DocumentMemory::new(
            ZeroAwareEncoder,
            DocRankConfig {
                mode,
                ..Default::default()
            },
        );
        m.upsert(1, "positive").unwrap();
        m.upsert(2, "negative").unwrap();
        m.upsert(3, "orthogonal").unwrap();
        m.upsert(4, "lexical only").unwrap();
        m
    }

    #[test]
    fn zero_query_abstains_in_dense_and_does_not_pad_fused() {
        assert!(zero_aware(RankMode::Dense)
            .rank("unknown", 10)
            .unwrap()
            .is_empty());
        let mut fused = zero_aware(RankMode::Fused {
            alpha: 0.5,
            pool: 10,
        });
        assert!(fused.rank("unknown", 10).unwrap().is_empty());
        assert_eq!(ids(&fused.rank("lexical", 10).unwrap()), vec![4]);
    }

    #[test]
    fn zero_document_does_not_outrank_negative_direction() {
        let mut dense = zero_aware(RankMode::Dense);
        let ranking = dense.rank("vector query", 10).unwrap();
        assert_eq!(ids(&ranking), vec![1, 3, 2]);
        assert_eq!(
            ranking.iter().map(|s| s.score).collect::<Vec<_>>(),
            vec![1.0, 0.0, -1.0]
        );
        dense.upsert(1, "now a zero embedding").unwrap();
        assert_eq!(ids(&dense.rank("vector query", 10).unwrap()), vec![3, 2]);
    }

    #[test]
    fn fused_endpoints_preserve_full_ranking_and_scores_without_padding() {
        let queries = ["positive", "lexical", "unknown", "vector query"];
        for query in queries {
            for k in [0, 1, 2, 10] {
                for (alpha, mode) in [(0.0, RankMode::Lexical), (1.0, RankMode::Dense)] {
                    let expected = zero_aware(mode).rank(query, k).unwrap();
                    let actual = zero_aware(RankMode::Fused { alpha, pool: 10 })
                        .rank(query, k)
                        .unwrap();
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    struct InvalidEncoder;

    impl Encoder for InvalidEncoder {
        fn embedding_dim(&self) -> usize {
            2
        }

        fn encode(&mut self, text: &str) -> Vec<f32> {
            match text {
                "short" => vec![1.0],
                "long" => vec![1.0, 0.0, 0.0],
                "nan" => vec![f32::NAN, 1.0],
                "inf" => vec![f32::INFINITY, 0.0],
                "huge" => vec![f32::MAX, 0.0],
                "tiny" => vec![f32::MIN_POSITIVE, 0.0],
                "zero" => vec![0.0, 0.0],
                _ => vec![1.0, 0.0],
            }
        }
    }

    #[test]
    fn invalid_embeddings_refuse_reads_and_writes_atomically() {
        for mode in [
            RankMode::Dense,
            RankMode::Fused {
                alpha: 0.5,
                pool: 10,
            },
        ] {
            let mut m = DocumentMemory::new(
                InvalidEncoder,
                DocRankConfig {
                    mode,
                    ..Default::default()
                },
            );
            m.upsert(1, "valid").unwrap();
            let baseline = m.rank("valid", 10).unwrap();
            for malformed in ["short", "long", "nan", "inf"] {
                let error = if malformed == "short" || malformed == "long" {
                    DocumentRankError::DimensionMismatch {
                        expected: 2,
                        actual: if malformed == "short" { 1 } else { 3 },
                    }
                } else {
                    DocumentRankError::NonFiniteEmbedding
                };
                assert_eq!(m.upsert(1, malformed), Err(error.clone()));
                assert_eq!(m.upsert(2, malformed), Err(error.clone()));
                assert_eq!(m.rank(malformed, 10), Err(error));
                assert_eq!(m.len(), 1);
                assert_eq!(m.rank("valid", 10).unwrap(), baseline);
            }
        }
    }

    struct FallibleEncoder;

    impl Encoder for FallibleEncoder {
        fn embedding_dim(&self) -> usize {
            2
        }
        fn encode(&mut self, _text: &str) -> Vec<f32> {
            panic!("checked call must not use the legacy method");
        }
        fn try_encode(&mut self, text: &str) -> Result<Vec<f32>, EncodingError> {
            if text == "unavailable" {
                Err(EncodingError::BackendFailure)
            } else {
                Ok(vec![1.0, 0.0])
            }
        }
    }

    #[test]
    fn backend_error_remains_distinct_from_zero_and_preserves_index() {
        let mut m = DocumentMemory::new(
            FallibleEncoder,
            DocRankConfig {
                mode: RankMode::Dense,
                ..Default::default()
            },
        );
        m.upsert(1, "valid").unwrap();
        let baseline = m.rank("valid", 10).unwrap();
        let error = DocumentRankError::Encoding(EncodingError::BackendFailure);
        assert_eq!(m.upsert(1, "unavailable"), Err(error.clone()));
        assert_eq!(m.upsert(2, "unavailable"), Err(error.clone()));
        assert_eq!(m.rank("unavailable", 10), Err(error));
        assert_eq!(m.len(), 1);
        assert_eq!(m.rank("valid", 10).unwrap(), baseline);
    }

    #[test]
    fn extreme_finite_vectors_keep_direction_and_zero_is_distinct() {
        let mut m = DocumentMemory::new(
            InvalidEncoder,
            DocRankConfig {
                mode: RankMode::Dense,
                ..Default::default()
            },
        );
        m.upsert(1, "huge").unwrap();
        m.upsert(2, "tiny").unwrap();
        m.upsert(3, "zero").unwrap();
        for query in ["huge", "tiny", "valid"] {
            assert_eq!(
                m.rank(query, 10).unwrap(),
                vec![Scored { id: 1, score: 1.0 }, Scored { id: 2, score: 1.0 },]
            );
        }
        assert!(m.rank("zero", 10).unwrap().is_empty());
    }

    #[test]
    fn lexical_endpoints_do_not_require_encoder_output() {
        for mode in [
            RankMode::Lexical,
            RankMode::Fused {
                alpha: 0.0,
                pool: 10,
            },
        ] {
            let mut m = DocumentMemory::new(
                InvalidEncoder,
                DocRankConfig {
                    mode,
                    ..Default::default()
                },
            );
            m.upsert(1, "nan").unwrap();
            assert_eq!(ids(&m.rank("nan", 10).unwrap()), vec![1]);
        }
        let mut m = DocumentMemory::new(
            InvalidEncoder,
            DocRankConfig {
                mode: RankMode::Fused {
                    alpha: f32::NAN,
                    pool: 10,
                },
                ..Default::default()
            },
        );
        assert_eq!(
            m.upsert(1, "valid"),
            Err(DocumentRankError::InvalidFusionWeight)
        );
        assert!(m.is_empty());
    }

    #[test]
    fn delete_and_replace_take_effect_and_refresh_statistics() {
        let mut m = mem(RankMode::Lexical, None);
        assert!(m.delete(0));
        assert!(!m.delete(0));
        assert_eq!(ids(&m.rank("timeout", 10).unwrap()), vec![2]);
        m.upsert(2, "nothing relevant here").unwrap();
        assert!(m.rank("timeout", 10).unwrap().is_empty());
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn prf_expands_with_feedback_terms_and_is_deterministic() {
        let prf = PrfConfig {
            fb_docs: 1,
            fb_terms: 3,
            orig_weight: 0.5,
            max_df_ratio: 1.0,
        };
        let mut m = mem(RankMode::Lexical, Some(prf));
        // "pasta" only hits doc 1; feedback terms (tomato/basil) pull in doc 3 as well.
        let r = m.rank("pasta", 10).unwrap();
        assert_eq!(ids(&r)[0], 1);
        assert!(ids(&r).contains(&3));
        assert_eq!(r, m.rank("pasta", 10).unwrap());
    }

    #[test]
    fn empty_and_zero_k() {
        let mut m = DocumentMemory::new(CcosEncoder::fit(&corpus(), 64), DocRankConfig::default());
        assert!(m.rank("x", 5).unwrap().is_empty());
        let mut m = mem(RankMode::Lexical, None);
        assert!(m.rank("timeout", 0).unwrap().is_empty());
    }
}

#[cfg(test)]
mod original_text_tests {
    use super::*;
    struct Lexical;
    impl Encoder for Lexical {
        fn embedding_dim(&self) -> usize {
            1
        }
        fn encode(&mut self, _: &str) -> Vec<f32> {
            vec![1.0]
        }
    }

    #[test]
    fn text_tracks_the_exact_live_document() {
        let mut memory = DocumentMemory::new(
            Lexical,
            DocRankConfig {
                mode: RankMode::Lexical,
                ..DocRankConfig::default()
            },
        );
        assert_eq!(memory.text(10), None);
        memory.upsert(10, "équipement A\n").unwrap();
        assert_eq!(memory.text(10), Some("équipement A\n"));
        memory.upsert(10, "équipement B").unwrap();
        assert_eq!(memory.text(10), Some("équipement B"));
        assert!(memory.delete(10));
        assert_eq!(memory.text(10), None);
    }
}
