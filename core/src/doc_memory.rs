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
//! and replacements take effect immediately (the lexical index is rebuilt lazily on the next query,
//! so corpus statistics never include removed text). No governance (tenant, ACL, lineage) is applied
//! here; callers must filter the corpus they insert.

use crate::retrieval::{bm25_tokenize, vector, Bm25Index, Encoder, EncodingError, Scored};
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

/// A document encoder returned an invalid embedding or scoring configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentRankError {
    Encoding(EncodingError),
    EmptyDimension,
    DimensionMismatch { expected: usize, actual: usize },
    NonFiniteEmbedding,
    InvalidFusionWeight,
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

/// A flat, deterministic document store that ranks its documents for a query.
pub struct DocumentMemory<E: Encoder> {
    encoder: E,
    dimension: usize,
    config: DocRankConfig,
    docs: BTreeMap<u64, String>,
    vectors: BTreeMap<u64, Vec<f32>>,
    lexical: Option<Bm25Index>,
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
        self.docs.insert(id, text.to_string());
        self.lexical = None;
        Ok(())
    }

    /// Remove document `id`; returns whether it was present.
    pub fn delete(&mut self, id: u64) -> bool {
        self.vectors.remove(&id);
        let hit = self.docs.remove(&id).is_some();
        if hit {
            self.lexical = None;
        }
        hit
    }

    fn lexical_index(&mut self) -> &Bm25Index {
        if self.lexical.is_none() {
            let mut idx = Bm25Index::new(self.config.k1, self.config.b);
            for (id, text) in &self.docs {
                idx.add(*id, text);
            }
            self.lexical = Some(idx);
        }
        self.lexical.as_ref().expect("built above")
    }

    fn lexical_rank(&mut self, query: &str, k: usize) -> Vec<Scored> {
        let prf = self.config.prf;
        let n_docs = self.docs.len();
        let first = self
            .lexical_index()
            .search(query, k.max(prf.map_or(0, |p| p.fb_docs)));
        let Some(p) = prf else {
            return first.into_iter().take(k).collect();
        };
        if first.is_empty() || p.fb_docs == 0 || p.fb_terms == 0 {
            return first.into_iter().take(k).collect();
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
        let idx = self.lexical_index();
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
        self.lexical_index().search_weighted(&terms, k)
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
            RankMode::Lexical => Ok(self.lexical_rank(query, k)),
            RankMode::Dense => self.dense_rank(query, k),
            RankMode::Fused { alpha, pool } => {
                // At the endpoints, neither unused scores nor candidates may influence
                // the result. In particular, lexical-only cannot pad a short ranking.
                if !(0.0..=1.0).contains(&alpha) {
                    return Err(DocumentRankError::InvalidFusionWeight);
                }
                if alpha == 0.0 {
                    return Ok(self.lexical_rank(query, k));
                }
                if alpha == 1.0 {
                    return self.dense_rank(query, k);
                }
                let pool = pool.max(k);
                let lex = minmax(&self.lexical_rank(query, pool));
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

fn sort_scored(v: &mut [Scored]) {
    v.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(core::cmp::Ordering::Equal)
            .then(a.id.cmp(&b.id))
    });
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
        let mut b = Bm25Index::new(1.2, 0.75);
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
