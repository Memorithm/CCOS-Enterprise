//! # Governed document memory
//!
//! Puts Core [`DocumentMemory`] (BM25 / dense / fused, the path measured by the BEIR campaigns)
//! behind the Enterprise governed recall path. Closes the "front 3" gap of
//! `docs/roadmap/2026-10-28-fronts-map.md`: until now `DocumentMemory` was only reachable from
//! campaign examples.
//!
//! Contracts:
//! * **Tenant + space isolation first.** Every write and query carries a [`TenantScope`]; each
//!   `(tenant, space)` pair owns its own `DocumentMemory` (own BM25 statistics, own vectors). A
//!   query can only reach the spaces of its explicit [`MemoryLoadout`] inside its own tenant.
//! * **Identity preserved.** Results are [`GovernedMemoryObservation`]s keyed by the CCOS
//!   [`MemoryAssetId`], so they must still pass `admit_governed_recall` (trust, lineage,
//!   quarantine) before reaching a context. Scores are ordering data only, never authority.
//! * **Fail-closed ingest.** Blank text is rejected. An optional [`IngestGuard`] wraps a calibrated
//!   Core [`ConformalGuard`] over an injected nonconformity scorer; flagged documents are refused
//!   and never indexed. An uncalibrated guard (threshold `+inf`, Core's fail-open state) is
//!   rejected at construction instead of silently accepting everything.
//! * **No persistence here.** The index is in-memory and rebuilt from governed assets
//!   (`RecoveredGovernedMemory::rebuild_document_index` in the provider adapter); no separate
//!   on-disk index format exists.
//!
//! Cross-space merge: each space ranks independently (fused scores are min-max normalised per
//! space), then candidates are merged by score desc, asset id asc. With a single-space loadout the
//! ranking is exactly `DocumentMemory::rank` (parity test).

use std::collections::BTreeMap;
use std::fmt;

use ccos_core::conformal::ConformalGuard;
use ccos_core::doc_memory::{DocRankConfig, DocumentMemory, DocumentRankError};
use ccos_core::retrieval::Encoder;
use ccos_enterprise_memory::{
    GovernedMemoryObservation, MemoryAssetId, MemoryError, MemoryLoadout, MemorySpace,
};
use ccos_enterprise_tenancy::{TenantId, TenantScope};

/// One document to index under a governed asset identity.
#[derive(Debug, Clone, Copy)]
pub struct GovernedDocumentWrite<'a> {
    pub asset_id: &'a MemoryAssetId,
    pub space: &'a MemorySpace,
    pub text: &'a str,
}

/// A text query over an explicit loadout.
#[derive(Debug, Clone, Copy)]
pub struct DocumentRecallQuery<'a> {
    pub text: &'a str,
    pub k: usize,
    pub loadout: &'a MemoryLoadout,
}

/// Nonconformity score of a document at ingest (higher = more anomalous), e.g. an injection
/// classifier probability. Must be calibrated on the same scale as the guard.
pub trait IngestScorer {
    fn nonconformity(&mut self, text: &str) -> f64;
}

impl<F: FnMut(&str) -> f64> IngestScorer for F {
    fn nonconformity(&mut self, text: &str) -> f64 {
        self(text)
    }
}

/// A calibrated conformal check applied before indexing.
pub struct IngestGuard<S: IngestScorer> {
    guard: ConformalGuard,
    scorer: S,
}

impl<S: IngestScorer> IngestGuard<S> {
    /// Refuses an uncalibrated guard (too few benign samples => `+inf` threshold => fail-open).
    pub fn new(guard: ConformalGuard, scorer: S) -> Result<Self, DocumentMemoryError> {
        if !guard.threshold().is_finite() {
            return Err(DocumentMemoryError::UncalibratedGuard);
        }
        Ok(Self { guard, scorer })
    }

    pub fn alarm_bound(&self) -> f64 {
        self.guard.alarm_bound()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DocumentMemoryError {
    Memory(MemoryError),
    Ranking(DocumentRankError),
    EmptyDocument,
    EmptyQuery,
    UncalibratedGuard,
    /// The ingest guard flagged the document; it was not indexed.
    Flagged {
        score: f64,
        threshold: f64,
    },
}

impl fmt::Display for DocumentMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(e) => write!(f, "{e}"),
            Self::Ranking(e) => write!(f, "document ranking: {e}"),
            Self::EmptyDocument => write!(f, "document text must not be blank"),
            Self::EmptyQuery => write!(f, "query text must not be blank"),
            Self::UncalibratedGuard => {
                write!(f, "ingest guard is not calibrated (fail-open refused)")
            }
            Self::Flagged { score, threshold } => {
                write!(
                    f,
                    "ingest guard flagged document: score {score} > threshold {threshold}"
                )
            }
        }
    }
}

impl std::error::Error for DocumentMemoryError {}

impl From<MemoryError> for DocumentMemoryError {
    fn from(e: MemoryError) -> Self {
        Self::Memory(e)
    }
}

impl From<DocumentRankError> for DocumentMemoryError {
    fn from(error: DocumentRankError) -> Self {
        Self::Ranking(error)
    }
}

struct Partition<E: Encoder> {
    memory: DocumentMemory<E>,
    by_asset: BTreeMap<MemoryAssetId, u64>,
    by_slot: BTreeMap<u64, MemoryAssetId>,
    next: u64,
}

impl<E: Encoder> Partition<E> {
    fn new(encoder: E, config: DocRankConfig) -> Self {
        Self {
            memory: DocumentMemory::new(encoder, config),
            by_asset: BTreeMap::new(),
            by_slot: BTreeMap::new(),
            next: 0,
        }
    }

    fn upsert(&mut self, write: GovernedDocumentWrite<'_>) -> Result<(), DocumentMemoryError> {
        if let Some(&slot) = self.by_asset.get(write.asset_id) {
            self.memory.upsert(slot, write.text)?;
        } else {
            let slot = self.next;
            let next = slot.checked_add(1).ok_or(DocumentMemoryError::Memory(
                MemoryError::InvalidConfiguration("document slot overflow"),
            ))?;
            // No identity, payload, or slot changes until the embedding was admitted.
            self.memory.upsert(slot, write.text)?;
            self.by_asset.insert(write.asset_id.clone(), slot);
            self.by_slot.insert(slot, write.asset_id.clone());
            self.next = next;
        }
        Ok(())
    }
}

/// Tenant/space-partitioned `DocumentMemory`. `make_encoder` builds the (identical) encoder for
/// each new partition, so a fitted campaign encoder can be injected unchanged.
pub struct GovernedDocumentMemory<E: Encoder, F: Fn() -> E, S: IngestScorer = fn(&str) -> f64> {
    make_encoder: F,
    config: DocRankConfig,
    guard: Option<IngestGuard<S>>,
    partitions: BTreeMap<(TenantId, MemorySpace), Partition<E>>,
}

impl<E: Encoder, F: Fn() -> E> GovernedDocumentMemory<E, F> {
    pub fn new(make_encoder: F, config: DocRankConfig) -> Self {
        Self {
            make_encoder,
            config,
            guard: None,
            partitions: BTreeMap::new(),
        }
    }
}

impl<E: Encoder, F: Fn() -> E, S: IngestScorer> GovernedDocumentMemory<E, F, S> {
    pub fn with_guard(make_encoder: F, config: DocRankConfig, guard: IngestGuard<S>) -> Self {
        Self {
            make_encoder,
            config,
            guard: Some(guard),
            partitions: BTreeMap::new(),
        }
    }

    /// Insert or replace a document. Guard runs before any state change.
    pub fn insert_document(
        &mut self,
        scoped: TenantScope<GovernedDocumentWrite<'_>>,
    ) -> Result<(), DocumentMemoryError> {
        let w = scoped.inner;
        w.space.validate()?;
        if w.text.trim().is_empty() {
            return Err(DocumentMemoryError::EmptyDocument);
        }
        if let Some(g) = self.guard.as_mut() {
            let score = g.scorer.nonconformity(w.text);
            if score.is_nan() || g.guard.flags(score) {
                return Err(DocumentMemoryError::Flagged {
                    score,
                    threshold: g.guard.threshold(),
                });
            }
        }
        let key = (scoped.tenant, w.space.clone());
        match self.partitions.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut entry) => entry.get_mut().upsert(w),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut partition = Partition::new((self.make_encoder)(), self.config);
                partition.upsert(w)?;
                entry.insert(partition);
                Ok(())
            }
        }
    }

    /// Extend a derived lexical index only when each existing partition is an exact,
    /// ordered prefix of the complete newly admitted text population. No guard or
    /// encoder-backed ranking may reuse this path. The caller must discard this
    /// index on an insertion error and rebuild from the authoritative generation.
    /// A false return never mutates the index. This method does not grant authority.
    pub fn try_extend_lexical_projection(
        &mut self,
        tenant: &TenantId,
        writes: &[GovernedDocumentWrite<'_>],
    ) -> Result<bool, DocumentMemoryError> {
        if self.config.mode != ccos_core::doc_memory::RankMode::Lexical || self.guard.is_some() {
            return Ok(false);
        }
        let mut positions = BTreeMap::<&MemorySpace, u64>::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut pending = Vec::new();
        for (i, w) in writes.iter().enumerate() {
            w.space.validate()?;
            if w.text.trim().is_empty() || !seen.insert(w.asset_id) {
                return Ok(false);
            }
            let slot = positions.entry(w.space).or_default();
            if let Some(partition) = self.partitions.get(&(tenant.clone(), w.space.clone())) {
                if *slot < partition.next {
                    if partition.by_slot.get(slot) != Some(w.asset_id)
                        || partition.by_asset.get(w.asset_id) != Some(slot)
                        || partition.memory.text(*slot) != Some(w.text)
                    {
                        return Ok(false);
                    }
                } else {
                    pending.push(i);
                }
            } else {
                pending.push(i);
            }
            *slot = slot.checked_add(1).ok_or(DocumentMemoryError::Memory(
                MemoryError::InvalidConfiguration("document slot overflow"),
            ))?;
        }
        for ((owner, space), partition) in &self.partitions {
            if owner != tenant
                || u64::try_from(partition.memory.len()).ok() != Some(partition.next)
                || partition.by_slot.len() != partition.memory.len()
                || partition.by_asset.len() != partition.memory.len()
                || positions.get(space).copied().unwrap_or(0) < partition.next
            {
                return Ok(false);
            }
        }
        for i in pending {
            self.insert_document(TenantScope::new(tenant.clone(), writes[i]))?;
        }
        Ok(true)
    }

    /// Remove a document; returns whether it was present.
    pub fn delete_document(
        &mut self,
        tenant: &TenantId,
        space: &MemorySpace,
        asset_id: &MemoryAssetId,
    ) -> bool {
        let Some(p) = self.partitions.get_mut(&(tenant.clone(), space.clone())) else {
            return false;
        };
        match p.by_asset.remove(asset_id) {
            Some(slot) => {
                p.by_slot.remove(&slot);
                p.memory.delete(slot)
            }
            None => false,
        }
    }

    /// Live documents in one tenant space.
    pub fn len(&self, tenant: &TenantId, space: &MemorySpace) -> usize {
        self.partitions
            .get(&(tenant.clone(), space.clone()))
            .map_or(0, |p| p.memory.len())
    }

    /// Ranked observations over the loadout's spaces in the scoped tenant only. Output must still
    /// go through `admit_governed_recall`.
    pub fn recall_documents(
        &mut self,
        scoped: TenantScope<DocumentRecallQuery<'_>>,
    ) -> Result<Vec<GovernedMemoryObservation>, DocumentMemoryError> {
        let q = scoped.inner;
        if q.text.trim().is_empty() {
            return Err(DocumentMemoryError::EmptyQuery);
        }
        if q.k == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for space in q.loadout.spaces() {
            space.validate()?;
            let Some(p) = self
                .partitions
                .get_mut(&(scoped.tenant.clone(), space.clone()))
            else {
                continue;
            };
            for s in p.memory.rank(q.text, q.k)? {
                let asset_id = p
                    .by_slot
                    .get(&s.id)
                    .cloned()
                    .ok_or(DocumentMemoryError::Memory(
                        MemoryError::InvalidConfiguration("document slot without asset id"),
                    ))?;
                if p.by_asset.get(&asset_id) != Some(&s.id) {
                    return Err(DocumentMemoryError::Memory(
                        MemoryError::InvalidConfiguration("inconsistent document slot identity"),
                    ));
                }
                // Ranking and emitted evidence now reference the same stored text.
                // A missing payload is an index inconsistency, not empty evidence.
                let payload = p
                    .memory
                    .text(s.id)
                    .ok_or(DocumentMemoryError::Memory(
                        MemoryError::InvalidConfiguration("ranked document has no text"),
                    ))?
                    .as_bytes()
                    .to_vec();
                out.push(GovernedMemoryObservation {
                    asset_id,
                    space: space.clone(),
                    payload,
                    similarity: s.score,
                });
            }
        }
        out.sort_by(|a, b| {
            b.similarity
                .partial_cmp(&a.similarity)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.asset_id.cmp(&b.asset_id))
        });
        out.truncate(q.k);
        Ok(out)
    }
}

#[cfg(test)]
mod shared_text_tests {
    use super::*;
    use ccos_core::doc_memory::RankMode;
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
    fn inconsistent_slot_identity_fails_closed() {
        let tenant = TenantId::new("acme").unwrap();
        let asset = MemoryAssetId::new("a").unwrap();
        let other = MemoryAssetId::new("b").unwrap();
        let space = MemorySpace::Tenant;
        let mut memory = GovernedDocumentMemory::new(
            || Lexical,
            DocRankConfig {
                mode: RankMode::Lexical,
                ..Default::default()
            },
        );
        memory
            .insert_document(TenantScope::new(
                tenant.clone(),
                GovernedDocumentWrite {
                    asset_id: &asset,
                    space: &space,
                    text: "machine équipement",
                },
            ))
            .unwrap();
        memory
            .partitions
            .get_mut(&(tenant.clone(), space.clone()))
            .unwrap()
            .by_slot
            .insert(0, other);
        let loadout = ccos_enterprise_memory::MemoryLoadout::tenant_only();
        assert!(matches!(
            memory.recall_documents(TenantScope::new(
                tenant,
                DocumentRecallQuery {
                    text: "machine",
                    k: 1,
                    loadout: &loadout,
                }
            )),
            Err(DocumentMemoryError::Memory(
                MemoryError::InvalidConfiguration("inconsistent document slot identity")
            ))
        ));
    }
}

#[cfg(test)]
mod append_projection_tests {
    use super::*;
    use ccos_core::doc_memory::RankMode;
    struct Lexical;
    impl Encoder for Lexical {
        fn embedding_dim(&self) -> usize {
            1
        }
        fn encode(&mut self, _: &str) -> Vec<f32> {
            vec![1.0]
        }
    }

    fn rank(
        memory: &mut GovernedDocumentMemory<Lexical, impl Fn() -> Lexical>,
        tenant: &TenantId,
        spaces: &[MemorySpace],
        query: &str,
    ) -> Vec<(MemoryAssetId, Vec<u8>, u32)> {
        let loadout = MemoryLoadout::new(spaces.iter().cloned()).unwrap();
        memory
            .recall_documents(TenantScope::new(
                tenant.clone(),
                DocumentRecallQuery {
                    text: query,
                    k: 3,
                    loadout: &loadout,
                },
            ))
            .unwrap()
            .into_iter()
            .map(|r| (r.asset_id, r.payload, r.similarity.to_bits()))
            .collect()
    }

    #[test]
    fn exact_partition_prefix_matches_rebuild_after_many_appends_and_rejects_changes() {
        let tenant = TenantId::new("acme").unwrap();
        let other = TenantId::new("other").unwrap();
        let spaces = [MemorySpace::Tenant, MemorySpace::project("p1").unwrap()];
        let ids: Vec<_> = (0..256)
            .map(|i| MemoryAssetId::new(&format!("asset-{i}")).unwrap())
            .collect();
        let texts: Vec<_> = (0..256)
            .map(|i| format!("machine eau diagnostic groupe {}", i % 11))
            .collect();
        let writes: Vec<_> = (0..256)
            .map(|i| GovernedDocumentWrite {
                asset_id: &ids[i],
                space: &spaces[i % 2],
                text: &texts[i],
            })
            .collect();
        let mut memory = GovernedDocumentMemory::new(|| Lexical, DocRankConfig::default());
        for count in (8..=256).step_by(8) {
            assert!(memory
                .try_extend_lexical_projection(&tenant, &writes[..count])
                .unwrap());
            let mut fresh = GovernedDocumentMemory::new(|| Lexical, DocRankConfig::default());
            for w in &writes[..count] {
                fresh
                    .insert_document(TenantScope::new(tenant.clone(), *w))
                    .unwrap();
            }
            for q in ["machine", "groupe 7", "absent", "diagnostic eau"] {
                assert_eq!(
                    rank(&mut memory, &tenant, &spaces, q),
                    rank(&mut fresh, &tenant, &spaces, q)
                );
            }
        }
        let before = rank(&mut memory, &tenant, &spaces, "machine");
        let mut bad = writes.clone();
        bad.swap(0, 2);
        assert!(!memory.try_extend_lexical_projection(&tenant, &bad).unwrap());
        let mut bad = writes.clone();
        bad[1].text = "changed";
        assert!(!memory.try_extend_lexical_projection(&tenant, &bad).unwrap());
        assert!(!memory
            .try_extend_lexical_projection(&tenant, &writes[..255])
            .unwrap());
        let mut bad = writes.clone();
        bad.push(writes[0]);
        assert!(!memory.try_extend_lexical_projection(&tenant, &bad).unwrap());
        let mut bad = writes.clone();
        bad[0].space = &spaces[1];
        assert!(!memory.try_extend_lexical_projection(&tenant, &bad).unwrap());
        assert!(!memory
            .try_extend_lexical_projection(&other, &writes)
            .unwrap());
        assert_eq!(before, rank(&mut memory, &tenant, &spaces, "machine"));
        let mut dense = GovernedDocumentMemory::new(
            || Lexical,
            DocRankConfig {
                mode: RankMode::Dense,
                ..Default::default()
            },
        );
        assert!(!dense
            .try_extend_lexical_projection(&tenant, &writes)
            .unwrap());
    }
}
