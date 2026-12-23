//! Bounded, immutable recovery images for governed-only OctaSoma data.
//!
//! This is input replay, not serialization of opaque OctaSoma internals. The
//! caller supplies the complete ordered record set from an authoritative source.
//! It is not a checkpoint exporter for an arbitrary already-live adapter.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ccos_core::retrieval::Encoder;
use ccos_enterprise_docmemory::{
    DocumentMemoryError, GovernedDocumentMemory, GovernedDocumentWrite, IngestScorer,
};
use ccos_enterprise_memory::{
    encode_governed_memory_projection, AdmittedGovernedRecall, BudgetedMemoryRecall,
    GovernedMemoryContextAssembly, GovernedMemoryProjection, GovernedMemoryProjectionError,
    GovernedMemorySnapshot, GovernedRecallGateError, GovernedRecallTrustPolicy,
    GovernedSemanticMemoryProviderExt, MemoryAssetState, MemoryContextBudget, MemoryContextError,
    MemoryRecallBudgetError, MemoryValidationState,
};
use ccos_enterprise_tenancy::TenantScope;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{EnterpriseMemoryError, EnterpriseOctaSoma, GovernedMemoryWrite, MemoryAssetId};

pub const MAX_RECOVERY_IMAGE_BYTES: usize = 256 * 1024 * 1024;
const MAX_RECORDS: usize = 131_072;
const MAX_VECTOR_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROJECTOR_BYTES: usize = 32 * 1024 * 1024;
const FORMAT_VERSION: u32 = 1;
const PURGE_FORMAT_VERSION: u32 = 2;
// Deliberately fail closed across backend revisions; migration must be qualified.
const BACKEND_REVISION: &str = "2e2e0f1ed88d81675f301819529aeb3aa6053c72";

/// Exact replay configuration, also required independently by the restoring caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryConfig {
    pub dimension: usize,
    pub simhash_bits: usize,
    pub per_tenant_capacity: usize,
    pub seed: u64,
}

impl RecoveryConfig {
    fn validate(self) -> Result<(), RecoveryError> {
        if self.dimension == 0
            || self.dimension > 8192
            || self.simhash_bits == 0
            || self.simhash_bits > 4096
            || !self.simhash_bits.is_multiple_of(64)
            || self.per_tenant_capacity == 0
            || self.per_tenant_capacity > MAX_RECORDS
        {
            return Err(RecoveryError::Invalid("unsupported recovery configuration"));
        }
        let projector = self
            .dimension
            .checked_mul(self.simhash_bits)
            .and_then(|n| n.checked_mul(std::mem::size_of::<f32>()))
            .ok_or(RecoveryError::Limit("projector arithmetic"))?;
        if projector > MAX_PROJECTOR_BYTES {
            return Err(RecoveryError::Limit("projector bytes"));
        }
        Ok(())
    }
}

/// One original governed insertion, in original insertion order.
///
/// Space comes only from the canonical descriptor, never a provider label.
/// Logical forget retains payload and capacity. A physical tombstone retains only
/// its identity: empty embedding and payload with `forgotten = true`. Recovery
/// accepts that sentinel only for inactive governance and never inserts it into
/// the provider. Generation publication additionally preserves the purge floor.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryRecord {
    pub asset_id: MemoryAssetId,
    pub embedding: Vec<f32>,
    pub payload: Vec<u8>,
    pub forgotten: bool,
}

impl RecoveryRecord {
    pub fn physical_tombstone(asset_id: MemoryAssetId) -> Self {
        Self {
            asset_id,
            embedding: Vec::new(),
            payload: Vec::new(),
            forgotten: true,
        }
    }

    pub fn is_physically_purged(&self) -> bool {
        self.forgotten && self.embedding.is_empty() && self.payload.is_empty()
    }
}

#[derive(Debug)]
pub enum RecoveryError {
    Io { path: PathBuf, source: io::Error },
    Json(serde_json::Error),
    Projection(GovernedMemoryProjectionError),
    Provider(EnterpriseMemoryError),
    Budget(MemoryRecallBudgetError),
    Admission(GovernedRecallGateError),
    Invalid(&'static str),
    Limit(&'static str),
    DigestMismatch,
    GovernanceMismatch,
    ConfigurationMismatch,
    TenantMismatch,
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "recovery image {path:?}: {source}"),
            Self::Json(error) => write!(f, "recovery JSON: {error}"),
            Self::Projection(error) => write!(f, "recovery governance: {error}"),
            Self::Provider(error) => write!(f, "recovery provider: {error}"),
            Self::Budget(error) => write!(f, "recovery recall budget: {error}"),
            Self::Admission(error) => write!(f, "recovery admission: {error}"),
            Self::Invalid(detail) => write!(f, "invalid recovery image: {detail}"),
            Self::Limit(detail) => write!(f, "recovery resource limit: {detail}"),
            Self::DigestMismatch => {
                f.write_str("recovery image digest differs from expected receipt")
            }
            Self::GovernanceMismatch => {
                f.write_str("recovery image does not match current governance")
            }
            Self::ConfigurationMismatch => {
                f.write_str("recovery configuration differs from expected configuration")
            }
            Self::TenantMismatch => {
                f.write_str("recovery request tenant differs from authority tenant")
            }
        }
    }
}
impl std::error::Error for RecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json(error) => Some(error),
            Self::Projection(error) => Some(error),
            Self::Provider(error) => Some(error),
            Self::Budget(error) => Some(error),
            Self::Admission(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireImage {
    version: u32,
    backend_revision: String,
    config: RecoveryConfig,
    // A JSON string preserves the projection's exact canonical bytes, avoiding
    // a Value intermediate that could collapse duplicate authoritative keys.
    governance: String,
    records: Vec<WireRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecord {
    asset_id: String,
    // Preserve every finite f32 bit pattern, including signed zero/subnormals.
    embedding_bits: Vec<u32>,
    payload: Vec<u8>,
    forgotten: bool,
}

// Keep the existing wire schema, field order, and bit-preserving numeric
// representation. Only capture changes its ownership: no second population
// of payloads, identifiers, or converted embedding vectors is materialized.
#[derive(Serialize)]
struct BorrowedWireImage<'a> {
    version: u32,
    backend_revision: &'static str,
    config: RecoveryConfig,
    governance: &'a str,
    records: BorrowedWireRecords<'a>,
}

struct BorrowedWireRecords<'a>(&'a [RecoveryRecord]);
struct EmbeddingBits<'a>(&'a [f32]);

#[derive(Serialize)]
struct BorrowedWireRecord<'a> {
    asset_id: &'a str,
    embedding_bits: EmbeddingBits<'a>,
    payload: &'a [u8],
    forgotten: bool,
}

impl Serialize for EmbeddingBits<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for value in self.0 {
            seq.serialize_element(&value.to_bits())?;
        }
        seq.end()
    }
}

impl Serialize for BorrowedWireRecords<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for record in self.0 {
            seq.serialize_element(&BorrowedWireRecord {
                asset_id: record.asset_id.as_str(),
                embedding_bits: EmbeddingBits(&record.embedding),
                payload: &record.payload,
                forgotten: record.forgotten,
            })?;
        }
        seq.end()
    }
}

fn encode_recovery_wire(
    config: RecoveryConfig,
    governance: &str,
    records: &[RecoveryRecord],
) -> Result<Vec<u8>, serde_json::Error> {
    let wire = BorrowedWireImage {
        version: if records.iter().any(RecoveryRecord::is_physically_purged) {
            PURGE_FORMAT_VERSION
        } else {
            FORMAT_VERSION
        },
        backend_revision: BACKEND_REVISION,
        config,
        governance,
        records: BorrowedWireRecords(records),
    };
    let mut output = LimitedOutput(Vec::new());
    serde_json::to_writer(&mut output, &wire)?;
    Ok(output.0)
}

/// Validated immutable bytes plus their SHA-256 receipt.
///
/// The receipt must be retained by the caller's trusted publication mechanism.
/// A hash delivered beside attacker-controlled bytes is not authentication.
pub struct RecoveryImage {
    bytes: Vec<u8>,
    digest: [u8; 32],
}

impl RecoveryImage {
    /// Encode a complete ordered input set tied to exact current authority.
    ///
    /// Every descriptor needs one record and explicit trust metadata. No rows are
    /// silently dropped, including inactive and logically forgotten assets.
    ///
    /// ```no_run
    /// # use ccos_enterprise_memory::GovernedMemoryProjection;
    /// # use ccos_enterprise_octasoma::recovery::{RecoveryImage, RecoveryRecord, RecoveryConfig};
    /// # fn example(authority: &GovernedMemoryProjection, rows: &[RecoveryRecord], config: RecoveryConfig) -> Result<(), Box<dyn std::error::Error>> {
    /// let image = RecoveryImage::capture(authority, config, rows)?;
    /// let expected_digest = image.digest();
    /// image.write_new("/srv/ccos/recovery/generation-001.json")?;
    /// # let _ = expected_digest;
    /// # Ok(()) }
    /// ```
    pub fn capture(
        authority: &GovernedMemoryProjection,
        config: RecoveryConfig,
        records: &[RecoveryRecord],
    ) -> Result<Self, RecoveryError> {
        config.validate()?;
        let governance =
            encode_governed_memory_projection(authority).map_err(RecoveryError::Projection)?;
        validate_records(authority, config, records)?;
        let governance = std::str::from_utf8(&governance)
            .map_err(|_| RecoveryError::Invalid("non-UTF8 governance"))?;
        let bytes =
            encode_recovery_wire(config, governance, records).map_err(RecoveryError::Json)?;
        let digest = Sha256::digest(&bytes).into();
        Ok(Self { bytes, digest })
    }

    /// Borrow the exact immutable bytes; storage must not rewrite their formatting.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Digest of the entire image, binding metadata, configuration and ordered rows.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Create a new immutable generation file and synchronize file plus directory.
    ///
    /// The parent must already exist in a trusted directory. Existing files and
    /// dangling symlinks are never replaced. After any I/O error the file may be
    /// absent, partial, or complete but not acknowledged: do not advance a served
    /// generation pointer. This is not a multi-file transaction or a KMS layer.
    pub fn write_new(&self, path: impl AsRef<Path>) -> Result<(), RecoveryError> {
        self.write_new_with(path.as_ref(), |parent| File::open(parent)?.sync_all())
    }

    fn write_new_with(
        &self,
        path: &Path,
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), RecoveryError> {
        let name = path
            .file_name()
            .ok_or(RecoveryError::Invalid("image filename required"))?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::canonicalize(parent).map_err(|source| io_error(parent, source))?;
        let destination = parent.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&destination)
            .map_err(|source| io_error(&destination, source))?;
        file.write_all(&self.bytes)
            .and_then(|()| file.sync_all())
            .map_err(|source| io_error(&destination, source))?;
        sync_parent(&parent).map_err(|source| io_error(&parent, source))?;
        Ok(())
    }
}

struct LimitedOutput(Vec<u8>);
impl Write for LimitedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RECOVERY_IMAGE_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("recovery image byte limit exceeded"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Exact inventory of the currently eligible bootstrap corpus.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BootstrapDocumentInventory {
    pub documents: usize,
    pub utf8_bytes: usize,
    pub lexical_words: usize,
    pub accounting_units: usize,
}

/// Rebuilt governed indexes, paired with immutable exact authority.
///
/// No mutable backend or authority handle is exposed. Recall requires the caller
/// to supply current authority again, so an obsolete restored image fails rather
/// than silently recalling under a newer invalidation/loadout/trust snapshot.
pub struct RecoveredGovernedMemory {
    provider: EnterpriseOctaSoma,
    authority: GovernedMemorySnapshot,
    digest: [u8; 32],
    records: Vec<RecoveryRecord>,
}

/// A checked content identity, not an export of provider payloads. Scope and
/// loadout are derived from the exact selected generation, not caller labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAssetDigest {
    pub payload_sha256: [u8; 32],
    pub bootstrap: bool,
    pub on_demand: bool,
}

impl RecoveredGovernedMemory {
    /// Receipt identifying the complete recovered input generation.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Return digests only for requested non-forgotten, active, verified
    /// assets in a governed loadout. This metadata projection is intended to
    /// be built once per selected image; it does not authorize a request. No
    /// raw payload or embedding is exported and no trust is inferred from a
    /// hash. Reopening/advancing requires a separately checked identity.
    pub fn verified_asset_digests(
        &self,
        expected_tenant: &ccos_enterprise_tenancy::TenantId,
        expected_image: [u8; 32],
        requested: &BTreeSet<MemoryAssetId>,
    ) -> Result<BTreeMap<MemoryAssetId, VerifiedAssetDigest>, RecoveryError> {
        let current = self.authority.projection();
        if expected_tenant != &current.tenant {
            return Err(RecoveryError::TenantMismatch);
        }
        if expected_image != self.digest {
            return Err(RecoveryError::DigestMismatch);
        }
        if requested.len() > MAX_RECORDS {
            return Err(RecoveryError::Limit("verified asset identity count"));
        }
        let mut output = BTreeMap::new();
        for record in &self.records {
            if record.forgotten || !requested.contains(&record.asset_id) {
                continue;
            }
            if current.graph.state(&record.asset_id) != Some(MemoryAssetState::Active) {
                continue;
            }
            let Some(descriptor) = current.graph.descriptor(&record.asset_id) else {
                continue;
            };
            if current
                .trust
                .get(&record.asset_id)
                .is_none_or(|trust| trust.state() != MemoryValidationState::Verified)
            {
                continue;
            }
            let Some(binding) = current
                .loadout
                .bindings()
                .find(|binding| binding.space == descriptor.space)
            else {
                continue;
            };
            output.insert(
                record.asset_id.clone(),
                VerifiedAssetDigest {
                    payload_sha256: Sha256::digest(&record.payload).into(),
                    bootstrap: binding.usage.allows_bootstrap(),
                    on_demand: binding.usage.allows_on_demand(),
                },
            );
        }
        Ok(output)
    }

    /// Exact lexical inputs for a bounded, independently declared QPage set.
    /// Uses the existing Core tokenizer and current verified on-demand gate;
    /// no raw text/embeddings leave the provider. This is startup indexing,
    /// not an inference-time scan or a relevance/authority guarantee.
    pub fn verified_asset_terms(
        &self,
        expected_tenant: &ccos_enterprise_tenancy::TenantId,
        expected_image: [u8; 32],
        requested: &BTreeSet<MemoryAssetId>,
    ) -> Result<BTreeMap<MemoryAssetId, Vec<String>>, RecoveryError> {
        let verified = self.verified_asset_digests(expected_tenant, expected_image, requested)?;
        let mut result = BTreeMap::new();
        let mut total = 0usize;
        for record in &self.records {
            if verified
                .get(&record.asset_id)
                .is_none_or(|receipt| !receipt.on_demand)
            {
                continue;
            }
            if record.payload.len() > 65_536 {
                return Err(RecoveryError::Limit("hierarchical page text bytes"));
            }
            let text = std::str::from_utf8(&record.payload)
                .map_err(|_| RecoveryError::Invalid("hierarchical lexical page is not UTF-8"))?;
            let terms: BTreeSet<_> = ccos_core::retrieval::bm25_tokenize(text)
                .into_iter()
                .collect();
            if terms.len() > 4096 {
                return Err(RecoveryError::Limit("hierarchical page unique terms"));
            }
            total = total
                .checked_add(terms.len())
                .ok_or(RecoveryError::Limit("hierarchical lexical terms overflow"))?;
            if total > 1_000_000 {
                return Err(RecoveryError::Limit("hierarchical lexical total terms"));
            }
            result.insert(record.asset_id.clone(), terms.into_iter().collect());
        }
        Ok(result)
    }

    /// Count includes forgotten records, preserving append-only quota accounting.
    pub fn stored_records(&self) -> usize {
        self.provider
            .tenant_len(&self.authority.projection().tenant)
    }

    /// Exact validated source rows reconstructed from the immutable recovery image.
    /// Kept crate-private so generation publication can derive a complete next input
    /// population without exposing an arbitrary live-index export API.
    pub(crate) fn source_records(&self) -> &[RecoveryRecord] {
        &self.records
    }

    fn verified_bootstrap_document<'a>(
        &'a self,
        record: &'a RecoveryRecord,
    ) -> Result<Option<GovernedDocumentWrite<'a>>, RecoveryError> {
        let projection = self.authority.projection();
        if projection
            .trust
            .get(&record.asset_id)
            .is_none_or(|t| t.state() != MemoryValidationState::Verified)
        {
            return Ok(None);
        }
        let mut report = DocumentIndexRebuild::default();
        let Some(write) = self.indexable_document(record, &mut report)? else {
            return Ok(None);
        };
        if !projection
            .loadout
            .bindings()
            .any(|b| &b.space == write.space && b.usage.allows_bootstrap())
        {
            return Ok(None);
        }
        Ok(Some(write))
    }

    /// Inventory of the actual verified bootstrap corpus, before allocating a
    /// combined index. The trusted host supplies the exact accounting function
    /// for the desired reader; its units need not be model tokenizer tokens.
    pub fn verified_bootstrap_document_inventory(
        &self,
        expected_tenant: &ccos_enterprise_tenancy::TenantId,
        expected_image: [u8; 32],
        accounting: fn(&str) -> usize,
    ) -> Result<BootstrapDocumentInventory, RecoveryError> {
        if expected_tenant != &self.authority.projection().tenant || expected_image != self.digest {
            return Err(RecoveryError::GovernanceMismatch);
        }
        let mut out = BootstrapDocumentInventory::default();
        for row in &self.records {
            let Some(write) = self.verified_bootstrap_document(row)? else {
                continue;
            };
            out.documents = out
                .documents
                .checked_add(1)
                .ok_or(RecoveryError::Limit("document inventory"))?;
            out.utf8_bytes = out
                .utf8_bytes
                .checked_add(write.text.len())
                .ok_or(RecoveryError::Limit("document byte inventory"))?;
            out.lexical_words = out
                .lexical_words
                .checked_add(ccos_core::retrieval::bm25_tokenize(write.text).len())
                .ok_or(RecoveryError::Limit("document lexical inventory"))?;
            out.accounting_units = out
                .accounting_units
                .checked_add(accounting(write.text))
                .ok_or(RecoveryError::Limit("document accounting inventory"))?;
        }
        Ok(out)
    }

    /// Append the same verified/bootstrap-only documents to one shared native
    /// lexical index, after exact tenant/image verification. The host must
    /// prove disjoint asset identities across shards and discard the entire
    /// derived candidate on error. Indexing grants no recall permission.
    pub fn append_verified_bootstrap_documents<E, F, S>(
        &self,
        expected_tenant: &ccos_enterprise_tenancy::TenantId,
        expected_image: [u8; 32],
        memory: &mut GovernedDocumentMemory<E, F, S>,
    ) -> Result<usize, RecoveryError>
    where
        E: Encoder,
        F: Fn() -> E,
        S: IngestScorer,
    {
        if expected_tenant != &self.authority.projection().tenant || expected_image != self.digest {
            return Err(RecoveryError::GovernanceMismatch);
        }
        let mut indexed = 0usize;
        for row in &self.records {
            let Some(write) = self.verified_bootstrap_document(row)? else {
                continue;
            };
            memory
                .insert_document(TenantScope::new(expected_tenant.clone(), write))
                .map_err(|_| RecoveryError::Invalid("verified bootstrap shard index failed"))?;
            indexed += 1;
        }
        Ok(indexed)
    }

    /// Rebuild a tenant/space text index from this generation's governed assets.
    ///
    /// The document index is a derived, reconstructible projection: it is never persisted on
    /// its own and is rebuilt from the same verified recovery image that backs semantic recall.
    /// Only records that are (a) not forgotten, (b) `Active` in the lineage graph, (c) in a
    /// space bound by the governance loadout and (d) non-blank UTF-8 are indexed, under the
    /// authority tenant and the canonical descriptor space (never a provider label). Indexing
    /// does not grant authority: recall output must still pass `admit_governed_recall`.
    /// Ranking mode and encoder are the caller's (lexical-only by default upstream).
    pub fn rebuild_document_index<E, F, S>(
        &self,
        memory: &mut GovernedDocumentMemory<E, F, S>,
    ) -> Result<DocumentIndexRebuild, RecoveryError>
    where
        E: Encoder,
        F: Fn() -> E,
        S: IngestScorer,
    {
        let authority = self.authority.projection();
        let mut report = DocumentIndexRebuild::default();
        for record in &self.records {
            let Some(write) = self.indexable_document(record, &mut report)? else {
                continue;
            };
            match memory.insert_document(TenantScope::new(authority.tenant.clone(), write)) {
                Ok(()) => report.indexed += 1,
                Err(DocumentMemoryError::Flagged { .. }) => report.refused_by_guard += 1,
                Err(_) => return Err(RecoveryError::Invalid("document index rebuild failed")),
            }
        }
        Ok(report)
    }

    /// Check the entire accepted projection before extending a lexical derived index.
    /// No source row is trusted solely because it appeared in an earlier generation.
    /// On any error the caller must discard the possibly partially extended index.
    pub fn try_extend_document_index<E, F, S>(
        &self,
        memory: &mut GovernedDocumentMemory<E, F, S>,
    ) -> Result<bool, RecoveryError>
    where
        E: Encoder,
        F: Fn() -> E,
        S: IngestScorer,
    {
        let mut report = DocumentIndexRebuild::default();
        let mut writes = Vec::new();
        for record in &self.records {
            if let Some(write) = self.indexable_document(record, &mut report)? {
                writes.push(write);
            }
        }
        memory
            .try_extend_lexical_projection(&self.authority.projection().tenant, &writes)
            .map_err(|_| RecoveryError::Invalid("document index extension failed"))
    }

    fn indexable_document<'a>(
        &'a self,
        record: &'a RecoveryRecord,
        report: &mut DocumentIndexRebuild,
    ) -> Result<Option<GovernedDocumentWrite<'a>>, RecoveryError> {
        let authority = self.authority.projection();
        if record.forgotten {
            report.skipped_inactive += 1;
            return Ok(None);
        }
        let descriptor = authority
            .graph
            .descriptor(&record.asset_id)
            .ok_or(RecoveryError::Invalid("record descriptor missing"))?;
        if authority.graph.state(&record.asset_id) != Some(MemoryAssetState::Active) {
            report.skipped_inactive += 1;
            return Ok(None);
        }
        if !authority
            .loadout
            .bindings()
            .any(|binding| binding.space == descriptor.space)
        {
            report.skipped_out_of_loadout += 1;
            return Ok(None);
        }
        let Ok(text) = std::str::from_utf8(&record.payload) else {
            report.skipped_non_text += 1;
            return Ok(None);
        };
        if text.trim().is_empty() {
            report.skipped_non_text += 1;
            return Ok(None);
        }
        Ok(Some(GovernedDocumentWrite {
            asset_id: &record.asset_id,
            space: &descriptor.space,
            text,
        }))
    }

    /// Recall only after exact tenant, current-generation and loadout checks.
    ///
    /// This is not authentication. Supply authority from an acknowledged owner
    /// and a tenant from an admitted request. The supplied loadout must be a
    /// subset of that authority's configured spaces; the caller selects the
    /// appropriate bootstrap/on-demand mode before invoking this method.
    ///
    /// ```no_run
    /// # use ccos_enterprise_octasoma::recovery::RecoveredGovernedMemory;
    /// # use ccos_enterprise_memory::{GovernedMemoryProjection, BudgetedMemoryRecall, GovernedRecallTrustPolicy};
    /// # use ccos_enterprise_tenancy::TenantScope;
    /// # fn example(memory: &RecoveredGovernedMemory, current: &GovernedMemoryProjection, request: TenantScope<BudgetedMemoryRecall<'_>>) -> Result<(), Box<dyn std::error::Error>> {
    /// let observations = memory.recall(current, request, GovernedRecallTrustPolicy::VerifiedOnly)?;
    /// # let _ = observations;
    /// # Ok(()) }
    /// ```
    pub fn recall(
        &self,
        current: &GovernedMemoryProjection,
        request: TenantScope<BudgetedMemoryRecall<'_>>,
        policy: GovernedRecallTrustPolicy,
    ) -> Result<AdmittedGovernedRecall, RecoveryError> {
        if request.tenant != self.authority.projection().tenant
            || current.tenant != self.authority.projection().tenant
        {
            return Err(RecoveryError::TenantMismatch);
        }
        let current_bytes =
            encode_governed_memory_projection(current).map_err(RecoveryError::Projection)?;
        if current_bytes != self.authority.canonical_bytes() {
            return Err(RecoveryError::GovernanceMismatch);
        }
        self.recall_current(request, policy)
    }

    /// Recall from this immutable selected generation, after request admission.
    /// Authority cannot be changed through a borrowed owner. Reopening or advancing
    /// constructs a new snapshot; a caller needing external-state comparison must
    /// use `recall` instead. This method performs no authentication itself.
    pub fn recall_current(
        &self,
        request: TenantScope<BudgetedMemoryRecall<'_>>,
        policy: GovernedRecallTrustPolicy,
    ) -> Result<AdmittedGovernedRecall, RecoveryError> {
        let current = self.authority.projection();
        if request.tenant != current.tenant {
            return Err(RecoveryError::TenantMismatch);
        }
        for space in request.inner.loadout.spaces() {
            if !current
                .loadout
                .bindings()
                .any(|binding| &binding.space == space)
            {
                return Err(RecoveryError::Invalid(
                    "requested space outside governance loadout",
                ));
            }
        }
        let request_tenant = request.tenant.clone();
        let observations = self
            .provider
            .recall_governed_bounded(request)
            .map_err(RecoveryError::Budget)?;
        self.authority
            .admit(&request_tenant, policy, observations)
            .map_err(RecoveryError::Admission)
    }

    /// Assemble an admitted batch against the same immutable recovery generation.
    pub fn assemble_current(
        &self,
        admitted: AdmittedGovernedRecall,
        budget: MemoryContextBudget,
    ) -> Result<GovernedMemoryContextAssembly, MemoryContextError> {
        self.authority.assemble(admitted, budget)
    }
}

/// Counts from [`RecoveredGovernedMemory::rebuild_document_index`]. Counts only, no payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DocumentIndexRebuild {
    pub indexed: usize,
    pub skipped_inactive: usize,
    pub skipped_out_of_loadout: usize,
    pub skipped_non_text: usize,
    pub refused_by_guard: usize,
}

/// Verify one bounded input and reconstruct a fresh real OctaSoma provider.
///
/// Expected digest, configuration and authority are independent caller inputs,
/// not defaults extracted from the image. Complete input validation precedes
/// provider construction; no partial provider is returned after a replay error.
/// Read errors, missing bytes, unsupported versions and mismatched snapshots fail
/// closed. At most 256 MiB + 1 byte is read; total reconstruction RAM is larger.
///
/// ```no_run
/// # use ccos_enterprise_octasoma::recovery::{restore_governed_memory, RecoveryConfig};
/// # use ccos_enterprise_memory::GovernedMemoryProjection;
/// # fn example(expected: [u8;32], authority: &GovernedMemoryProjection, config: RecoveryConfig) -> Result<(), Box<dyn std::error::Error>> {
/// let file = std::fs::File::open("/srv/ccos/recovery/generation-001.json")?;
/// let rebuilt = restore_governed_memory(file, expected, authority, config)?;
/// assert_eq!(rebuilt.digest(), expected);
/// # Ok(()) }
/// ```
pub fn restore_governed_memory(
    reader: impl Read,
    expected_digest: [u8; 32],
    authority: &GovernedMemoryProjection,
    expected_config: RecoveryConfig,
) -> Result<RecoveredGovernedMemory, RecoveryError> {
    expected_config.validate()?;
    let canonical_governance =
        encode_governed_memory_projection(authority).map_err(RecoveryError::Projection)?;
    let mut bytes = Vec::new();
    reader
        .take(MAX_RECOVERY_IMAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(Path::new("<recovery reader>"), source))?;
    if bytes.len() > MAX_RECOVERY_IMAGE_BYTES {
        return Err(RecoveryError::Limit("image bytes"));
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != expected_digest {
        return Err(RecoveryError::DigestMismatch);
    }
    let wire: WireImage = serde_json::from_slice(&bytes).map_err(RecoveryError::Json)?;
    if ![FORMAT_VERSION, PURGE_FORMAT_VERSION].contains(&wire.version)
        || wire.backend_revision != BACKEND_REVISION
    {
        return Err(RecoveryError::Invalid(
            "unsupported format or backend revision",
        ));
    }
    if wire.config != expected_config {
        return Err(RecoveryError::ConfigurationMismatch);
    }
    if wire.governance.as_bytes() != canonical_governance {
        return Err(RecoveryError::GovernanceMismatch);
    }
    let records = wire
        .records
        .into_iter()
        .map(|record| {
            Ok(RecoveryRecord {
                asset_id: MemoryAssetId::new(record.asset_id).map_err(RecoveryError::Provider)?,
                embedding: record
                    .embedding_bits
                    .into_iter()
                    .map(f32::from_bits)
                    .collect(),
                payload: record.payload,
                forgotten: record.forgotten,
            })
        })
        .collect::<Result<Vec<_>, RecoveryError>>()?;
    if wire.version == FORMAT_VERSION && records.iter().any(RecoveryRecord::is_physically_purged) {
        return Err(RecoveryError::Invalid(
            "legacy image cannot contain physical tombstones",
        ));
    }
    validate_records(authority, expected_config, &records)?;
    let mut provider = EnterpriseOctaSoma::new(
        expected_config.dimension,
        expected_config.simhash_bits,
        expected_config.per_tenant_capacity,
        expected_config.seed,
    )
    .map_err(RecoveryError::Provider)?;
    for record in &records {
        if record.is_physically_purged() {
            continue;
        }
        let descriptor = authority
            .graph
            .descriptor(&record.asset_id)
            .ok_or(RecoveryError::Invalid("record descriptor missing"))?;
        provider
            .insert_governed(TenantScope::new(
                authority.tenant.clone(),
                GovernedMemoryWrite {
                    asset_id: &record.asset_id,
                    space: &descriptor.space,
                    embedding: &record.embedding,
                    payload: &record.payload,
                },
            ))
            .map_err(RecoveryError::Provider)?;
        if record.forgotten {
            provider
                .forget_governed(TenantScope::new(authority.tenant.clone(), &record.asset_id))
                .map_err(RecoveryError::Provider)?;
        }
    }
    Ok(RecoveredGovernedMemory {
        provider,
        authority: GovernedMemorySnapshot::new(authority.clone())
            .map_err(RecoveryError::Projection)?,
        digest,
        records,
    })
}

fn validate_records(
    authority: &GovernedMemoryProjection,
    config: RecoveryConfig,
    records: &[RecoveryRecord],
) -> Result<(), RecoveryError> {
    if records.iter().filter(|r| !r.is_physically_purged()).count() > config.per_tenant_capacity
        || records.len() > MAX_RECORDS
    {
        return Err(RecoveryError::Limit("record count"));
    }
    if records.len() != authority.graph.len() {
        return Err(RecoveryError::Invalid("incomplete provider population"));
    }
    let mut ids = BTreeSet::new();
    let mut vector_bytes = 0usize;
    let mut payload_bytes = 0usize;
    for record in records {
        if !ids.insert(&record.asset_id) {
            return Err(RecoveryError::Invalid("duplicate provider asset"));
        }
        if authority.graph.descriptor(&record.asset_id).is_none() {
            return Err(RecoveryError::Invalid("unknown provider asset"));
        }
        if !authority.trust.contains_key(&record.asset_id) {
            return Err(RecoveryError::Invalid("missing explicit trust"));
        }
        if record.asset_id.as_str().len() > 4096 {
            return Err(RecoveryError::Limit("asset identifier bytes"));
        }
        if record.is_physically_purged() {
            if authority.graph.state(&record.asset_id)
                == Some(ccos_enterprise_memory::MemoryAssetState::Active)
            {
                return Err(RecoveryError::Invalid(
                    "physical tombstone must remain inactive",
                ));
            }
            continue;
        }
        crate::validate_embedding(&record.embedding, config.dimension)
            .map_err(RecoveryError::Provider)?;
        vector_bytes = vector_bytes
            .checked_add(
                record
                    .embedding
                    .len()
                    .checked_mul(4)
                    .ok_or(RecoveryError::Limit("vector arithmetic"))?,
            )
            .ok_or(RecoveryError::Limit("vector arithmetic"))?;
        payload_bytes = payload_bytes
            .checked_add(record.payload.len())
            .ok_or(RecoveryError::Limit("payload arithmetic"))?;
        if vector_bytes > MAX_VECTOR_BYTES || payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(RecoveryError::Limit("aggregate vectors or payloads"));
        }
    }
    Ok(())
}

fn io_error(path: &Path, source: io::Error) -> RecoveryError {
    RecoveryError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod wire_capture_tests {
    use super::*;

    fn owned_wire(config: RecoveryConfig, governance: &str, records: &[RecoveryRecord]) -> Vec<u8> {
        let wire = WireImage {
            version: if records.iter().any(RecoveryRecord::is_physically_purged) {
                PURGE_FORMAT_VERSION
            } else {
                FORMAT_VERSION
            },
            backend_revision: BACKEND_REVISION.into(),
            config,
            governance: governance.into(),
            records: records
                .iter()
                .map(|record| WireRecord {
                    asset_id: record.asset_id.as_str().into(),
                    embedding_bits: record
                        .embedding
                        .iter()
                        .map(|value| value.to_bits())
                        .collect(),
                    payload: record.payload.clone(),
                    forgotten: record.forgotten,
                })
                .collect(),
        };
        let mut output = LimitedOutput(Vec::new());
        serde_json::to_writer(&mut output, &wire).unwrap();
        output.0
    }

    #[test]
    fn borrowed_wire_matches_legacy_bytes_with_binary_payload_and_tombstones() {
        let config = RecoveryConfig {
            dimension: 4,
            simhash_bits: 64,
            per_tenant_capacity: 32,
            seed: 0x1234,
        };
        let mut records = vec![
            RecoveryRecord {
                asset_id: MemoryAssetId::new("record-a").unwrap(),
                embedding: vec![1.0, -0.0, f32::from_bits(1), f32::MAX],
                payload: (0..=255).collect(),
                forgotten: false,
            },
            RecoveryRecord {
                asset_id: MemoryAssetId::new("record-b").unwrap(),
                embedding: vec![-1.0, -f32::MIN_POSITIVE, 0.0, 0.75],
                payload: vec![b'\n', b'"', 0, 255],
                forgotten: true,
            },
        ];
        let governance = r#"{"note":"éducation \"quoted\"","nested":{"x":1}}"#;
        for include_tombstone in [false, true] {
            if include_tombstone {
                records.push(RecoveryRecord::physical_tombstone(
                    MemoryAssetId::new("record-c").unwrap(),
                ));
            }
            for end in 0..=records.len() {
                let rows = &records[..end];
                let expected = owned_wire(config, governance, rows);
                let actual = encode_recovery_wire(config, governance, rows).unwrap();
                assert_eq!(actual, expected);
                let decoded: WireImage = serde_json::from_slice(&actual).unwrap();
                assert_eq!(decoded.records.len(), rows.len());
                for (wire, row) in decoded.records.iter().zip(rows) {
                    assert_eq!(wire.asset_id, row.asset_id.as_str());
                    assert_eq!(wire.payload, row.payload);
                    assert_eq!(wire.forgotten, row.forgotten);
                    assert_eq!(
                        wire.embedding_bits,
                        row.embedding
                            .iter()
                            .map(|value| value.to_bits())
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
        records.reverse();
        assert_eq!(
            encode_recovery_wire(config, governance, &records).unwrap(),
            owned_wire(config, governance, &records)
        );
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
