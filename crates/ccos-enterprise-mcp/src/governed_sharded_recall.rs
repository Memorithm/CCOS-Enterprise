//! Opt-in same-tenant read-only shard set. All shards remain under their
//! exclusive provider owners and exact independently pinned generations. A
//! merged, validated authority and one native lexical index give global BM25
//! statistics, not an approximation obtained by merging local scores.
use crate::{document_recall_result, governed_document_recall_tool_spec, DocumentRecallArguments};
use ccos_enterprise_docmemory::DocumentRecallQuery;
use ccos_enterprise_ingest::doc_index::{lexical_only_memory, LexicalDocumentMemory};
use ccos_enterprise_memory::{
    encode_governed_memory_projection, GovernedMemoryProjection, GovernedMemorySnapshot,
    GovernedRecallTrustPolicy, MemoryAssetId, MemoryLineageGraph,
};
use ccos_enterprise_provider_adapter::{
    generation::ProviderGenerationStore, recovery::BootstrapDocumentInventory,
};
use ccos_enterprise_qpages::AdvancedQPageVariant;
use ccos_enterprise_runtime::Deployment;
use ccos_enterprise_tenancy::{TenantId, TenantScope};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const SHARDED_TOOL: &str = "memory.document_recall_sharded";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_SHARDS: usize = 4;
const MAX_DOCUMENTS: usize = 131_072;
const MAX_TEXT: usize = 64 * 1024 * 1024;
const MAX_ACCOUNTING: usize = 16_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardPin {
    pub generation: u64,
    pub image_sha256: [u8; 32],
    pub projection_sha256: [u8; 32],
}
impl ShardPin {
    pub fn from_store(store: &ProviderGenerationStore) -> Result<Self, String> {
        let projection =
            encode_governed_memory_projection(store.governance()).map_err(|e| e.to_string())?;
        Ok(Self {
            generation: store.generation(),
            image_sha256: store.recovered().digest(),
            projection_sha256: Sha256::digest(projection).into(),
        })
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extra {
    label: String,
    root: PathBuf,
    pin: ShardPin,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    tenant: String,
    checkpoint_sha256: [u8; 32],
    primary_label: String,
    primary: ShardPin,
    extras: Vec<Extra>,
    union_projection_sha256: [u8; 32],
    max_documents: usize,
    max_utf8_bytes: usize,
    max_accounting_units: usize,
}
#[derive(Debug, Clone, Copy)]
struct SourcePin {
    shard: usize,
    pin: ShardPin,
}
pub struct ShardedRecall {
    primary: ShardPin,
    _extra_owners: Vec<ProviderGenerationStore>,
    snapshot: GovernedMemorySnapshot,
    sources: BTreeMap<MemoryAssetId, SourcePin>,
    labels: Vec<String>,
    pins: Vec<ShardPin>,
    index: LexicalDocumentMemory,
    stats: BootstrapDocumentInventory,
    checkpoint: [u8; 32],
    manifest_sha256: [u8; 32],
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Matches the SML A19 dialogue.rs accounting heuristic: runs of at most
/// eight characters of the same kind; punctuation counts separately.
/// This is NOT a Transformer tokenizer or the reader's active context.
pub fn sml_accounting_units(s: &str) -> usize {
    let (mut n, mut kind, mut len) = (0, 0, 0);
    for c in s.chars() {
        let k = if c.is_alphanumeric() {
            1
        } else if c.is_whitespace() {
            2
        } else {
            3
        };
        if k != kind || len == 8 || k == 3 {
            n += 1;
            len = 0;
        }
        kind = k;
        len += 1;
    }
    n
}

/// Only a trusted host may derive/pin this union. Duplicate identities, other
/// tenants and divergent loadouts fail closed; every graph is already a
/// complete independently validated source, no cross-shard parent repair.
pub fn merge_projections<'a>(
    tenant: &TenantId,
    projections: impl IntoIterator<Item = &'a GovernedMemoryProjection>,
) -> Result<GovernedMemoryProjection, String> {
    let mut descriptors = Vec::new();
    let mut states = Vec::new();
    let mut trust = BTreeMap::new();
    let mut loadout = None;
    let mut seen = BTreeSet::new();
    for p in projections {
        if &p.tenant != tenant {
            return Err("shard tenant mismatch".into());
        }
        if loadout.as_ref().is_some_and(|l| l != &p.loadout) {
            return Err("shard loadout mismatch".into());
        }
        if loadout.is_none() {
            loadout = Some(p.loadout.clone());
        }
        if descriptors
            .len()
            .checked_add(p.graph.len())
            .is_none_or(|n| n > MAX_DOCUMENTS)
        {
            return Err("shard population exceeds aggregate bound".into());
        }
        for (descriptor, state) in p.graph.entries() {
            let id = descriptor.id.clone();
            if !seen.insert(id.clone()) {
                return Err("duplicate asset identity across shards".into());
            }
            let metadata = p.trust.get(&id).ok_or("missing shard trust")?.clone();
            states.push((id.clone(), state));
            descriptors.push(descriptor);
            trust.insert(id, metadata);
        }
    }
    let graph = MemoryLineageGraph::restore(descriptors, states).map_err(|e| e.to_string())?;
    GovernedMemoryProjection::new(
        tenant.clone(),
        graph,
        trust,
        loadout.ok_or("empty shard set")?,
    )
    .map_err(|e| e.to_string())
}
fn distinct(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}
pub fn govern_sharded_recall(deployment: &mut Deployment) {
    deployment.govern_tool(SHARDED_TOOL, "memory.read");
}
pub fn sharded_tool_spec() -> Value {
    let mut spec = governed_document_recall_tool_spec();
    spec["name"] = json!(SHARDED_TOOL);
    spec["description"]=json!("Development same-tenant read-only exact global lexical ranking over operator-pinned provider shards. Verified-only source and current generation gates; indexed accounting units are not active context. Requires result_max_json_bytes.");
    spec["inputSchema"]["required"] = json!(["query", "result_max_json_bytes"]);
    spec
}

impl ShardedRecall {
    pub fn from_bytes(
        deployment: &Deployment,
        primary: &ProviderGenerationStore,
        state_root: &Path,
        bytes: &[u8],
        expected_digest: [u8; 32],
    ) -> Result<Self, String> {
        if bytes.is_empty()
            || bytes.len() > MAX_MANIFEST_BYTES
            || <[u8; 32]>::from(Sha256::digest(bytes)) != expected_digest
        {
            return Err("shard manifest digest/size".into());
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if manifest.schema_version != 1
            || manifest.checkpoint_sha256 == [0; 32]
            || !label_ok(&manifest.primary_label)
            || manifest.extras.is_empty()
            || manifest.extras.len() >= MAX_SHARDS
            || manifest.max_documents == 0
            || manifest.max_documents > MAX_DOCUMENTS
            || manifest.max_utf8_bytes == 0
            || manifest.max_utf8_bytes > MAX_TEXT
            || manifest.max_accounting_units == 0
            || manifest.max_accounting_units > MAX_ACCOUNTING
        {
            return Err("invalid shard admission bounds".into());
        }
        let tenant = primary.tenant();
        if manifest.tenant != tenant.as_str()
            || manifest.primary != ShardPin::from_store(primary)?
            || !deployment.qpage_variant_active(tenant, AdvancedQPageVariant::MultiTenantFederated)
        {
            return Err("shard primary identity or policy mismatch".into());
        }
        let mut roots = vec![
            std::fs::canonicalize(primary.root()).map_err(|e| e.to_string())?,
            std::fs::canonicalize(state_root).map_err(|e| e.to_string())?,
        ];
        let mut labels = vec![manifest.primary_label];
        let mut pins = vec![manifest.primary];
        let mut owners = Vec::new();
        for extra in manifest.extras {
            let path = std::fs::canonicalize(&extra.root).map_err(|e| e.to_string())?;
            if !extra.root.is_absolute()
                || path != extra.root
                || roots.iter().any(|r| !distinct(r, &path))
                || !label_ok(&extra.label)
                || labels.contains(&extra.label)
            {
                return Err("shard root or label not independently distinct".into());
            }
            let store =
                ProviderGenerationStore::open(&path, tenant.clone()).map_err(|e| e.to_string())?;
            if extra.pin != ShardPin::from_store(&store)? {
                return Err("extra shard generation or image mismatch".into());
            }
            roots.push(path);
            labels.push(extra.label);
            pins.push(extra.pin);
            owners.push(store);
        }
        let all: Vec<_> = std::iter::once(primary).chain(&owners).collect();
        let projection = merge_projections(tenant, all.iter().map(|s| s.governance()))?;
        let snapshot = GovernedMemorySnapshot::new(projection).map_err(|e| e.to_string())?;
        if <[u8; 32]>::from(Sha256::digest(snapshot.canonical_bytes()))
            != manifest.union_projection_sha256
        {
            return Err("union projection digest mismatch".into());
        }
        let mut stats = BootstrapDocumentInventory::default();
        let mut sources = BTreeMap::new();
        for (i, s) in all.iter().enumerate() {
            let n = s
                .recovered()
                .verified_bootstrap_document_inventory(
                    tenant,
                    pins[i].image_sha256,
                    sml_accounting_units,
                )
                .map_err(|e| e.to_string())?;
            stats.documents = stats
                .documents
                .checked_add(n.documents)
                .ok_or("document overflow")?;
            stats.utf8_bytes = stats
                .utf8_bytes
                .checked_add(n.utf8_bytes)
                .ok_or("bytes overflow")?;
            stats.lexical_words = stats
                .lexical_words
                .checked_add(n.lexical_words)
                .ok_or("word overflow")?;
            stats.accounting_units = stats
                .accounting_units
                .checked_add(n.accounting_units)
                .ok_or("accounting overflow")?;
            if stats.documents > manifest.max_documents
                || stats.utf8_bytes > manifest.max_utf8_bytes
                || stats.accounting_units > manifest.max_accounting_units
            {
                return Err("shard aggregate budget exceeded".into());
            }
            for (desc, _) in s.governance().graph.entries() {
                if sources
                    .insert(
                        desc.id,
                        SourcePin {
                            shard: i,
                            pin: pins[i],
                        },
                    )
                    .is_some()
                {
                    return Err("duplicate shard asset".into());
                }
            }
        }
        let mut index = lexical_only_memory();
        let mut indexed = 0usize;
        for (i, s) in all.iter().enumerate() {
            indexed += s
                .recovered()
                .append_verified_bootstrap_documents(tenant, pins[i].image_sha256, &mut index)
                .map_err(|e| e.to_string())?;
        }
        if indexed != stats.documents {
            return Err("shard inventory/index mismatch".into());
        }
        Ok(Self {
            primary: manifest.primary,
            _extra_owners: owners,
            snapshot,
            sources,
            labels,
            pins,
            index,
            stats,
            checkpoint: manifest.checkpoint_sha256,
            manifest_sha256: expected_digest,
        })
    }
    pub fn is_current(&self, primary: &ProviderGenerationStore, tenant: &TenantId) -> bool {
        &self.snapshot.projection().tenant == tenant
            && primary.tenant() == tenant
            && primary.generation() == self.primary.generation
            && primary.recovered().digest() == self.primary.image_sha256
    }
    /// The caller has already crossed the composed gateway's admission.
    pub fn recall(
        &mut self,
        deployment: &Deployment,
        primary: &ProviderGenerationStore,
        tenant: &TenantId,
        args: &DocumentRecallArguments,
    ) -> Result<Value, String> {
        if !self.is_current(primary, tenant)
            || !deployment.qpage_variant_active(tenant, AdvancedQPageVariant::MultiTenantFederated)
        {
            return Err("shard set no longer current or admitted".into());
        }
        let limit = args
            .result_json_limit
            .ok_or("shard recall requires result_max_json_bytes")?;
        // The generation-pinned union cannot change while this owner is live.
        // Reuse the existing validated immutable authority, not cached admission:
        // each returned observation still crosses the verified-only lineage,
        // trust, tenant, payload and context-budget checks on every request.
        let loadout = self
            .snapshot
            .projection()
            .loadout
            .bootstrap_loadout()
            .map_err(|e| e.to_string())?
            .ok_or("no shard bootstrap loadout")?;
        let observations = self
            .index
            .recall_documents(TenantScope::new(
                tenant.clone(),
                DocumentRecallQuery {
                    text: &args.query,
                    k: args.k,
                    loadout: &loadout,
                },
            ))
            .map_err(|e| e.to_string())?;
        let admitted = self
            .snapshot
            .admit(
                tenant,
                GovernedRecallTrustPolicy::VerifiedOnly,
                observations,
            )
            .map_err(|e| e.to_string())?;
        let assembly = self
            .snapshot
            .assemble(admitted, args.context_budget)
            .map_err(|e| e.to_string())?;
        let mut result = document_recall_result(&assembly);
        let structured = result
            .get_mut("structuredContent")
            .and_then(Value::as_object_mut)
            .ok_or("missing shard result")?;
        structured.insert("tool".into(), json!(SHARDED_TOOL));
        structured.insert(
            "ranking".into(),
            json!("lexical_bm25_global_verified_shards"),
        );
        structured.insert("manifest_sha256".into(), json!(hex(&self.manifest_sha256)));
        structured.insert("checkpoint_sha256".into(), json!(hex(&self.checkpoint)));
        structured.insert("indexed_documents".into(), json!(self.stats.documents));
        structured.insert("indexed_utf8_bytes".into(), json!(self.stats.utf8_bytes));
        structured.insert("indexed_bm25_words".into(), json!(self.stats.lexical_words));
        structured.insert(
            "indexed_sml_accounting_units".into(),
            json!(self.stats.accounting_units),
        );
        structured.insert("shards".into(), json!(self.pins.len()));
        let items = structured
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .ok_or("missing shard items")?;
        for item in items {
            let id = MemoryAssetId::new(
                item.get("asset_id")
                    .and_then(Value::as_str)
                    .ok_or("missing asset")?,
            )
            .map_err(|e| e.to_string())?;
            let source = self.sources.get(&id).ok_or("unknown shard source")?;
            item["source_shard"] = json!(self.labels[source.shard]);
            item["source_provider_generation"] = json!(source.pin.generation);
            item["source_provider_image_sha256"] = json!(hex(&source.pin.image_sha256));
            item["source_projection_sha256"] = json!(hex(&source.pin.projection_sha256));
        }
        limit.check(&result)?;
        Ok(result)
    }
}
