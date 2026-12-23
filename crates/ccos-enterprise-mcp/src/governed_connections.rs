//! Operator-pinned, read-only relationship planning against the actual
//! selected provider generation. A planner returns metadata, not weights,
//! executable code, bodies or a publication grant.
use ccos_enterprise_memory::{encode_governed_memory_projection, MemoryAssetId};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_qpages::connections::{
    Authority, ConnectionIndex, Digest, Limits, ProofPin, Query, ReadMode, Scope, Snapshot,
    MAX_CANDIDATES, MAX_RETURNED,
};
use ccos_enterprise_runtime::Deployment;
use ccos_enterprise_tenancy::TenantId;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as HashDigest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::governed_advanced_qpages::{
    AdvancedArguments, AdvancedCatalog, AdvancedWire, ADVANCED_TOOLS,
};
use crate::governed_context_tool::ResultJsonLimit;
use ccos_enterprise_qpages::served_evidence::Kind;

pub const ACTIVE_CONNECTIONS_TOOL: &str = "memory.connections_active";
pub const DORMANT_CONNECTIONS_TOOL: &str = "memory.connections_dormant_preview";
pub const HISTORICAL_CONNECTIONS_TOOL: &str = "memory.connections_as_known";
pub const CONNECTION_TOOLS: [&str; 3] = [
    ACTIVE_CONNECTIONS_TOOL,
    DORMANT_CONNECTIONS_TOOL,
    HISTORICAL_CONNECTIONS_TOOL,
];
pub const MAX_CATALOG_BYTES: usize = 64 * 1024 * 1024;

pub fn connection_mode(tool: &str) -> Option<ReadMode> {
    match tool {
        ACTIVE_CONNECTIONS_TOOL => Some(ReadMode::Active),
        DORMANT_CONNECTIONS_TOOL => Some(ReadMode::DormantPreview),
        HISTORICAL_CONNECTIONS_TOOL => Some(ReadMode::Historical),
        _ => None,
    }
}

pub fn govern_connection_catalog(deployment: &mut Deployment) {
    for tool in CONNECTION_TOOLS.into_iter().chain(ADVANCED_TOOLS) {
        deployment.govern_tool(tool, "memory.read");
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofBinding {
    asset_id: String,
    payload_sha256: Digest,
    family: Digest,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCatalog {
    schema_version: u32,
    snapshot: Snapshot,
    sources: Vec<ProofBinding>,
    #[serde(default)]
    advanced: AdvancedWire,
}

/// The independently supplied catalog/checkpoint identities are operator
/// configuration, never request arguments. A hash binds bytes; it does not
/// authenticate the operator or establish scientific source independence.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedCatalog {
    pub catalog_sha256: Digest,
    pub checkpoint_sha256: Digest,
    pub expert_count: u32,
}

fn evidence_digest(asset: &str, payload: Digest) -> Digest {
    let mut sha = Sha256::new();
    sha.update(b"ccos.enterprise.connections/evidence/v1\0");
    sha.update((asset.len() as u64).to_le_bytes());
    sha.update(asset.as_bytes());
    sha.update(payload);
    sha.finalize().into()
}

/// Digest constructor shared with offline, privileged catalog producers. The
/// family is explicitly supplied; it is not inferred by text similarity.
pub fn source_proof_pin(asset: &str, payload: Digest, family: Digest) -> ProofPin {
    ProofPin {
        evidence: evidence_digest(asset, payload),
        family,
    }
}

/// Independently supplied expected selector, not derived from the file it
/// authorizes. Plaintext development profile only; no request may set it.
#[derive(Debug, Clone)]
pub struct JournalSetup {
    pub root: std::path::PathBuf,
    pub expected: crate::connection_journal::Head,
}

enum IndexSource {
    Catalog(Box<ConnectionIndex>),
    #[cfg(unix)]
    Journal(Box<crate::connection_store::Store>),
}
impl IndexSource {
    fn index(&self) -> Result<&ConnectionIndex, String> {
        match self {
            Self::Catalog(index) => Ok(index),
            #[cfg(unix)]
            Self::Journal(store) => store.index().map_err(|e| e.to_string()),
        }
    }
    fn journal_head(&self) -> Result<Option<crate::connection_journal::Head>, String> {
        match self {
            Self::Catalog(_) => Ok(None),
            #[cfg(unix)]
            Self::Journal(store) => store.head().map(Some).map_err(|e| e.to_string()),
        }
    }
}

pub struct GovernedConnectionCatalog {
    scope: Scope,
    index: IndexSource,
    bootstrap: BTreeSet<ProofPin>,
    on_demand: BTreeSet<ProofPin>,
    catalog_sha256: Digest,
    advanced: AdvancedCatalog,
}
impl GovernedConnectionCatalog {
    pub fn from_bytes(
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        expected: ExpectedCatalog,
        bytes: &[u8],
    ) -> Result<Self, String> {
        Self::from_bytes_with_journal(deployment, store, expected, bytes, None)
    }

    pub fn from_bytes_with_journal(
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        expected: ExpectedCatalog,
        bytes: &[u8],
        journal: Option<&JournalSetup>,
    ) -> Result<Self, String> {
        if bytes.is_empty()
            || bytes.len() > MAX_CATALOG_BYTES
            || expected.catalog_sha256 == [0; 32]
            || expected.checkpoint_sha256 == [0; 32]
            || expected.expert_count == 0
            || expected.expert_count > 1_000_000
        {
            return Err("invalid connection catalog admission bounds".into());
        }
        let actual: Digest = Sha256::digest(bytes).into();
        if actual != expected.catalog_sha256 {
            return Err("connection catalog digest mismatch".into());
        }
        let wire: WireCatalog =
            serde_json::from_slice(bytes).map_err(|e| format!("connection catalog: {e}"))?;
        if wire.schema_version != 1 || wire.sources.len() > 131_072 {
            return Err("invalid connection catalog source scope".into());
        }
        let tenant = store.tenant();
        let projection: Digest = Sha256::digest(
            encode_governed_memory_projection(store.governance()).map_err(|e| e.to_string())?,
        )
        .into();
        let scope = Scope {
            tenant: Deployment::connection_tenant_digest(tenant),
            checkpoint: expected.checkpoint_sha256,
            projection,
            provider_image: store.recovered().digest(),
            provider_generation: store.generation(),
            expert_count: expected.expert_count,
        };
        if wire.snapshot.scope != scope {
            return Err("connection catalog does not match selected generation/checkpoint".into());
        }
        let mut requested = BTreeSet::new();
        let mut mappings = BTreeMap::new();
        for source in wire.sources {
            if source.payload_sha256 == [0; 32] || source.family == [0; 32] {
                return Err("invalid source proof identity".into());
            }
            let id = MemoryAssetId::new(source.asset_id.clone()).map_err(|e| e.to_string())?;
            if !requested.insert(id.clone()) {
                return Err("duplicate catalog asset binding".into());
            }
            let pin = source_proof_pin(&source.asset_id, source.payload_sha256, source.family);
            if mappings.insert(pin, (id, source.payload_sha256)).is_some() {
                return Err("duplicate catalog proof binding".into());
            }
        }
        if wire
            .snapshot
            .versions
            .iter()
            .any(|v| !mappings.contains_key(&v.proof))
        {
            return Err("connection version has no pinned evidence binding".into());
        }
        let verified = store
            .recovered()
            .verified_asset_digests(tenant, scope.provider_image, &requested)
            .map_err(|e| e.to_string())?;
        let mut bootstrap = BTreeSet::new();
        let mut on_demand = BTreeSet::new();
        let mut known = BTreeMap::new();
        for (pin, (id, want)) in mappings {
            known.insert(pin, id.clone());
            // Currently withdrawn/forgotten/unavailable evidence remains in
            // historical metadata but may not authorize any emitted link.
            let Some(receipt) = verified.get(&id) else {
                continue;
            };
            if receipt.payload_sha256 != want {
                return Err("catalog evidence payload identity mismatch".into());
            }
            if receipt.bootstrap {
                bootstrap.insert(pin);
            }
            if receipt.on_demand {
                on_demand.insert(pin);
            }
        }
        let index = if let Some(setup) = journal {
            #[cfg(not(unix))]
            {
                let _ = setup;
                return Err("connection journal requires Unix development profile".into());
            }
            #[cfg(unix)]
            {
                let provider_root =
                    std::fs::canonicalize(store.root()).map_err(|e| e.to_string())?;
                let journal_root = std::fs::canonicalize(&setup.root).map_err(|e| e.to_string())?;
                if journal_root.starts_with(&provider_root)
                    || provider_root.starts_with(&journal_root)
                {
                    return Err("connection journal must be separate from provider root".into());
                }
                let base_bytes = serde_json::to_vec(&wire.snapshot).map_err(|e| e.to_string())?;
                let anchor = crate::connection_journal::anchor(&base_bytes, scope)
                    .map_err(|e| format!("connection journal base: {e:?}"))?;
                if setup.expected.scope != scope
                    || setup.expected.base != anchor.base
                    || setup.expected.base_epoch != anchor.base_epoch
                {
                    return Err("connection journal does not match pinned catalog base".into());
                }
                let (registry, policy) = deployment
                    .connection_policy_snapshot(tenant)
                    .ok_or("connection journal policy inactive")?;
                let journal = crate::connection_store::Store::open(
                    &setup.root,
                    &registry,
                    &policy,
                    setup.expected,
                )
                .map_err(|e| format!("connection journal: {e}"))?;
                if journal
                    .index()
                    .map_err(|e| e.to_string())?
                    .snapshot()
                    .versions
                    .iter()
                    .any(|v| !known.contains_key(&v.proof))
                {
                    return Err("journal version has no pinned evidence binding".into());
                }
                IndexSource::Journal(Box::new(journal))
            }
        } else {
            IndexSource::Catalog(Box::new(
                deployment
                    .open_connection_index(tenant, scope, wire.snapshot)
                    .map_err(|e| format!("connection catalog policy: {e:?}"))?,
            ))
        };
        let authority = Authority {
            scope,
            proofs: &on_demand,
        };
        let advanced = AdvancedCatalog::from_wire(
            deployment,
            store,
            scope,
            &authority,
            &known,
            wire.advanced,
        )?;
        Ok(Self {
            scope,
            index,
            bootstrap,
            on_demand,
            catalog_sha256: actual,
            advanced,
        })
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn has_advanced(&self, kind: Kind) -> bool {
        self.advanced.has(kind)
    }

    pub fn plan_advanced(
        &self,
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        tenant: &TenantId,
        args: &AdvancedArguments,
    ) -> Result<Value, String> {
        if !self.is_current(store, tenant) || !deployment.connection_policy_active(tenant) {
            return Err("connection catalog generation or policy no longer current".into());
        }
        let authority = Authority {
            scope: self.scope,
            proofs: &self.on_demand,
        };
        self.advanced.plan(deployment, store, &authority, args)
    }

    pub fn is_current(&self, store: &ProviderGenerationStore, tenant: &TenantId) -> bool {
        store.tenant() == tenant
            && self.scope.tenant == Deployment::connection_tenant_digest(tenant)
            && self.scope.provider_generation == store.generation()
            && self.scope.provider_image == store.recovered().digest()
    }

    /// The configured catalog cannot survive an unnoticed provider advance;
    /// the stable provider image already binds the canonical projection. Thus
    /// routine calls do not rehash all source bodies or scan dormant metadata.
    pub fn plan(
        &self,
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        tenant: &TenantId,
        mode: ReadMode,
        args: ConnectionArguments,
    ) -> Result<Value, String> {
        if !self.is_current(store, tenant) {
            return Err("connection catalog generation no longer current".into());
        }
        let proofs = match mode {
            ReadMode::Active => &self.bootstrap,
            ReadMode::DormantPreview | ReadMode::Historical => &self.on_demand,
        };
        let authority = Authority {
            scope: self.scope,
            proofs,
        };
        let query = Query {
            scope: self.scope,
            from: args.from,
            known_at: args.known_at,
            valid_at: args.valid_at,
            limits: args.limits,
        };
        let plan = deployment
            .plan_connections(tenant, self.index.index()?, mode, query, &authority)
            .map_err(|e| format!("connection plan: {e:?}"))?;
        let tool = match mode {
            ReadMode::Active => ACTIVE_CONNECTIONS_TOOL,
            ReadMode::DormantPreview => DORMANT_CONNECTIONS_TOOL,
            ReadMode::Historical => HISTORICAL_CONNECTIONS_TOOL,
        };
        let mut result = json!({"content":[{"type":"text","text":format!("CCOS planned {} relationship metadata entries",plan.links.len())}],"structuredContent":{
            "tool":tool,"tenant":tenant.as_str(),"provider_generation":self.scope.provider_generation,
            "provider_image_sha256":self.scope.provider_image,"projection_sha256":self.scope.projection,"checkpoint_sha256":self.scope.checkpoint,
            "catalog_sha256":self.catalog_sha256,"links":plan.links,
            "planned_body_bytes":plan.body_bytes,"actual_body_reads":0,"publication":"preview_only","scope":"verified_connection_metadata_not_model_inference"}});
        if let Some(head) = self.index.journal_head()? {
            result["structuredContent"]["journal_epoch"] = json!(head.epoch);
            result["structuredContent"]["journal_tail_sha256"] = json!(head.tail);
        }
        args.result_limit.check(&result)?;
        Ok(result)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ConnectionArguments {
    pub from: u32,
    pub known_at: u64,
    pub valid_at: u64,
    pub limits: Limits,
    pub result_limit: ResultJsonLimit,
}
pub fn parse_connection_arguments(args: &Value) -> Result<ConnectionArguments, String> {
    let obj = args
        .as_object()
        .ok_or("connection arguments must be object")?;
    let allowed = [
        "from",
        "known_at",
        "valid_at",
        "max_candidates",
        "max_returned",
        "max_body_bytes",
        "result_max_json_bytes",
    ];
    if obj.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("unknown connection argument".into());
    }
    let get = |key: &str, min: u64, max: u64| -> Result<u64, String> {
        obj.get(key)
            .and_then(Value::as_u64)
            .filter(|v| *v >= min && *v <= max)
            .ok_or_else(|| format!("invalid or missing connection argument {key}"))
    };
    Ok(ConnectionArguments {
        from: get("from", 0, 999_999)? as u32,
        known_at: get("known_at", 0, u64::MAX)?,
        valid_at: get("valid_at", 0, u64::MAX)?,
        limits: Limits {
            max_candidates: get("max_candidates", 1, MAX_CANDIDATES as u64)? as usize,
            max_returned: get("max_returned", 1, MAX_RETURNED as u64)? as usize,
            max_body_bytes: get("max_body_bytes", 1, 268_435_456)?,
        },
        result_limit: ResultJsonLimit::parse(obj.get("result_max_json_bytes"))?
            .ok_or("result_max_json_bytes is required")?,
    })
}
pub fn connection_tool_spec(name: &str) -> Value {
    json!({"name":name,"description":"Read-only governed POSIT relationship metadata plan. No model execution, body read, link activation or authority change. Current checkpoint/provider generation is pinned by the operator.","inputSchema":{"type":"object","additionalProperties":false,"required":["from","known_at","valid_at","max_candidates","max_returned","max_body_bytes","result_max_json_bytes"],"properties":{"from":{"type":"integer","minimum":0,"maximum":999999},"known_at":{"type":"integer","minimum":0},"valid_at":{"type":"integer","minimum":0},"max_candidates":{"type":"integer","minimum":1,"maximum":MAX_CANDIDATES},"max_returned":{"type":"integer","minimum":1,"maximum":MAX_RETURNED},"max_body_bytes":{"type":"integer","minimum":1,"maximum":268435456},"result_max_json_bytes":{"type":"integer","minimum":1,"maximum":crate::governed_context_tool::MAX_RESULT_JSON_BYTES}}}})
}
