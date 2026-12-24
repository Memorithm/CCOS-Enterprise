//! Authenticated stdio MCP transport for the CCOS Enterprise front door.
//!
//! One process is bound to one signed principal and one tenant. Host-supplied
//! `_meta.ccos` values are correlation claims and must match that proof.
//!
//! Three durable layers intentionally cooperate:
//! - the tenant Core workspace;
//! - the Enterprise governance ledger (budget/replay/audit);
//! - an execution journal recording ToolRequested -> ToolStarted -> ToolFinished.
//!
//! `request_id` is stable idempotency identity. `execution_attempt_id` is a
//! fresh physical-attempt identity supplied by the DSH adapter for every MCP
//! request, so a known failed attempt and its retry remain two valid execution
//! lifecycles without weakening replay suppression.

#[path = "../execution.rs"]
mod execution;
#[path = "../execution_backend.rs"]
mod execution_backend;
#[cfg(feature = "http-gateway")]
#[path = "../http_gateway.rs"]
mod http_gateway;
#[cfg(test)]
#[path = "../kms_server_tests.rs"]
mod kms_server_tests;
#[path = "../served_governed_stdio.rs"]
mod served_governed_stdio;
#[path = "../served_governed_write.rs"]
mod served_governed_write;
#[path = "../served_provenance.rs"]
mod served_provenance;
#[path = "../served_recovery.rs"]
mod served_recovery;
#[path = "../skill_projection.rs"]
mod skill_projection;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ccos_core::agent_session::AgentSession;
use ccos_enterprise_auth::{AuthStrength, Authenticator, TokenAuthenticator};
use ccos_enterprise_gateway::GatewayRequest;
use ccos_enterprise_mcp::{
    active_skill_tool_result_with_observational, govern_catalogue, govern_skill_audit,
    govern_skill_catalogue, permission_for, skill_audit_result, skill_tool_spec, to_core,
    to_enterprise, Backend, GovernedMcp, McpOutcome, SKILL_AUDIT_TOOL, SKILL_READ_TOOL,
};
use ccos_enterprise_runtime::{
    is_canonical_identifier, AuditRecord, Call, Deployment, DeploymentSnapshot, GovernanceRecord,
    Outcome, TenantState,
};
use ccos_enterprise_skills::{
    parse_capture, SkillConfig, SkillStore, SkillTrialConfig, SkillTrialStore,
};
use ccos_enterprise_store::Store;
use ed25519_dalek::VerifyingKey;
#[cfg(test)]
use execution::ToolRecoveryDisposition;
use execution_backend::{
    failed_output_sha256, successful_output_sha256, DispatchExecution, ExecutionBackend,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use skill_projection::{source_sha256, ProjectionState};

const PROTOCOL_VERSION: &str = "2024-11-05";
const HOST_KIND: &str = "deepseek-harness";
const OPERATOR_HOST_KIND: &str = "ccos-operator";
const OPERATOR_AUDIT_METHOD: &str = "ccos/operator/audit/provenance";
const ROLE_NAME: &str = "dsh-memory";
const GOVERNANCE_DIR: &str = ".enterprise";
const EFFECT_FILE: &str = "effect.json";
const EXECUTION_DIR: &str = ".execution";
const CORRELATION_FILE: &str = "correlation.jsonl";
const SKILLS_DIR: &str = ".skills";
const MAX_HOST_META_BYTES: usize = 256;
/// Seal the live decision journal once it grows past this many bytes, so
/// startup replay cost stays bounded by traffic since the last checkpoint
/// rather than by the deployment's lifetime. Compaction is cheap (one
/// snapshot write plus a rename) but not free, so it runs only here, on the
/// durability boundary, never mid-request.
const COMPACTION_THRESHOLD_BYTES: u64 = 128 * 1024 * 1024;
const DATA_AT_REST_POLICY_MAX_BYTES: usize = 64 * 1024;
const DATA_AT_REST_EVIDENCE_MAX_BYTES: usize = 1024 * 1024;
const PROVIDER_PURGE_FLOOR_FILE: &str = "provider-purge-floor.json";
const BACKUP_MANIFEST_FILE: &str = "ccos-backup-manifest.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AtRestProtection {
    ApplicationEnvelope,
    OperatorManagedEncryptedVolume,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AtRestRoot {
    root: PathBuf,
    protection: AtRestProtection,
    key_scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PurgeFloorReceipt {
    schema_version: u32,
    tenant: String,
    provider_root: PathBuf,
    provider_generation: u64,
    floor_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupReconciliationReceipt {
    schema_version: u32,
    backup_root: PathBuf,
    key_policy_ref: String,
    key_scope: String,
    provider_generation: u64,
    manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DataAtRestPolicy {
    schema_version: u32,
    key_policy_ref: String,
    state: AtRestRoot,
    governed_provider: AtRestRoot,
    #[serde(default)]
    evidence_knowledge: Option<AtRestRoot>,
    #[serde(default)]
    source_blobs: Option<AtRestRoot>,
    #[serde(default)]
    corpus: Option<AtRestRoot>,
    backup_roots: Vec<AtRestRoot>,
}

struct RestoreEvidence<'a> {
    tenant: &'a str,
    purge_floor_receipt_path: &'a Path,
    backup_receipt_paths: &'a [PathBuf],
}

use ccos_enterprise_corpus::Corpus;
use ccos_enterprise_mcp::corpus_tools::{
    corpus_instructions, corpus_tool_specs, govern_corpus, is_corpus_tool,
};
use ccos_enterprise_mcp::governed_advanced_qpages::{
    advanced_kind, advanced_tool_spec, advanced_variant, ADVANCED_TOOLS,
};
use ccos_enterprise_mcp::governed_connections::{
    connection_mode, connection_tool_spec, govern_connection_catalog, ExpectedCatalog,
    GovernedConnectionCatalog, JournalSetup, CONNECTION_TOOLS, MAX_CATALOG_BYTES,
};
use ccos_enterprise_mcp::governed_qpage_result::{
    governed_cost_bounded_tool_spec, GOVERNED_COST_BOUNDED_RECALL_TOOL,
};
use ccos_enterprise_mcp::governed_sharded_recall::{
    govern_sharded_recall, sharded_tool_spec, ShardedRecall,
    MAX_MANIFEST_BYTES as MAX_SHARD_MANIFEST_BYTES, SHARDED_TOOL,
};
use ccos_enterprise_qpages::AdvancedQPageVariant;

#[derive(Debug, Clone)]
struct ConnectionStartup {
    path: PathBuf,
    expected: ExpectedCatalog,
    journal: Option<JournalSetup>,
}

#[derive(Debug, Clone)]
struct Config {
    audience: String,
    issuer_kid: String,
    issuer_public_key: [u8; 32],
    identity_token: String,
    tenant: String,
    model: String,
    token_budget: u64,
    call_cost_tokens: u64,
    state_dir: PathBuf,
    governed_memory_root: Option<PathBuf>,
    envelope: Option<std::sync::Arc<ccos_enterprise_envelope::EnvelopeCipher>>,
    /// Encrypted document corpus, changed by its operator only.
    corpus_root: Option<PathBuf>,
    evidence_roots: Option<(PathBuf, PathBuf)>,
    /// Ranking of the derived `memory.document_recall` index (lexical BM25 unless opted in).
    document_ranker: ccos_enterprise_mcp::DocumentRanker,
    /// Explicit operator flag for a new deployment only. No silent widening of
    /// restored authority; read requests still pass the durable variant gate.
    bootstrap_cost_bounded: bool,
    connection_catalog: Option<ConnectionStartup>,
    segmented_provider: bool,
    shard_manifest: Option<(PathBuf, [u8; 32])>,
    /// Decide and close interrupted requests at startup instead of refusing.
    crash_recovery: bool,
    /// Serve Core's own memory tools, whose session file is not encrypted.
    core_tools: bool,
}

/// An optional `0`/`1` setting.
fn switch(name: &str, default: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        Ok(value) if value == "0" => Ok(false),
        Ok(value) if value == "1" => Ok(true),
        _ => Err(format!("{name} must be 0 or 1")),
    }
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let tenant = required_env("CCOS_ENTERPRISE_TENANT")?;
        if !is_canonical_identifier(&tenant) {
            return Err("CCOS_ENTERPRISE_TENANT is not canonical".into());
        }
        let model = required_env("CCOS_ENTERPRISE_MODEL")?;
        if model.len() > 256 {
            return Err("CCOS_ENTERPRISE_MODEL is too long".into());
        }
        let governed_memory_root = match std::env::var_os("CCOS_ENTERPRISE_GOVERNED_MEMORY_ROOT") {
            None => None,
            Some(value) if value.is_empty() => {
                return Err("CCOS_ENTERPRISE_GOVERNED_MEMORY_ROOT is empty".into());
            }
            Some(value) => Some(PathBuf::from(value)),
        };
        let envelope = std::env::var_os("CCOS_ENTERPRISE_ENVELOPE_CONFIG")
            .map(|path| {
                if governed_memory_root.is_none() || path.is_empty() {
                    return Err("envelope config requires provider root".to_string());
                }
                let tenant_id = ccos_enterprise_tenancy::TenantId::validated(&tenant)
                    .ok_or("invalid encrypted tenant")?;
                ccos_enterprise_envelope::from_config_file(tenant_id, &PathBuf::from(path))
                    .map_err(|e| e.to_string())
            })
            .transpose()?;
        let corpus_root = match std::env::var_os("CCOS_ENTERPRISE_CORPUS_ROOT") {
            None => None,
            Some(root) if !root.is_empty() && envelope.is_some() => Some(PathBuf::from(root)),
            Some(_) => return Err("the corpus requires CCOS_ENTERPRISE_ENVELOPE_CONFIG".into()),
        };
        let evidence_roots = match (
            std::env::var_os("CCOS_ENTERPRISE_EVIDENCE_KNOWLEDGE_ROOT"),
            std::env::var_os("CCOS_ENTERPRISE_SOURCE_BLOBS_ROOT"),
        ) {
            (None, None) => None,
            (Some(knowledge), Some(blobs)) if !knowledge.is_empty() && !blobs.is_empty() && governed_memory_root.is_some() => Some((knowledge.into(), blobs.into())),
            _ => return Err("evidence resolution requires both knowledge and source roots and a governed provider".into()),
        };
        let document_ranker = document_ranker_from_env(governed_memory_root.is_some())?;
        let bootstrap_cost_bounded = match std::env::var("CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED") {
            Err(std::env::VarError::NotPresent) => false,
            Ok(value) if value == "0" => false,
            Ok(value) if value == "1" && governed_memory_root.is_some() => true,
            _ => return Err(
                "CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED must be 0 or 1 with a governed provider"
                    .into(),
            ),
        };
        let mut connection_catalog=match(std::env::var_os("CCOS_ENTERPRISE_CONNECTION_CATALOG"),std::env::var_os("CCOS_ENTERPRISE_CONNECTION_CATALOG_SHA256"),std::env::var_os("CCOS_ENTERPRISE_CONNECTION_CHECKPOINT_SHA256"),std::env::var_os("CCOS_ENTERPRISE_CONNECTION_EXPERT_COUNT")){
            (None,None,None,None)=>None,
            (Some(path),Some(catalog),Some(checkpoint),Some(count)) if governed_memory_root.is_some() && envelope.is_none() && !path.is_empty()=>{
                let catalog=catalog.to_str().ok_or("connection catalog digest is not UTF-8")?;
                let checkpoint=checkpoint.to_str().ok_or("connection checkpoint digest is not UTF-8")?;
                let expert_count=count.to_str().ok_or("connection expert count is not UTF-8")?.parse::<u32>().map_err(|_|"invalid connection expert count")?;
                if expert_count==0 || expert_count>1_000_000{return Err("connection expert count exceeds ceiling".into());}
                Some(ConnectionStartup{path:PathBuf::from(path),expected:ExpectedCatalog{catalog_sha256:decode_hex_32(catalog)?,checkpoint_sha256:decode_hex_32(checkpoint)?,expert_count}, journal:None})
            }
            _=>return Err("connection catalog requires all four pins and a plaintext governed provider; encrypted catalog support is not configured".into()),
        };
        match (
            std::env::var_os("CCOS_ENTERPRISE_CONNECTION_JOURNAL_ROOT"),
            std::env::var_os("CCOS_ENTERPRISE_CONNECTION_JOURNAL_HEAD"),
        ) {
            (None, None) => {}
            (Some(root), Some(head)) if !root.is_empty() => {
                let config = connection_catalog
                    .as_mut()
                    .ok_or("journal requires pinned connection catalog")?;
                let head = head.to_str().ok_or("journal head is not UTF-8")?;
                if head.len() > 4096 {
                    return Err("connection journal head exceeds limit".into());
                }
                let expected = serde_json::from_str(head)
                    .map_err(|e| format!("connection journal head: {e}"))?;
                config.journal = Some(JournalSetup {
                    root: root.into(),
                    expected,
                });
            }
            _ => {
                return Err(
                    "connection journal requires root and independently expected head".into(),
                )
            }
        }
        if connection_catalog.is_some()
            && data_at_rest_profile_from(std::env::var("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE"))?
                != "development"
        {
            return Err("connection catalog preview is restricted to development profile pending at-rest qualification".into());
        }
        let segmented_provider = match std::env::var("CCOS_ENTERPRISE_SEGMENTED_PROVIDER") {
            Err(std::env::VarError::NotPresent)=>false,
            Ok(value) if value=="0"=>false,
            Ok(value) if value=="1" && governed_memory_root.is_some() && envelope.is_none()
                && data_at_rest_profile_from(std::env::var("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE"))?=="development"=>true,
            _=>return Err("segmented provider requires explicit development plaintext profile with governed provider".into()),
        };
        let shard_manifest = match (std::env::var_os("CCOS_ENTERPRISE_SHARD_MANIFEST"),std::env::var_os("CCOS_ENTERPRISE_SHARD_MANIFEST_SHA256")) {
            (None,None)=>None,
            (Some(path),Some(digest)) if !path.is_empty() && governed_memory_root.is_some() && envelope.is_none()
                && data_at_rest_profile_from(std::env::var("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE"))?=="development" => {
                let digest=digest.to_str().ok_or("shard manifest digest must be UTF-8")?;
                Some((PathBuf::from(path),decode_hex_32(digest)?))
            }
            _=>return Err("shard manifest requires exact pin, plaintext development profile and primary provider".into()),
        };
        let state_dir = PathBuf::from(required_env("CCOS_ENTERPRISE_STATE_DIR")?);
        validate_data_at_rest_profile(
            &tenant,
            &state_dir,
            governed_memory_root.as_deref(),
            evidence_roots.as_ref(),
            corpus_root.as_deref(),
            envelope.is_some(),
        )?;
        Ok(Self {
            audience: required_env("CCOS_ENTERPRISE_AUDIENCE")?,
            issuer_kid: required_env("CCOS_ENTERPRISE_ISSUER_KID")?,
            issuer_public_key: decode_hex_32(&required_env(
                "CCOS_ENTERPRISE_ISSUER_PUBLIC_KEY_HEX",
            )?)?,
            identity_token: required_env("CCOS_ENTERPRISE_IDENTITY_TOKEN")?,
            tenant,
            model,
            token_budget: positive_u64(
                "CCOS_ENTERPRISE_TOKEN_BUDGET",
                &required_env("CCOS_ENTERPRISE_TOKEN_BUDGET")?,
            )?,
            call_cost_tokens: std::env::var("CCOS_ENTERPRISE_CALL_COST_TOKENS")
                .ok()
                .map(|v| positive_u64("CCOS_ENTERPRISE_CALL_COST_TOKENS", &v))
                .transpose()?
                .unwrap_or(1),
            state_dir,
            governed_memory_root,
            envelope,
            corpus_root,
            evidence_roots,
            document_ranker,
            bootstrap_cost_bounded,
            connection_catalog,
            segmented_provider,
            shard_manifest,
            crash_recovery: switch("CCOS_ENTERPRISE_CRASH_RECOVERY", false)?,
            core_tools: switch("CCOS_ENTERPRISE_CORE_TOOLS", true)?,
        })
    }
}

/// Optional dense/fused ranking for `memory.document_recall` (default: lexical BM25, unchanged).
///
/// * `CCOS_ENTERPRISE_DOCUMENT_RANKING` = `lexical_bm25` (default) | `dense` | `fused`
/// * `CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR`: pinned sentence-transformer directory
///   (`config.json`, `tokenizer.json`, `model.safetensors`, e.g. all-MiniLM-L6-v2), loaded once
///   on CPU by the pure-Rust `ccos-dense-encoder` (no GPU/CUDA). Required for dense/fused,
///   refused otherwise.
/// * `CCOS_ENTERPRISE_DOCUMENT_FUSED_ALPHA` (default 0.5), `CCOS_ENTERPRISE_DOCUMENT_FUSED_POOL`
///   (default 100): fused only.
/// * `CCOS_ENTERPRISE_DOCUMENT_ENCODER_LABEL`: identifier echoed as `ranking_encoder`
///   (default: the directory name).
///
/// Misconfiguration fails the boot instead of silently falling back to another mode.
fn document_ranker_from_env(
    governed_memory: bool,
) -> Result<ccos_enterprise_mcp::DocumentRanker, String> {
    use ccos_enterprise_mcp::{DocumentRanker, DocumentRankingMode};
    let var = |name: &str| -> Result<Option<String>, String> {
        match std::env::var(name) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
        }
    };
    let mode = DocumentRankingMode::parse(
        var("CCOS_ENTERPRISE_DOCUMENT_RANKING")?.as_deref(),
        var("CCOS_ENTERPRISE_DOCUMENT_FUSED_ALPHA")?.as_deref(),
        var("CCOS_ENTERPRISE_DOCUMENT_FUSED_POOL")?.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    let dir = std::env::var_os("CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR");
    let label = var("CCOS_ENTERPRISE_DOCUMENT_ENCODER_LABEL")?;
    if !mode.needs_encoder() {
        if dir.is_some() || label.is_some() {
            return Err(
                "CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR/LABEL require CCOS_ENTERPRISE_DOCUMENT_RANKING=dense|fused"
                    .into(),
            );
        }
        return Ok(DocumentRanker::lexical());
    }
    if !governed_memory {
        return Err("dense/fused document ranking requires a governed provider".into());
    }
    let dir = match dir {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => {
            return Err(format!(
                "CCOS_ENTERPRISE_DOCUMENT_RANKING={} requires CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR",
                mode.label()
            ))
        }
    };
    let encoder = ccos_dense_encoder::BertSentenceEncoder::load(
        &dir,
        ccos_dense_encoder::DEFAULT_MAX_LEN,
        ccos_dense_encoder::DEFAULT_THREADS,
    )
    .map_err(|e| format!("cannot load document encoder: {e}"))?;
    let label = label.unwrap_or_else(|| {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sentence-encoder".into())
    });
    DocumentRanker::with_encoder(mode, Box::new(encoder), label).map_err(|e| e.to_string())
}

fn validate_data_at_rest_profile(
    tenant: &str,
    state_dir: &Path,
    governed_memory_root: Option<&Path>,
    evidence_roots: Option<&(PathBuf, PathBuf)>,
    corpus_root: Option<&Path>,
    envelope_configured: bool,
) -> Result<(), String> {
    let profile = data_at_rest_profile_from(std::env::var("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE"))?;
    match profile.as_str() {
        "development" => {
            if std::env::var_os("CCOS_ENTERPRISE_DATA_AT_REST_POLICY").is_some()
                || std::env::var_os("CCOS_ENTERPRISE_BACKUP_ROOTS_JSON").is_some()
                || std::env::var_os("CCOS_ENTERPRISE_PURGE_FLOOR_RECEIPT").is_some()
                || std::env::var_os("CCOS_ENTERPRISE_BACKUP_RECONCILIATION_RECEIPTS_JSON").is_some()
            {
                return Err("data-at-rest policy inputs require the production profile".into());
            }
            Ok(())
        }
        "production" => {
            let path = PathBuf::from(required_env("CCOS_ENTERPRISE_DATA_AT_REST_POLICY")?);
            let policy = read_data_at_rest_policy(&path)?;
            let backup_roots: Vec<PathBuf> =
                serde_json::from_str(&required_env("CCOS_ENTERPRISE_BACKUP_ROOTS_JSON")?)
                    .map_err(|_| "CCOS_ENTERPRISE_BACKUP_ROOTS_JSON must be a JSON path array")?;
            let purge_floor_receipt =
                PathBuf::from(required_env("CCOS_ENTERPRISE_PURGE_FLOOR_RECEIPT")?);
            let backup_receipts: Vec<PathBuf> = serde_json::from_str(&required_env(
                "CCOS_ENTERPRISE_BACKUP_RECONCILIATION_RECEIPTS_JSON",
            )?)
            .map_err(|_| {
                "CCOS_ENTERPRISE_BACKUP_RECONCILIATION_RECEIPTS_JSON must be a JSON path array"
            })?;
            validate_production_data_at_rest_policy(
                &policy,
                state_dir,
                governed_memory_root,
                evidence_roots,
                &backup_roots,
                RestoreEvidence {
                    tenant,
                    purge_floor_receipt_path: &purge_floor_receipt,
                    backup_receipt_paths: &backup_receipts,
                },
                envelope_configured,
            )?;
            validate_production_corpus(&policy, corpus_root)
        }
        _ => Err("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE must be development or production".into()),
    }
}

fn data_at_rest_profile_from(value: Result<String, std::env::VarError>) -> Result<String, String> {
    match value {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Ok("development".into()),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE is not valid UTF-8".into())
        }
    }
}

fn read_data_at_rest_policy(path: &Path) -> Result<DataAtRestPolicy, String> {
    reject_symlink_components(path, "data-at-rest policy")?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "data-at-rest policy is unavailable".to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("data-at-rest policy must be a regular non-symlink file".into());
    }
    let file =
        fs::File::open(path).map_err(|_| "data-at-rest policy is unavailable".to_string())?;
    let mut bytes = Vec::new();
    file.take((DATA_AT_REST_POLICY_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "data-at-rest policy cannot be read".to_string())?;
    if bytes.len() > DATA_AT_REST_POLICY_MAX_BYTES {
        return Err("data-at-rest policy exceeds 64 KiB".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "data-at-rest policy is invalid JSON".into())
}

fn canonical_trusted_directory(path: &Path, label: &str) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    reject_symlink_components(path, label)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| format!("{label} is unavailable"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("{label} must be a trusted non-symlink directory"));
    }
    fs::canonicalize(path).map_err(|_| format!("{label} cannot be canonicalized"))
}

fn reject_symlink_components(path: &Path, label: &str) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .map_err(|_| format!("{label} has an unavailable path component"))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("{label} must not contain symlink path components"));
        }
    }
    Ok(())
}

fn read_bounded_json<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Result<T, String> {
    reject_symlink_components(path, label)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| format!("{label} is unavailable"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| format!("{label} is unavailable"))?
        .take((DATA_AT_REST_EVIDENCE_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("{label} cannot be read"))?;
    if bytes.len() > DATA_AT_REST_EVIDENCE_MAX_BYTES {
        return Err(format!("{label} exceeds 1 MiB"));
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("{label} is invalid JSON"))
}

fn sha256_regular_file(path: &Path, label: &str) -> Result<String, String> {
    reject_symlink_components(path, label)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| format!("{label} is unavailable"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if metadata.len() > DATA_AT_REST_EVIDENCE_MAX_BYTES as u64 {
        return Err(format!("{label} exceeds 1 MiB"));
    }
    let mut file = fs::File::open(path).map_err(|_| format!("{label} is unavailable"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| format!("{label} cannot be read"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(unix)]
type RootIdentity = (u64, u64);
#[cfg(not(unix))]
type RootIdentity = PathBuf;

#[cfg(unix)]
fn root_identity(path: &Path) -> Result<RootIdentity, String> {
    use std::os::unix::fs::MetadataExt;

    let metadata =
        fs::metadata(path).map_err(|_| "durable root identity cannot be inspected".to_string())?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn root_identity(path: &Path) -> Result<RootIdentity, String> {
    fs::canonicalize(path).map_err(|_| "durable root identity cannot be inspected".to_string())
}

fn insert_distinct_root(
    roots: &mut std::collections::BTreeSet<PathBuf>,
    identities: &mut std::collections::BTreeSet<RootIdentity>,
    root: PathBuf,
) -> Result<(), String> {
    let identity = root_identity(&root)?;
    if !roots.insert(root) || !identities.insert(identity) {
        return Err(
            "durable roots must not alias each other by path or filesystem identity".into(),
        );
    }
    Ok(())
}

fn ensure_external_receipt(
    path: &Path,
    roots: &std::collections::BTreeSet<PathBuf>,
) -> Result<(), String> {
    let canonical = fs::canonicalize(path)
        .map_err(|_| "data-at-rest receipt cannot be canonicalized".to_string())?;
    if roots.iter().any(|root| canonical.starts_with(root)) {
        return Err(
            "data-at-rest receipts must be retained outside declared lifecycle roots".into(),
        );
    }
    Ok(())
}

fn validate_policy_root(
    configured: &Path,
    declared: &AtRestRoot,
    expected_protection: AtRestProtection,
    label: &str,
) -> Result<PathBuf, String> {
    if declared.protection != expected_protection {
        return Err(format!("{label} has the wrong at-rest protection class"));
    }
    if declared.key_scope.is_empty()
        || declared.key_scope.len() > 256
        || declared.key_scope.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "{label} key_scope must be a bounded opaque reference"
        ));
    }
    let configured = canonical_trusted_directory(configured, label)?;
    let declared_root = canonical_trusted_directory(&declared.root, label)?;
    if configured != declared_root {
        return Err(format!("{label} does not match the configured root"));
    }
    Ok(configured)
}

/// A corpus must be declared, as encrypted by the application, apart from the
/// roots that were validated with the rest of the policy.
fn validate_production_corpus(
    policy: &DataAtRestPolicy,
    corpus_root: Option<&Path>,
) -> Result<(), String> {
    let (configured, declared) = match (corpus_root, &policy.corpus) {
        (None, None) => return Ok(()),
        (Some(configured), Some(declared)) => (configured, declared),
        _ => return Err("the corpus and its at-rest declaration must be complete".into()),
    };
    let corpus = validate_policy_root(
        configured,
        declared,
        AtRestProtection::ApplicationEnvelope,
        "corpus root",
    )?;
    let others = [&policy.state, &policy.governed_provider]
        .into_iter()
        .chain(&policy.evidence_knowledge)
        .chain(&policy.source_blobs)
        .chain(&policy.backup_roots);
    for other in others {
        let other = canonical_trusted_directory(&other.root, "declared root")?;
        if other.starts_with(&corpus) || corpus.starts_with(&other) {
            return Err("the corpus root overlaps another declared root".into());
        }
    }
    Ok(())
}

fn validate_production_data_at_rest_policy(
    policy: &DataAtRestPolicy,
    state_dir: &Path,
    governed_memory_root: Option<&Path>,
    evidence_roots: Option<&(PathBuf, PathBuf)>,
    configured_backup_roots: &[PathBuf],
    restore_evidence: RestoreEvidence<'_>,
    envelope_configured: bool,
) -> Result<(), String> {
    if policy.schema_version != 1 {
        return Err("unsupported data-at-rest policy schema".into());
    }
    if policy.key_policy_ref.is_empty()
        || policy.key_policy_ref.len() > 512
        || policy.key_policy_ref.chars().any(char::is_whitespace)
    {
        return Err("key_policy_ref must be a bounded opaque reference".into());
    }
    if !envelope_configured {
        return Err("production data-at-rest profile requires the provider envelope".into());
    }
    let provider = governed_memory_root
        .ok_or("production data-at-rest profile requires a governed provider root")?;

    let mut roots = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    let state = validate_policy_root(
        state_dir,
        &policy.state,
        AtRestProtection::OperatorManagedEncryptedVolume,
        "state root",
    )?;
    insert_distinct_root(&mut roots, &mut identities, state)?;
    let provider = validate_policy_root(
        provider,
        &policy.governed_provider,
        AtRestProtection::ApplicationEnvelope,
        "governed provider root",
    )?;
    insert_distinct_root(&mut roots, &mut identities, provider.clone())?;

    match (
        evidence_roots,
        &policy.evidence_knowledge,
        &policy.source_blobs,
    ) {
        (None, None, None) => {}
        (Some((knowledge, blobs)), Some(declared_knowledge), Some(declared_blobs)) => {
            for (configured, declared, label) in [
                (
                    knowledge.as_path(),
                    declared_knowledge,
                    "evidence knowledge root",
                ),
                (blobs.as_path(), declared_blobs, "source blobs root"),
            ] {
                let root = validate_policy_root(
                    configured,
                    declared,
                    AtRestProtection::OperatorManagedEncryptedVolume,
                    label,
                )?;
                insert_distinct_root(&mut roots, &mut identities, root)?;
            }
        }
        _ => {
            return Err(
                "production evidence roots and their at-rest declarations must be complete".into(),
            );
        }
    }

    if configured_backup_roots.is_empty() || policy.backup_roots.is_empty() {
        return Err("production data-at-rest policy requires at least one backup root".into());
    }
    if configured_backup_roots.len() != policy.backup_roots.len() {
        return Err("configured backup roots do not match the policy inventory".into());
    }
    let mut canonical_backups = Vec::new();
    for (configured, backup) in configured_backup_roots.iter().zip(&policy.backup_roots) {
        let root = validate_policy_root(
            configured,
            backup,
            AtRestProtection::OperatorManagedEncryptedVolume,
            "backup root",
        )?;
        insert_distinct_root(&mut roots, &mut identities, root)?;
        canonical_backups.push((
            fs::canonicalize(configured)
                .map_err(|_| "backup root cannot be canonicalized".to_string())?,
            backup,
        ));
    }

    let floor_receipt: PurgeFloorReceipt = read_bounded_json(
        restore_evidence.purge_floor_receipt_path,
        "purge-floor receipt",
    )?;
    ensure_external_receipt(restore_evidence.purge_floor_receipt_path, &roots)?;
    if floor_receipt.schema_version != 1
        || floor_receipt.tenant != restore_evidence.tenant
        || !valid_sha256(&floor_receipt.floor_sha256)
    {
        return Err("purge-floor receipt is invalid".into());
    }
    let receipt_provider = canonical_trusted_directory(
        &floor_receipt.provider_root,
        "purge-floor receipt provider root",
    )?;
    if receipt_provider != provider {
        return Err("purge-floor receipt is not bound to the configured provider".into());
    }
    let floor_hash = sha256_regular_file(
        &provider.join(PROVIDER_PURGE_FLOOR_FILE),
        "live provider purge floor",
    )?;
    if !floor_hash.eq_ignore_ascii_case(&floor_receipt.floor_sha256) {
        return Err("live provider purge floor does not match retained external evidence".into());
    }

    if restore_evidence.backup_receipt_paths.len() != canonical_backups.len() {
        return Err("every backup root requires one reconciliation receipt".into());
    }
    for ((backup_root, backup), receipt_path) in canonical_backups
        .iter()
        .zip(restore_evidence.backup_receipt_paths)
    {
        let receipt: BackupReconciliationReceipt =
            read_bounded_json(receipt_path, "backup reconciliation receipt")?;
        ensure_external_receipt(receipt_path, &roots)?;
        if receipt.schema_version != 1
            || receipt.key_policy_ref != policy.key_policy_ref
            || receipt.key_scope != backup.key_scope
            || receipt.provider_generation != floor_receipt.provider_generation
            || !valid_sha256(&receipt.manifest_sha256)
        {
            return Err("backup reconciliation receipt is not bound to the current key policy and provider generation".into());
        }
        let receipt_root = canonical_trusted_directory(
            &receipt.backup_root,
            "backup reconciliation receipt root",
        )?;
        if &receipt_root != backup_root {
            return Err("backup reconciliation receipt is not bound to its backup root".into());
        }
        let manifest_hash = sha256_regular_file(
            &backup_root.join(BACKUP_MANIFEST_FILE),
            "backup reconciliation manifest",
        )?;
        if !manifest_hash.eq_ignore_ascii_case(&receipt.manifest_sha256) {
            return Err("backup reconciliation manifest does not match its receipt".into());
        }
    }
    Ok(())
}

fn required_env(name: &str) -> Result<String, String> {
    let value =
        std::env::var(name).map_err(|_| format!("missing required environment variable {name}"))?;
    let value = value.trim();
    if value.is_empty() {
        Err(format!("required environment variable {name} is empty"))
    } else {
        Ok(value.to_string())
    }
}

fn positive_u64(name: &str, value: &str) -> Result<u64, String> {
    let value = value
        .parse::<u64>()
        .map_err(|_| format!("{name} must be a positive integer"))?;
    if value == 0 {
        Err(format!("{name} must be greater than zero"))
    } else {
        Ok(value)
    }
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "CCOS_ENTERPRISE_ISSUER_PUBLIC_KEY_HEX must be 64 hexadecimal characters".into(),
        );
    }
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| "invalid issuer public key hex".to_string())?;
    }
    Ok(out)
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EffectState {
    Started,
    Succeeded,
    Failed,
    Settled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EffectRecord {
    request_id: String,
    tenant: String,
    actor: String,
    tool: String,
    model: String,
    cost_tokens: u64,
    state: EffectState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skill_source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_sha256: Option<String>,
    /// Provider generation selected before a governed mutation started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_base_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_image_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_purged_assets: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governed_key_id: Option<String>,
}

impl EffectRecord {
    fn from_request(
        request: &GatewayRequest,
        meta: &Meta,
        cost_tokens: u64,
        arguments: &Value,
    ) -> Self {
        Self {
            request_id: request.request_id.clone(),
            tenant: request.tenant.clone(),
            actor: request.actor.clone(),
            tool: request.tool.clone(),
            model: meta.model.clone(),
            cost_tokens,
            state: EffectState::Started,
            turn_id: Some(meta.turn_id.clone()),
            step_id: Some(meta.step_id.clone()),
            execution_attempt_id: Some(meta.execution_attempt_id.clone()),
            skill_source_sha256: if request.tool == "memory.ingest" {
                arguments
                    .get("source")
                    .and_then(Value::as_str)
                    .map(source_sha256)
            } else {
                None
            },
            output_sha256: None,
            governed_base_generation: None,
            governed_generation: None,
            governed_asset_id: None,
            governed_image_sha256: None,
            governed_purged_assets: None,
            governed_key_id: None,
        }
    }

    fn execution(&self) -> Result<DispatchExecution, String> {
        let turn = self.turn_id.as_deref().ok_or_else(|| {
            "effect marker predates execution correlation (missing turn_id)".to_string()
        })?;
        let step = self.step_id.as_deref().ok_or_else(|| {
            "effect marker predates execution correlation (missing step_id)".to_string()
        })?;
        let attempt = self.execution_attempt_id.as_deref().ok_or_else(|| {
            "effect marker predates execution correlation (missing execution_attempt_id)"
                .to_string()
        })?;
        Ok(DispatchExecution::new(turn, step, attempt))
    }
}

fn effect_path(root: &Path) -> PathBuf {
    root.join(GOVERNANCE_DIR).join(EFFECT_FILE)
}

fn execution_root(root: &Path) -> PathBuf {
    root.join(EXECUTION_DIR)
}

fn correlation_path(root: &Path, tenant: &str) -> PathBuf {
    execution_root(root).join(tenant).join(CORRELATION_FILE)
}

fn write_effect(path: &Path, record: &EffectRecord) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|error| format!("cannot serialize durable effect marker: {error}"))?;
    ccos_core::util::write_durable(path, &bytes)
        .map_err(|error| format!("cannot persist durable effect marker: {error}"))
}

fn read_effect(path: &Path) -> Result<Option<EffectRecord>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| format!("durable effect marker is corrupt: {error}")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read durable effect marker: {error}")),
    }
}

/// The deployment before an admission. The audit trail only grows, so the
/// records that precede the checkpoint are read from the deployment itself:
/// copying them would make every call slower than the one before.
#[derive(Clone)]
struct DeploymentCheckpoint {
    snapshot: DeploymentSnapshot,
    governance: Vec<GovernanceRecord>,
}

impl DeploymentCheckpoint {
    fn capture(deployment: &Deployment) -> Self {
        Self {
            snapshot: deployment.snapshot(),
            governance: deployment.governance().cloned().collect(),
        }
    }

    fn restore(self, current: &Deployment) -> Result<Deployment, String> {
        let audit: Vec<AuditRecord> = current
            .audit()
            .take_while(|record| record.sequence < self.snapshot.sequence_watermark)
            .cloned()
            .collect();
        Deployment::restore(self.snapshot, &audit, &self.governance)
            .map_err(|error| format!("cannot roll back failed backend admission: {error}"))
    }
}

fn persist_deployment(store: &mut Store, deployment: &Deployment) -> Result<(), String> {
    let snapshot = deployment.snapshot();
    if store.next_sequence() > snapshot.sequence_watermark {
        return Err(format!(
            "durable audit is ahead of runtime: store={}, runtime={}",
            store.next_sequence(),
            snapshot.sequence_watermark
        ));
    }

    let mut decisions: Vec<AuditRecord> = deployment
        .audit()
        .rev()
        .take_while(|record| record.sequence >= store.next_sequence())
        .cloned()
        .collect();
    decisions.reverse();
    if !decisions.is_empty() {
        store
            .append(&decisions)
            .map_err(|error| format!("cannot persist Enterprise audit: {error}"))?;
    }
    if store.next_sequence() != snapshot.sequence_watermark {
        return Err(format!(
            "runtime audit window cannot fill durable gap: store={}, runtime={}",
            store.next_sequence(),
            snapshot.sequence_watermark
        ));
    }

    let governance: Vec<GovernanceRecord> = deployment
        .governance()
        .filter(|record| record.ordinal >= store.next_ordinal())
        .cloned()
        .collect();
    if !governance.is_empty() {
        store
            .append_governance(&governance)
            .map_err(|error| format!("cannot persist Enterprise governance journal: {error}"))?;
    }

    // Journal first, snapshot second. If the process dies between them,
    // Deployment::restore folds the durable journal tail over the older
    // snapshot. The inverse order could checkpoint a charge whose decision
    // never reached the journal.
    store
        .save_snapshot(&snapshot)
        .map_err(|error| format!("cannot persist Enterprise snapshot: {error}"))?;

    // At this instant the runtime watermark and the durable sequence agree,
    // which is exactly compaction's precondition. A failed rotation is a
    // durability failure like any other: the caller poisons and stops.
    let live_len = fs::metadata(store.root().join(ccos_enterprise_store::JOURNAL_FILE))
        .map(|meta| meta.len())
        .unwrap_or(0);
    if live_len >= COMPACTION_THRESHOLD_BYTES {
        store
            .compact(&snapshot)
            .map_err(|error| format!("cannot compact Enterprise journal: {error}"))?;
    }
    Ok(())
}

struct TenantBackend {
    root: PathBuf,
    effect_path: PathBuf,
    sessions: BTreeMap<String, AgentSession>,
    armed: Option<EffectRecord>,
    outcome_uncertain: bool,
}

impl TenantBackend {
    fn new(root: PathBuf) -> Self {
        Self {
            effect_path: effect_path(&root),
            root,
            sessions: BTreeMap::new(),
            armed: None,
            outcome_uncertain: false,
        }
    }

    fn session(&mut self, tenant: &str) -> Result<&mut AgentSession, String> {
        if !is_canonical_identifier(tenant) {
            return Err("backend received non-canonical tenant id".into());
        }
        if !self.sessions.contains_key(tenant) {
            let dir = self.root.join(tenant);
            fs::create_dir_all(&dir)
                .map_err(|error| format!("cannot create tenant state directory: {error}"))?;
            let session = AgentSession::open(dir.join("workspace.ccos"))
                .map_err(|error| format!("cannot open tenant Core session: {error}"))?;
            self.sessions.insert(tenant.to_string(), session);
        }
        self.sessions
            .get_mut(tenant)
            .ok_or_else(|| "tenant session disappeared".into())
    }

    fn arm(&mut self, effect: EffectRecord) -> Result<(), String> {
        if self.armed.is_some() {
            return Err("backend already has an armed effect".into());
        }
        self.outcome_uncertain = false;
        self.armed = Some(effect);
        Ok(())
    }

    fn disarm(&mut self) {
        self.armed = None;
    }

    fn outcome_uncertain(&self) -> bool {
        self.outcome_uncertain
    }

    fn discard_session(&mut self, tenant: &str) {
        self.sessions.remove(tenant);
    }

    fn settle_marker(&mut self, request_id: &str) -> Result<(), String> {
        let Some(mut record) = read_effect(&self.effect_path)? else {
            return Err("durable effect marker disappeared before settlement".into());
        };
        if record.request_id != request_id {
            return Err("durable effect marker belongs to a different request".into());
        }
        record.state = EffectState::Settled;
        write_effect(&self.effect_path, &record)
    }
}

impl Backend for TenantBackend {
    fn dispatch(
        &mut self,
        tenant: &str,
        core_tool: &str,
        arguments: &Value,
    ) -> Result<Value, String> {
        let mut effect = self
            .armed
            .take()
            .ok_or_else(|| "governed backend dispatch had no armed request context".to_string())?;
        if effect.tenant != tenant {
            return Err("armed request tenant did not match governed dispatch".into());
        }
        effect.state = EffectState::Started;
        write_effect(&self.effect_path, &effect)?;

        let backend_result = (|| {
            let session = self.session(tenant)?;
            let request = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": core_tool, "arguments": arguments }
            });
            let response = ccos_core::mcp::handle(session, &request)
                .ok_or_else(|| "Core returned no tools/call response".to_string())?;
            if let Some(error) = response.get("error") {
                return Err(format!("Core tools/call failed: {error}"));
            }
            let result = response
                .get("result")
                .cloned()
                .ok_or_else(|| "Core tools/call response had no result".to_string())?;
            if result.get("isError").and_then(Value::as_bool) == Some(true) {
                return Err(format!("Core tool reported failure: {result}"));
            }
            if permission_for(core_tool) == Some("memory.write") {
                session
                    .checkpoint()
                    .map_err(|error| format!("tenant checkpoint failed: {error}"))?;
            }
            Ok(result)
        })();

        match backend_result {
            Ok(value) => {
                effect.state = EffectState::Succeeded;
                effect.output_sha256 = Some(
                    successful_output_sha256(&value)
                        .map_err(|error| format!("cannot hash successful Core result: {error}"))?,
                );
                if let Err(error) = write_effect(&self.effect_path, &effect) {
                    self.outcome_uncertain = true;
                    return Err(format!(
                        "Core succeeded but durable outcome marker failed: {error}"
                    ));
                }
                Ok(value)
            }
            Err(error) => {
                effect.state = EffectState::Failed;
                effect.output_sha256 = Some(failed_output_sha256(&error));
                if let Err(marker_error) = write_effect(&self.effect_path, &effect) {
                    return Err(format!(
                        "{error}; additionally could not persist failed outcome: {marker_error}"
                    ));
                }
                Err(error)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PendingExecution {
    tenant: String,
    execution: DispatchExecution,
}

struct JournaledBackend {
    execution: ExecutionBackend<TenantBackend>,
    pending: Option<PendingExecution>,
}

impl JournaledBackend {
    fn new(inner: TenantBackend, root: impl AsRef<Path>) -> Self {
        Self {
            execution: ExecutionBackend::new(inner, root),
            pending: None,
        }
    }

    fn arm(
        &mut self,
        tenant: &str,
        execution: DispatchExecution,
        effect: EffectRecord,
    ) -> Result<(), String> {
        if self.pending.is_some() {
            return Err("execution backend already has a pending request".into());
        }
        self.execution.inner_mut().arm(effect)?;
        self.pending = Some(PendingExecution {
            tenant: tenant.to_string(),
            execution,
        });
        Ok(())
    }

    fn clear(&mut self) {
        self.pending = None;
        self.execution.inner_mut().disarm();
    }

    fn inner(&self) -> &TenantBackend {
        self.execution.inner()
    }
    fn inner_mut(&mut self) -> &mut TenantBackend {
        self.execution.inner_mut()
    }

    fn reconcile_effect(&mut self, effect: &EffectRecord) -> Result<(), String> {
        let execution = effect.execution()?;
        let hash = effect.output_sha256.as_deref().ok_or_else(|| {
            "effect marker has no output_sha256 for execution reconciliation".to_string()
        })?;
        let success = effect.state == EffectState::Succeeded;
        self.execution
            .reconcile_finished(&effect.tenant, &execution.call_id, success, hash)
            .map_err(|error| error.to_string())
    }

    fn ensure_no_unknown_outcomes(&mut self, tenant: &str) -> Result<(), String> {
        self.execution
            .ensure_no_unknown_outcomes(tenant)
            .map_err(|error| error.to_string())
    }

    /// Finish as failed every started call that has no outcome.
    fn close_undispatched(&mut self, tenant: &str, reason: &str) -> Result<Vec<String>, String> {
        let open: Vec<String> = self
            .execution
            .recover_tools(tenant)
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter(|call| call.disposition == execution::ToolRecoveryDisposition::OutcomeUnknown)
            .map(|call| call.call_id)
            .collect();
        for call_id in &open {
            self.execution
                .reconcile_finished(tenant, call_id, false, &failed_output_sha256(reason))
                .map_err(|error| error.to_string())?;
        }
        Ok(open)
    }

    #[cfg(test)]
    fn recover_tools(&mut self, tenant: &str) -> Result<Vec<execution::ToolRecovery>, String> {
        self.execution
            .recover_tools(tenant)
            .map_err(|error| error.to_string())
    }
}

impl Backend for JournaledBackend {
    fn dispatch(
        &mut self,
        tenant: &str,
        core_tool: &str,
        arguments: &Value,
    ) -> Result<Value, String> {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| "governed dispatch had no execution attempt context".to_string())?;
        if pending.tenant != tenant {
            return Err("execution attempt tenant did not match governed dispatch".into());
        }
        self.execution
            .dispatch_with_context(tenant, &pending.execution, core_tool, arguments)
            .map_err(|error| error.to_string())
    }
}

struct Meta {
    tenant: String,
    actor: String,
    agent_id: String,
    host: String,
    profile: String,
    host_session_id: String,
    request_id: String,
    trace_id: String,
    model: String,
    turn_id: String,
    step_id: String,
    tool_call_id: Option<String>,
    execution_attempt_id: String,
}

fn valid_host_meta_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_HOST_META_BYTES && !value.chars().any(char::is_control)
}

fn valid_trace_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_meta(params: &Value) -> Result<Meta, ()> {
    let meta = params
        .get("_meta")
        .and_then(|v| v.get("ccos"))
        .and_then(Value::as_object)
        .ok_or(())?;
    let field = |name: &str| {
        let value = meta
            .get(name)
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or(())?;
        valid_host_meta_value(value)
            .then(|| value.to_string())
            .ok_or(())
    };
    let optional_field = |name: &str| match meta.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => {
            let value = value.trim();
            valid_host_meta_value(value)
                .then(|| Some(value.to_string()))
                .ok_or(())
        }
        Some(_) => Err(()),
    };
    let trace_id = field("trace_id")?;
    if !valid_trace_id(&trace_id) {
        return Err(());
    }
    Ok(Meta {
        tenant: field("tenant_id")?,
        actor: field("actor_id")?,
        agent_id: field("agent_id")?,
        host: field("host")?,
        profile: field("dsh_profile")?,
        host_session_id: field("dsh_session_id")?,
        request_id: field("request_id")?,
        trace_id,
        model: field("model")?,
        turn_id: field("turn_id")?,
        step_id: field("step_id")?,
        tool_call_id: optional_field("tool_call_id")?,
        execution_attempt_id: field("execution_attempt_id")?,
    })
}

struct Server {
    config: Config,
    authenticator: TokenAuthenticator,
    org: String,
    actor: String,
    store: Store,
    skill_store: SkillStore,
    skill_projection: ProjectionState,
    correlation: execution::ExecutionJournal,
    front_door: GovernedMcp<JournaledBackend>,
    governed_memory: Option<ccos_enterprise_provider_adapter::generation::ProviderGenerationStore>,
    corpus: Option<Corpus>,
    evidence: Option<served_provenance::ServedEvidence>,
    document_index: Option<served_governed_stdio::DocumentIndex>,
    connection_catalog: Option<GovernedConnectionCatalog>,
    sharded_recall: Option<ShardedRecall>,
    poisoned: Option<String>,
}

impl Server {
    fn provision(config: &Config, org: &str, actor: &str) -> Result<Deployment, String> {
        let mut deployment = Deployment::new();
        deployment.add_role(ROLE_NAME, &["memory.read", "memory.write"]);
        if config.core_tools {
            govern_catalogue(&mut deployment);
        }
        govern_skill_catalogue(&mut deployment);
        if config.governed_memory_root.is_some() {
            ccos_enterprise_mcp::govern_governed_context(&mut deployment);
            ccos_enterprise_mcp::govern_governed_document_recall(&mut deployment);
            ccos_enterprise_mcp::govern_governed_evidence_write(&mut deployment);
            ccos_enterprise_mcp::govern_governed_purge(&mut deployment);
        }
        if config.corpus_root.is_some() {
            govern_corpus(&mut deployment);
        }
        let mut tenant = TenantState::new(config.token_budget);
        tenant.allow_model(&config.model);
        if !deployment.add_tenant(org, &config.tenant, tenant) {
            return Err("configured tenant could not be provisioned".into());
        }
        if config.bootstrap_cost_bounded {
            let tenant_id = ccos_enterprise_tenancy::TenantId::validated(&config.tenant)
                .ok_or("configured cost bounded tenant is not canonical")?;
            deployment
                .tenant_mut(&config.tenant)
                .ok_or("configured tenant missing")?
                .permit_variant(AdvancedQPageVariant::CostBounded);
            deployment.activate_variant_governed(
                &tenant_id,
                AdvancedQPageVariant::CostBounded,
                None,
                now()?,
            )?;
        }
        if config.connection_catalog.is_some() {
            govern_connection_catalog(&mut deployment);
            let tenant_id = ccos_enterprise_tenancy::TenantId::validated(&config.tenant)
                .ok_or("configured connection tenant is not canonical")?;
            for variant in [
                AdvancedQPageVariant::Hierarchical,
                AdvancedQPageVariant::TemporalWindowed,
                AdvancedQPageVariant::CausalChain,
            ] {
                deployment
                    .tenant_mut(&config.tenant)
                    .ok_or("configured tenant missing")?
                    .permit_variant(variant);
                deployment.activate_variant_governed(&tenant_id, variant, None, now()?)?;
            }
        }
        if config.shard_manifest.is_some() {
            govern_sharded_recall(&mut deployment);
            let id = ccos_enterprise_tenancy::TenantId::validated(&config.tenant)
                .ok_or("invalid shard tenant")?;
            deployment
                .tenant_mut(&config.tenant)
                .ok_or("configured tenant missing")?
                .permit_variant(AdvancedQPageVariant::MultiTenantFederated);
            deployment.activate_variant_governed(
                &id,
                AdvancedQPageVariant::MultiTenantFederated,
                None,
                now()?,
            )?;
        }
        if !deployment.assign(org, actor, ROLE_NAME) {
            return Err("configured actor could not be assigned the DSH memory role".into());
        }
        Ok(deployment)
    }

    fn validate_restored_snapshot(
        config: &Config,
        org: &str,
        actor: &str,
        snapshot: &DeploymentSnapshot,
    ) -> Result<(), String> {
        if snapshot.tenants.len() != 1 {
            return Err("DSH stdio governance store must contain exactly one tenant".into());
        }
        let tenant = snapshot
            .tenants
            .get(&config.tenant)
            .ok_or_else(|| "governance store belongs to a different tenant".to_string())?;
        if tenant.owner != org {
            return Err("governance store tenant owner does not match signed identity".into());
        }
        if tenant.budget.limit != config.token_budget {
            return Err("configured token budget differs from durable tenant ledger".into());
        }
        if config.bootstrap_cost_bounded
            && (!tenant.qpages.is_active(AdvancedQPageVariant::CostBounded)
                || tenant
                    .variant_policy
                    .evaluate(AdvancedQPageVariant::CostBounded)
                    != ccos_enterprise_qpages::policy::ActivationDecision::Allowed)
        {
            return Err("cost bounded flag cannot activate an existing tenant; governed policy migration required".into());
        }
        if config.connection_catalog.is_some()
            && [
                AdvancedQPageVariant::Hierarchical,
                AdvancedQPageVariant::TemporalWindowed,
                AdvancedQPageVariant::CausalChain,
            ]
            .iter()
            .any(|variant| {
                !tenant.qpages.is_active(*variant)
                    || tenant.variant_policy.evaluate(*variant)
                        != ccos_enterprise_qpages::policy::ActivationDecision::Allowed
            })
        {
            return Err("connection catalog cannot activate existing tenant policy; explicit governed migration required".into());
        }
        if config.shard_manifest.is_some()
            && (!tenant
                .qpages
                .is_active(AdvancedQPageVariant::MultiTenantFederated)
                || tenant
                    .variant_policy
                    .evaluate(AdvancedQPageVariant::MultiTenantFederated)
                    != ccos_enterprise_qpages::policy::ActivationDecision::Allowed)
        {
            return Err("shard manifest cannot activate existing tenant policy; explicit governed migration required".into());
        }
        if !tenant.models.0.contains(&config.model) {
            return Err("configured model is absent from durable tenant allowlist".into());
        }
        if !snapshot.roles.roles_of(org, actor).contains(&ROLE_NAME) {
            return Err("signed actor does not hold the durable DSH memory role".into());
        }
        Ok(())
    }

    fn settle_recovered_success(
        deployment: &mut Deployment,
        store: &mut Store,
        identity: &ccos_enterprise_auth::AuthenticatedActor,
        effect: &EffectRecord,
    ) -> Result<(), String> {
        if let Some(record) = deployment.audit().find(|record| {
            record.tenant == effect.tenant
                && record.request_id == effect.request_id
                && record.outcome.is_forwarded()
        }) {
            if record.tool != effect.tool
                || record.actor != effect.actor
                || record.cost != effect.cost_tokens
            {
                return Err(
                    "durable successful effect differs from prior audited admission".into(),
                );
            }
            return Ok(());
        }
        let request = GatewayRequest {
            tenant: effect.tenant.clone(),
            actor: effect.actor.clone(),
            tool: effect.tool.clone(),
            request_id: effect.request_id.clone(),
        };
        let sharded = effect.tool == SHARDED_TOOL;
        let connection = connection_mode(&effect.tool).is_some();
        let advanced = advanced_kind(&effect.tool);
        if connection || advanced.is_some() {
            let tenant = ccos_enterprise_tenancy::TenantId::validated(&effect.tenant)
                .ok_or("invalid connection recovery tenant")?;
            if !deployment.connection_policy_active(&tenant) {
                return Err("connection recovery policy no longer permits both variants".into());
            }
        }
        match deployment.admit(Call {
            actor: identity,
            request: &request,
            model: &effect.model,
            cost_tokens: effect.cost_tokens,
            variant: if let Some(kind)=advanced{Some(advanced_variant(kind))}else if connection {Some(AdvancedQPageVariant::Hierarchical)} else if sharded {Some(AdvancedQPageVariant::MultiTenantFederated)} else {(effect.tool == GOVERNED_COST_BOUNDED_RECALL_TOOL).then_some(AdvancedQPageVariant::CostBounded)},
            justification: None,
        }) {
            Outcome::Forwarded | Outcome::Replayed => persist_deployment(store, deployment),
            Outcome::Refused(refusal) => Err(format!(
                "a Core effect succeeded before crash but its governance settlement is now refused: {refusal:?}"
            )),
        }
    }

    fn new(config: Config) -> Result<Self, String> {
        let current_time = now()?;
        let key = VerifyingKey::from_bytes(&config.issuer_public_key)
            .map_err(|_| "issuer public key is not valid Ed25519".to_string())?;

        fs::create_dir_all(&config.state_dir)
            .map_err(|error| format!("cannot create Enterprise state directory: {error}"))?;
        let governance_root = config.state_dir.join(GOVERNANCE_DIR);
        let mut store = if config.crash_recovery {
            let (store, tail) = Store::open_recovering(&governance_root)
                .map_err(|error| format!("cannot open Enterprise governance store: {error}"))?;
            served_recovery::repair_stores(&config, tail)?;
            store
        } else {
            Store::open(&governance_root)
                .map_err(|error| format!("cannot open Enterprise governance store: {error}"))?
        };
        let durable_revocations = store
            .load_revocations(current_time)
            .map_err(|error| format!("cannot load Enterprise revocations: {error}"))?;
        let shared_revocations = std::sync::Arc::new(std::sync::Mutex::new(durable_revocations));
        let mut authenticator = TokenAuthenticator::new(&config.audience, AuthStrength::Token)
            .with_shared_revocations(std::sync::Arc::clone(&shared_revocations));
        if !authenticator.add_issuer(&config.issuer_kid, key) {
            return Err("CCOS_ENTERPRISE_ISSUER_KID is not canonical".into());
        }
        let identity = authenticator
            .authenticate(&config.identity_token, current_time)
            .map_err(|error| format!("configured identity token was refused: {error}"))?;
        let org = identity.org().0.clone();
        let actor = identity.actor().0.clone();

        let loaded = store
            .load()
            .map_err(|error| format!("cannot load Enterprise governance store: {error}"))?;
        let mut deployment = match loaded {
            Some(loaded) => {
                if loaded.torn_tail != 0 {
                    return Err(format!(
                        "Enterprise governance journal has {} torn tail bytes; refusing automatic replay",
                        loaded.torn_tail
                    ));
                }
                Self::validate_restored_snapshot(&config, &org, &actor, &loaded.snapshot)?;
                Deployment::restore(loaded.snapshot, &loaded.journal, &loaded.governance).map_err(
                    |error| format!("cannot restore Enterprise governance state: {error}"),
                )?
            }
            None => {
                let deployment = Self::provision(&config, &org, &actor)?;
                store
                    .save_snapshot(&deployment.snapshot())
                    .map_err(|error| {
                        format!("cannot initialize Enterprise governance store: {error}")
                    })?;
                deployment
            }
        };
        {
            let revocations = shared_revocations
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            store
                .save_revocation_snapshot(&revocations)
                .map_err(|error| format!("cannot checkpoint Enterprise revocations: {error}"))?;
        }
        // Restored deployments created before this capability do not carry its
        // static tool mapping. Reapplying the same permission is idempotent.
        govern_skill_catalogue(&mut deployment);
        govern_skill_audit(&mut deployment);
        if config.shard_manifest.is_some() {
            govern_sharded_recall(&mut deployment);
        }
        if config.connection_catalog.is_some() {
            govern_connection_catalog(&mut deployment);
        }
        if config.governed_memory_root.is_some() {
            ccos_enterprise_mcp::govern_governed_context(&mut deployment);
            ccos_enterprise_mcp::govern_governed_document_recall(&mut deployment);
            ccos_enterprise_mcp::govern_governed_evidence_write(&mut deployment);
            ccos_enterprise_mcp::govern_governed_purge(&mut deployment);
        }
        if config.corpus_root.is_some() {
            govern_corpus(&mut deployment);
        }

        let skills_root = config.state_dir.join(SKILLS_DIR).join(&config.tenant);
        let skill_store = SkillStore::open(&skills_root)
            .map_err(|error| format!("cannot open Enterprise skill store: {error}"))?;
        let mut skill_projection = ProjectionState::open(&skills_root, &config.tenant)?;

        let backend = JournaledBackend::new(
            TenantBackend::new(config.state_dir.clone()),
            execution_root(&config.state_dir),
        );
        let mut front_door = GovernedMcp::new(deployment, backend);

        let marker_path = effect_path(&config.state_dir);
        if let Some(mut effect) = read_effect(&marker_path)? {
            let settled_operator_audit =
                effect.tool == SKILL_AUDIT_TOOL && effect.state == EffectState::Settled;
            if effect.tenant != config.tenant
                || (effect.actor != actor && !settled_operator_audit)
                || effect.model != config.model
                || effect.cost_tokens != config.call_cost_tokens
            {
                return Err(
                    "durable effect marker does not match configured principal/tenant".into(),
                );
            }
            if effect.state == EffectState::Started && config.crash_recovery {
                effect = served_recovery::resolve_started(&config, effect)?;
                write_effect(&marker_path, &effect)?;
            }
            match effect.state {
                EffectState::Started => {
                    return Err(format!(
                        "request {:?} crossed the durable start boundary before the previous crash; outcome is unknown and automatic replay is unsafe",
                        effect.request_id
                    ));
                }
                EffectState::Succeeded => {
                    served_governed_write::validate_recovered_evidence_effect(&config, &effect)?;
                    if effect.execution_attempt_id.is_some() {
                        front_door.backend_mut().reconcile_effect(&effect)?;
                    }
                    Self::settle_recovered_success(
                        front_door.deployment_mut(),
                        &mut store,
                        &identity,
                        &effect,
                    )?;
                    if effect.tool == "memory.ingest" {
                        if let Some(source_hash) = effect.skill_source_sha256.as_deref() {
                            skill_projection.prepare(&effect.request_id, source_hash)?;
                        }
                    }
                    effect.state = EffectState::Settled;
                    write_effect(&marker_path, &effect)?;
                }
                EffectState::Failed => {
                    if effect.execution_attempt_id.is_some() {
                        front_door.backend_mut().reconcile_effect(&effect)?;
                    }
                    effect.state = EffectState::Settled;
                    write_effect(&marker_path, &effect)?;
                }
                EffectState::Settled => {}
            }
        }

        if config.crash_recovery {
            served_recovery::close_undispatched(&config, front_door.backend_mut())?;
            served_recovery::abandon_projection(&config, &mut skill_projection)?;
        }
        front_door
            .backend_mut()
            .ensure_no_unknown_outcomes(&config.tenant)?;

        let correlation = execution::ExecutionJournal::open(
            correlation_path(&config.state_dir, &config.tenant),
            format!("tenant/{}/host-correlation", config.tenant),
        )
        .map_err(|error| format!("cannot open Enterprise host-correlation journal: {error}"))?
        .journal;

        let governed_memory = if config.governed_memory_root.is_some() {
            Some(open_governed_provider(&config)?)
        } else {
            None
        };
        let corpus = match (&config.corpus_root, &config.envelope) {
            (Some(root), Some(cipher)) => Some(
                Corpus::open(root, std::sync::Arc::clone(cipher))
                    .map_err(|error| format!("cannot open the document corpus: {error}"))?,
            ),
            _ => None,
        };
        // Derived text index: rebuilt from the verified governed assets, never stored apart.
        let document_index = governed_memory
            .as_ref()
            .map(|store| {
                served_governed_stdio::DocumentIndex::rebuild(store, &config.document_ranker)
            })
            .transpose()?;
        let connection_catalog = config
            .connection_catalog
            .as_ref()
            .map(|setup| {
                let store = governed_memory
                    .as_ref()
                    .ok_or("connection catalog requires provider")?;
                reject_symlink_components(&setup.path, "connection catalog")?;
                let metadata = fs::symlink_metadata(&setup.path)
                    .map_err(|e| format!("connection catalog metadata: {e}"))?;
                if !metadata.is_file() || metadata.len() > MAX_CATALOG_BYTES as u64 {
                    return Err("connection catalog must be one bounded regular file".into());
                }
                let mut bytes = Vec::new();
                fs::File::open(&setup.path)
                    .and_then(|file| {
                        file.take(MAX_CATALOG_BYTES as u64 + 1)
                            .read_to_end(&mut bytes)
                    })
                    .map_err(|e| format!("connection catalog read: {e}"))?;
                if let Some(journal) = &setup.journal {
                    reject_symlink_components(&journal.root, "connection journal")?;
                    let root = fs::canonicalize(&journal.root).map_err(|e| e.to_string())?;
                    let state = fs::canonicalize(&config.state_dir).map_err(|e| e.to_string())?;
                    if root.starts_with(&state) || state.starts_with(&root) {
                        return Err(
                            "connection journal must be separate from state directory".into()
                        );
                    }
                }
                GovernedConnectionCatalog::from_bytes_with_journal(
                    front_door.deployment(),
                    store,
                    setup.expected,
                    &bytes,
                    setup.journal.as_ref(),
                )
            })
            .transpose()?;

        let sharded_recall = config
            .shard_manifest
            .as_ref()
            .map(|(path, digest)| {
                let primary = governed_memory
                    .as_ref()
                    .ok_or("shard manifest requires primary provider")?;
                reject_symlink_components(path, "shard manifest")?;
                let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
                if !metadata.is_file() || metadata.len() > MAX_SHARD_MANIFEST_BYTES as u64 {
                    return Err("shard manifest must be a bounded regular file".into());
                }
                let mut bytes = Vec::new();
                fs::File::open(path)
                    .and_then(|f| {
                        f.take(MAX_SHARD_MANIFEST_BYTES as u64 + 1)
                            .read_to_end(&mut bytes)
                    })
                    .map_err(|e| e.to_string())?;
                ShardedRecall::from_bytes(
                    front_door.deployment(),
                    primary,
                    &config.state_dir,
                    &bytes,
                    *digest,
                )
            })
            .transpose()?;

        let evidence = config
            .evidence_roots
            .as_ref()
            .map(|(knowledge, blobs)| {
                served_provenance::ServedEvidence::load(&config.tenant, knowledge, blobs)
            })
            .transpose()?;
        Ok(Self {
            config,
            authenticator,
            org,
            actor,
            store,
            skill_store,
            skill_projection,
            correlation,
            front_door,
            governed_memory,
            corpus,
            evidence,
            document_index,
            connection_catalog,
            sharded_recall,
            poisoned: None,
        })
    }

    /// Returns true when the current source was permanently rejected as malformed
    /// L1 evidence. Durable store/snapshot failures remain pending and retryable.
    fn finish_skill_projection(&mut self, request_id: &str, source: &str) -> Result<bool, String> {
        let source_hash = source_sha256(source);
        self.skill_projection
            .require_match(request_id, &source_hash)?;

        if let Err(error) = parse_capture(source) {
            eprintln!(
                "ccos-enterprise-mcp: quarantining malformed DSH L1 evidence for request {request_id:?}: {error}"
            );
            self.skill_projection.clear(request_id, &source_hash)?;
            return Ok(true);
        }

        self.skill_store
            .observe_capture(SkillConfig::default(), source)
            .map_err(|error| format!("cannot project DSH L1 skill evidence: {error}"))?;
        self.skill_projection.clear(request_id, &source_hash)?;
        Ok(false)
    }

    fn recover_pending_projection(
        &mut self,
        tool: &str,
        arguments: &Value,
        request_id: &str,
    ) -> Result<Option<Value>, (i64, String)> {
        if tool != "memory.ingest" || self.skill_projection.pending().is_none() {
            return Ok(None);
        }
        let source = arguments
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "pending memory.ingest requires source".to_string()))?;
        let source_hash = source_sha256(source);
        self.skill_projection
            .require_match(request_id, &source_hash)
            .map_err(|error| {
                eprintln!("ccos-enterprise-mcp: skill projection retry refused: {error}");
                (-32000, "Enterprise skill projection mismatch".to_string())
            })?;
        let quarantined = self
            .finish_skill_projection(request_id, source)
            .map_err(|error| {
                eprintln!("ccos-enterprise-mcp: skill projection remains pending: {error}");
                (
                    -32000,
                    "Enterprise skill projection remains pending".to_string(),
                )
            })?;
        if let Some(marker) =
            read_effect(&effect_path(&self.config.state_dir)).map_err(|error| (-32000, error))?
        {
            if marker.request_id == request_id && marker.state == EffectState::Succeeded {
                self.front_door
                    .backend_mut()
                    .inner_mut()
                    .settle_marker(request_id)
                    .map_err(|error| (-32000, error))?;
            }
        }
        Ok(Some(json!({
            "content": [{ "type": "text", "text": "CCOS Enterprise replay suppressed after skill projection recovery" }],
            "structuredContent": {
                "replayed": true,
                "skill_projection_recovered": true,
                "skill_projection_quarantined": quarantined
            }
        })))
    }

    fn append_host_correlation(&mut self, tool: &str, meta: &Meta) -> Result<(), String> {
        self.correlation
            .append(execution::ExecutionEvent::HostCallCorrelated {
                call_id: meta.execution_attempt_id.clone(),
                request_id: meta.request_id.clone(),
                host: meta.host.clone(),
                host_session_id: meta.host_session_id.clone(),
                trace_id: meta.trace_id.clone(),
                agent_id: meta.agent_id.clone(),
                profile: meta.profile.clone(),
                turn_id: meta.turn_id.clone(),
                step_id: meta.step_id.clone(),
                tool_call_id: meta.tool_call_id.clone(),
                tool: tool.to_string(),
            })
            .map(|_| ())
            .map_err(|error| format!("cannot persist Enterprise host correlation: {error}"))
    }

    fn initialize(&self) -> Result<Value, (i64, String)> {
        let mut result = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "ccos-enterprise", "version": env!("CARGO_PKG_VERSION") }
        });
        if let Some(corpus) = &self.corpus {
            let status = corpus.status().map_err(|error| {
                eprintln!("ccos-enterprise-mcp: the document corpus is unavailable: {error}");
                (-32000, "document corpus unavailable".to_string())
            })?;
            result["instructions"] = corpus_instructions(&status).into();
        }
        Ok(result)
    }

    fn handle(&mut self, message: &Value) -> Option<Value> {
        let id = message.get("id")?.clone();
        let method = message.get("method")?.as_str()?;
        let result = match method {
            "initialize" => self.initialize(),
            "ping" => Ok(json!({})),
            "tools/list" => {
                enterprise_specs(self.config.core_tools, self.governed_memory.is_some()).and_then(
                    |mut tools| {
                        if self.governed_memory.is_some()
                            && self.config.bootstrap_cost_bounded
                            && self
                                .front_door
                                .deployment()
                                .tenant_variants(&self.config.tenant)
                                .is_some_and(|variants| variants.iter().any(|v| v == "CostBounded"))
                        {
                            if tools.iter().any(|tool| {
                                tool.get("name").and_then(Value::as_str)
                                    == Some(GOVERNED_COST_BOUNDED_RECALL_TOOL)
                            }) {
                                return Err((
                                    -32000,
                                    "cost bounded capability collides with catalogue".into(),
                                ));
                            }
                            tools.push(governed_cost_bounded_tool_spec());
                        }
                        if let (Some(catalog), Some(store)) =
                            (&self.connection_catalog, &self.governed_memory)
                        {
                            if catalog.is_current(store, store.tenant())
                                && self
                                    .front_door
                                    .deployment()
                                    .connection_policy_active(store.tenant())
                            {
                                for name in CONNECTION_TOOLS {
                                    if tools.iter().any(|tool| {
                                        tool.get("name").and_then(Value::as_str) == Some(name)
                                    }) {
                                        return Err((
                                            -32000,
                                            "connection capability collides with catalogue".into(),
                                        ));
                                    }
                                    tools.push(connection_tool_spec(name));
                                }
                                for name in ADVANCED_TOOLS {
                                    let kind = advanced_kind(name).expect("fixed advanced tool");
                                    if !catalog.has_advanced(kind)
                                        || !self.front_door.deployment().qpage_variant_active(
                                            store.tenant(),
                                            advanced_variant(kind),
                                        )
                                    {
                                        continue;
                                    }
                                    if tools.iter().any(|tool| {
                                        tool.get("name").and_then(Value::as_str) == Some(name)
                                    }) {
                                        return Err((
                                            -32000,
                                            "advanced QPage capability collides with catalogue"
                                                .into(),
                                        ));
                                    }
                                    tools.push(advanced_tool_spec(name));
                                }
                            }
                        }
                        if let (Some(shards), Some(primary)) =
                            (&self.sharded_recall, &self.governed_memory)
                        {
                            if shards.is_current(primary, primary.tenant())
                                && self.front_door.deployment().qpage_variant_active(
                                    primary.tenant(),
                                    AdvancedQPageVariant::MultiTenantFederated,
                                )
                            {
                                if tools.iter().any(|tool| {
                                    tool.get("name").and_then(Value::as_str) == Some(SHARDED_TOOL)
                                }) {
                                    return Err((
                                        -32000,
                                        "shard capability collides with catalogue".into(),
                                    ));
                                }
                                tools.push(sharded_tool_spec());
                            }
                        }
                        if self.corpus.is_some() {
                            tools.extend(corpus_tool_specs());
                        }
                        Ok(json!({ "tools": tools }))
                    },
                )
            }
            "tools/call" => self.call_tool(message.get("params").unwrap_or(&Value::Null)),
            OPERATOR_AUDIT_METHOD => {
                self.call_operator_audit(message.get("params").unwrap_or(&Value::Null))
            }
            "ccos/execution/event" => execution_backend::handle_lifecycle_event(
                self,
                message.get("params").unwrap_or(&Value::Null),
            ),
            _ => Err((-32601, "method not found".to_string())),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message }
            }),
        })
    }

    fn append_skill_execution_event(
        &mut self,
        tenant: &str,
        event: execution::ExecutionEvent,
    ) -> Result<(), (i64, String)> {
        match self
            .front_door
            .backend_mut()
            .execution
            .append_lifecycle_event(tenant, event)
        {
            Ok(_) => Ok(()),
            Err(error) => {
                let reason = error.to_string();
                self.poisoned = Some(reason.clone());
                eprintln!(
                    "ccos-enterprise-mcp: skill-read execution journal is not durable: {reason}"
                );
                Err((
                    -32000,
                    "Enterprise skill-read execution state is not durable".to_string(),
                ))
            }
        }
    }

    fn call_skill_tool(
        &mut self,
        identity: &ccos_enterprise_auth::AuthenticatedActor,
        request: &GatewayRequest,
        meta: &Meta,
        arguments: &Value,
    ) -> Result<Value, (i64, String)> {
        if self.skill_projection.pending().is_some() {
            return Err((
                -32000,
                "Enterprise skill projection remains pending".to_string(),
            ));
        }

        let checkpoint = DeploymentCheckpoint::capture(self.front_door.deployment());
        let execution = DispatchExecution::new(
            meta.turn_id.clone(),
            meta.step_id.clone(),
            meta.execution_attempt_id.clone(),
        );
        let mut forwarded = false;

        let response = match self.front_door.deployment_mut().admit(Call {
            actor: identity,
            request,
            model: &meta.model,
            cost_tokens: self.config.call_cost_tokens,
            variant: None,
            justification: None,
        }) {
            Outcome::Forwarded => {
                forwarded = true;
                let input_sha256 = successful_output_sha256(arguments).map_err(|error| {
                    let reason = format!("cannot hash skill-read input: {error}");
                    self.poisoned = Some(reason);
                    (
                        -32000,
                        "Enterprise skill-read input is not durable".to_string(),
                    )
                })?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolRequested {
                        turn_id: execution.turn_id.clone(),
                        step_id: execution.step_id.clone(),
                        call_id: execution.call_id.clone(),
                        tool: SKILL_READ_TOOL.to_string(),
                        input_sha256,
                    },
                )?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolStarted {
                        call_id: execution.call_id.clone(),
                    },
                )?;

                // `memory.skills` has no Core/external side effect, but this
                // durable marker is still required as a settlement witness. It
                // closes the crash window between a completed physical read and
                // the governance ledger commit without re-executing the read.
                let mut effect = EffectRecord::from_request(
                    request,
                    meta,
                    self.config.call_cost_tokens,
                    arguments,
                );
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise skill-read settlement state is not durable".to_string(),
                    ));
                }

                let skills_root = self
                    .config
                    .state_dir
                    .join(SKILLS_DIR)
                    .join(&self.config.tenant);
                let result = self
                    .skill_store
                    .load_registry(SkillConfig::default())
                    .map_err(|error| format!("cannot load Enterprise skill registry: {error}"))
                    .and_then(|registry| {
                        let trials = SkillTrialStore::open(&skills_root).map_err(|error| {
                            format!("cannot open Enterprise skill trial store: {error}")
                        })?;
                        let trial_registry = trials
                            .load_registry(SkillTrialConfig::default())
                            .map_err(|error| {
                                format!("cannot load Enterprise skill trial registry: {error}")
                            })?;
                        active_skill_tool_result_with_observational(
                            &registry,
                            &trial_registry,
                            arguments,
                        )
                    });
                let (success, output_sha256) = match &result {
                    Ok(value) => (
                        true,
                        successful_output_sha256(value).map_err(|error| {
                            let reason = format!("cannot hash skill-read output: {error}");
                            self.poisoned = Some(reason);
                            (
                                -32000,
                                "Enterprise skill-read output is not durable".to_string(),
                            )
                        })?,
                    ),
                    Err(error) => (false, failed_output_sha256(error)),
                };
                effect.state = if success {
                    EffectState::Succeeded
                } else {
                    EffectState::Failed
                };
                effect.output_sha256 = Some(output_sha256.clone());
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise skill-read outcome is not durable".to_string(),
                    ));
                }
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolFinished {
                        call_id: execution.call_id.clone(),
                        success,
                        output_sha256,
                    },
                )?;

                match result {
                    Ok(value) => value,
                    Err(error) => {
                        let restored = checkpoint.restore(self.front_door.deployment()).map_err(
                            |restore_error| {
                                self.poisoned = Some(restore_error.clone());
                                (-32000, "Enterprise admission rollback failed".to_string())
                            },
                        )?;
                        *self.front_door.deployment_mut() = restored;
                        if let Err(settle_error) = self
                            .front_door
                            .backend_mut()
                            .inner_mut()
                            .settle_marker(&request.request_id)
                        {
                            self.poisoned = Some(settle_error.clone());
                            return Err((
                                -32000,
                                "Enterprise failed skill-read outcome could not be settled"
                                    .to_string(),
                            ));
                        }
                        eprintln!(
                            "ccos-enterprise-mcp: admitted skill read failed without side effect: {error}"
                        );
                        return Ok(tool_error("CCOS Enterprise skill retrieval failed"));
                    }
                }
            }
            Outcome::Replayed => json!({
                "content": [{ "type": "text", "text": "CCOS Enterprise replay suppressed" }],
                "structuredContent": { "replayed": true }
            }),
            Outcome::Refused(refusal) => {
                eprintln!("ccos-enterprise-mcp: governed skill read refused: {refusal:?}");
                tool_error("CCOS Enterprise request refused")
            }
        };

        if let Err(error) = persist_deployment(&mut self.store, self.front_door.deployment()) {
            self.poisoned = Some(error.clone());
            eprintln!("ccos-enterprise-mcp: durable skill-read governance commit failed: {error}");
            // A forwarded read deliberately leaves its Succeeded witness
            // unsettled. Startup can then reconcile ToolFinished and commit the
            // missing admission without running the read again.
            return Err((
                -32000,
                "Enterprise governance state is not durable".to_string(),
            ));
        }
        if forwarded {
            if let Err(error) = self
                .front_door
                .backend_mut()
                .inner_mut()
                .settle_marker(&request.request_id)
            {
                self.poisoned = Some(error.clone());
                eprintln!("ccos-enterprise-mcp: skill-read settlement marker failed: {error}");
                return Err((
                    -32000,
                    "Enterprise skill-read settlement is not durable".to_string(),
                ));
            }
        }
        Ok(response)
    }

    /// The operator provenance audit, governed and journaled like every other
    /// tool: admitted through `admit` (RBAC `audit.provenance`, replay
    /// suppression, budget), witnessed by a durable effect marker, and settled
    /// only after the governance ledger is durable. The report itself is
    /// derived from validated registries and never mutates them.
    fn call_skill_audit(
        &mut self,
        identity: &ccos_enterprise_auth::AuthenticatedActor,
        request: &GatewayRequest,
        meta: &Meta,
        arguments: &Value,
    ) -> Result<Value, (i64, String)> {
        let checkpoint = DeploymentCheckpoint::capture(self.front_door.deployment());
        let execution = DispatchExecution::new(
            meta.turn_id.clone(),
            meta.step_id.clone(),
            meta.execution_attempt_id.clone(),
        );
        let mut forwarded = false;

        let response = match self.front_door.deployment_mut().admit(Call {
            actor: identity,
            request,
            model: &meta.model,
            cost_tokens: self.config.call_cost_tokens,
            variant: None,
            justification: None,
        }) {
            Outcome::Forwarded => {
                forwarded = true;
                let input_sha256 = successful_output_sha256(arguments).map_err(|error| {
                    let reason = format!("cannot hash audit input: {error}");
                    self.poisoned = Some(reason);
                    (-32000, "Enterprise audit input is not durable".to_string())
                })?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolRequested {
                        turn_id: execution.turn_id.clone(),
                        step_id: execution.step_id.clone(),
                        call_id: execution.call_id.clone(),
                        tool: SKILL_AUDIT_TOOL.to_string(),
                        input_sha256,
                    },
                )?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolStarted {
                        call_id: execution.call_id.clone(),
                    },
                )?;

                // The audit is read-only, but the durable marker still closes
                // the crash window between the physical read and the
                // governance ledger commit, exactly as memory.skills does.
                let mut effect = EffectRecord::from_request(
                    request,
                    meta,
                    self.config.call_cost_tokens,
                    arguments,
                );
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise audit settlement state is not durable".to_string(),
                    ));
                }

                let skills_root = self
                    .config
                    .state_dir
                    .join(SKILLS_DIR)
                    .join(&self.config.tenant);
                let result = SkillTrialStore::open(&skills_root)
                    .map_err(|error| format!("cannot open Enterprise skill trial store: {error}"))
                    .and_then(|trials| {
                        skill_audit_result(
                            self.front_door.deployment(),
                            &self.org,
                            &request.actor,
                            &self.config.tenant,
                            &self.skill_store,
                            &trials,
                            arguments,
                        )
                    });
                let (success, output_sha256) = match &result {
                    Ok(value) => (
                        true,
                        successful_output_sha256(value).map_err(|error| {
                            let reason = format!("cannot hash audit output: {error}");
                            self.poisoned = Some(reason);
                            (-32000, "Enterprise audit output is not durable".to_string())
                        })?,
                    ),
                    Err(error) => (false, failed_output_sha256(error)),
                };
                effect.state = if success {
                    EffectState::Succeeded
                } else {
                    EffectState::Failed
                };
                effect.output_sha256 = Some(output_sha256.clone());
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise audit outcome is not durable".to_string(),
                    ));
                }
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolFinished {
                        call_id: execution.call_id.clone(),
                        success,
                        output_sha256,
                    },
                )?;

                match result {
                    Ok(value) => value,
                    Err(error) => {
                        let restored = checkpoint.restore(self.front_door.deployment()).map_err(
                            |restore_error| {
                                self.poisoned = Some(restore_error.clone());
                                (-32000, "Enterprise admission rollback failed".to_string())
                            },
                        )?;
                        *self.front_door.deployment_mut() = restored;
                        if let Err(settle_error) = self
                            .front_door
                            .backend_mut()
                            .inner_mut()
                            .settle_marker(&request.request_id)
                        {
                            self.poisoned = Some(settle_error.clone());
                            return Err((
                                -32000,
                                "Enterprise failed audit outcome could not be settled".to_string(),
                            ));
                        }
                        eprintln!(
                            "ccos-enterprise-mcp: admitted audit failed without side effect: {error}"
                        );
                        return Ok(tool_error("CCOS Enterprise audit refused"));
                    }
                }
            }
            Outcome::Replayed => json!({
                "content": [{ "type": "text", "text": "CCOS Enterprise replay suppressed" }],
                "structuredContent": { "replayed": true }
            }),
            Outcome::Refused(refusal) => {
                eprintln!("ccos-enterprise-mcp: governed audit refused: {refusal:?}");
                tool_error("CCOS Enterprise request refused")
            }
        };

        if let Err(error) = persist_deployment(&mut self.store, self.front_door.deployment()) {
            self.poisoned = Some(error.clone());
            eprintln!("ccos-enterprise-mcp: durable audit governance commit failed: {error}");
            return Err((
                -32000,
                "Enterprise governance state is not durable".to_string(),
            ));
        }
        if forwarded {
            if let Err(error) = self
                .front_door
                .backend_mut()
                .inner_mut()
                .settle_marker(&request.request_id)
            {
                self.poisoned = Some(error.clone());
                eprintln!("ccos-enterprise-mcp: audit settlement marker failed: {error}");
                return Err((
                    -32000,
                    "Enterprise audit settlement is not durable".to_string(),
                ));
            }
        }
        Ok(response)
    }

    fn call_operator_audit(&mut self, params: &Value) -> Result<Value, (i64, String)> {
        if let Some(reason) = &self.poisoned {
            eprintln!(
                "ccos-enterprise-mcp: refusing operator audit after durability failure: {reason}"
            );
            return Err((-32000, "Enterprise durable state unavailable".to_string()));
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let operator_token = params
            .get("operator_identity_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty() && token.len() <= 8192)
            .ok_or_else(|| (-32001, "operator credential required".to_string()))?;
        let meta = parse_meta(params).map_err(|_| (-32602, "invalid params".to_string()))?;
        let identity = self
            .authenticator
            .authenticate(
                operator_token,
                now().map_err(|_| (-32000, "server time unavailable".to_string()))?,
            )
            .map_err(|error| {
                eprintln!("ccos-enterprise-mcp: operator identity refused: {error}");
                (-32001, error.client_message().to_string())
            })?;
        if identity.org().0.as_str() != self.org.as_str()
            || identity.actor().0.as_str() == self.actor.as_str()
            || meta.tenant != self.config.tenant
            || meta.actor != identity.actor().0.as_str()
            || meta.host != OPERATOR_HOST_KIND
            || meta.model != self.config.model
        {
            eprintln!(
                "ccos-enterprise-mcp: operator claims did not match configured identity/context"
            );
            return Err((-32001, "not authenticated".to_string()));
        }
        self.append_host_correlation(SKILL_AUDIT_TOOL, &meta)
            .map_err(|error| {
                self.poisoned = Some(error.clone());
                (
                    -32000,
                    "Enterprise host correlation is not durable".to_string(),
                )
            })?;
        let request = GatewayRequest {
            tenant: meta.tenant.clone(),
            actor: meta.actor.clone(),
            tool: SKILL_AUDIT_TOOL.to_string(),
            request_id: meta.request_id.clone(),
        };
        self.call_skill_audit(&identity, &request, &meta, &arguments)
    }

    fn call_tool(&mut self, params: &Value) -> Result<Value, (i64, String)> {
        if let Some(reason) = &self.poisoned {
            eprintln!("ccos-enterprise-mcp: refusing call after durability failure: {reason}");
            return Err((-32000, "Enterprise durable state unavailable".to_string()));
        }
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "invalid params".to_string()))?;
        if !valid_host_meta_value(tool) {
            return Err((-32602, "invalid params".to_string()));
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let meta = parse_meta(params).map_err(|_| (-32602, "invalid params".to_string()))?;
        let identity = self
            .authenticator
            .authenticate(
                &self.config.identity_token,
                now().map_err(|_| (-32000, "server time unavailable".to_string()))?,
            )
            .map_err(|error| {
                eprintln!("ccos-enterprise-mcp: identity refused: {error}");
                (-32001, error.client_message().to_string())
            })?;
        if identity.org().0.as_str() != self.org.as_str()
            || identity.actor().0.as_str() != self.actor.as_str()
            || meta.tenant != self.config.tenant
            || meta.actor != self.actor
            || meta.host != HOST_KIND
            || meta.model != self.config.model
        {
            eprintln!("ccos-enterprise-mcp: host claims did not match configured identity");
            return Err((-32001, "not authenticated".to_string()));
        }

        if let Err(error) = self.append_host_correlation(tool, &meta) {
            self.poisoned = Some(error.clone());
            eprintln!("ccos-enterprise-mcp: host correlation durability failed: {error}");
            return Err((
                -32000,
                "Enterprise host correlation is not durable".to_string(),
            ));
        }

        if let Some(recovered) =
            self.recover_pending_projection(tool, &arguments, &meta.request_id)?
        {
            return Ok(recovered);
        }

        let request = GatewayRequest {
            tenant: meta.tenant.clone(),
            actor: meta.actor.clone(),
            tool: tool.to_string(),
            request_id: meta.request_id.clone(),
        };
        if [
            ccos_enterprise_mcp::GOVERNED_EVIDENCE_WRITE_TOOL,
            ccos_enterprise_mcp::GOVERNED_PURGE_TOOL,
            ccos_enterprise_mcp::GOVERNED_KEY_ROTATE_TOOL,
        ]
        .contains(&request.tool.as_str())
            && self.governed_memory.is_some()
        {
            return self.call_governed_mutation(&identity, &request, &meta, &arguments);
        }
        if is_corpus_tool(&request.tool) {
            if self.corpus.is_none() {
                return Ok(tool_error("CCOS Enterprise corpus is not enabled"));
            }
            return self.call_governed_context(&identity, &request, &meta, &arguments);
        }
        if request.tool == SHARDED_TOOL {
            if self.sharded_recall.is_none() || self.governed_memory.is_none() {
                return Ok(tool_error("CCOS Enterprise shard recall is not enabled"));
            }
            return self.call_governed_context(&identity, &request, &meta, &arguments);
        }
        if request.tool == GOVERNED_COST_BOUNDED_RECALL_TOOL && !self.config.bootstrap_cost_bounded
        {
            return Ok(tool_error(
                "CCOS Enterprise cost bounded route is not enabled",
            ));
        }
        if connection_mode(&request.tool).is_some() || advanced_kind(&request.tool).is_some() {
            if self.connection_catalog.is_none() || self.governed_memory.is_none() {
                return Ok(tool_error(
                    "CCOS Enterprise connection preview is not enabled",
                ));
            }
            return self.call_governed_context(&identity, &request, &meta, &arguments);
        }
        if [
            ccos_enterprise_mcp::GOVERNED_CONTEXT_TOOL,
            ccos_enterprise_mcp::GOVERNED_DOCUMENT_RECALL_TOOL,
            GOVERNED_COST_BOUNDED_RECALL_TOOL,
        ]
        .contains(&request.tool.as_str())
            && self.governed_memory.is_some()
        {
            return self.call_governed_context(&identity, &request, &meta, &arguments);
        }
        if !self.config.core_tools
            && (request.tool == SKILL_READ_TOOL || to_core(&request.tool).is_some())
        {
            return Ok(tool_error("CCOS Enterprise Core tools are not enabled"));
        }
        if request.tool == SKILL_READ_TOOL {
            return self.call_skill_tool(&identity, &request, &meta, &arguments);
        }
        if request.tool == SKILL_AUDIT_TOOL {
            // Operator audit is intentionally absent from tools/list and from
            // model-originated tools/call even when the same human identity
            // also holds an auditor role. Context, not RBAC alone, separates it.
            return Ok(tool_error("unknown CCOS Enterprise tool"));
        }

        let checkpoint = DeploymentCheckpoint::capture(self.front_door.deployment());
        let execution = DispatchExecution::new(
            meta.turn_id.clone(),
            meta.step_id.clone(),
            meta.execution_attempt_id.clone(),
        );
        let effect =
            EffectRecord::from_request(&request, &meta, self.config.call_cost_tokens, &arguments);
        self.front_door
            .backend_mut()
            .arm(&request.tenant, execution, effect.clone())
            .map_err(|error| (-32000, error))?;

        let outcome = self.front_door.call(
            Call {
                actor: &identity,
                request: &request,
                model: &meta.model,
                cost_tokens: self.config.call_cost_tokens,
                variant: None,
                justification: None,
            },
            &arguments,
        );
        self.front_door.backend_mut().clear();

        if matches!(outcome, McpOutcome::BackendError(_)) {
            let marker = read_effect(&effect_path(&self.config.state_dir)).map_err(|error| {
                self.poisoned = Some(error.clone());
                (-32000, "Enterprise effect state unavailable".to_string())
            })?;
            let marker_for_request = marker
                .as_ref()
                .filter(|record| record.request_id == request.request_id);
            let succeeded = marker_for_request
                .map(|record| record.state == EffectState::Succeeded)
                .unwrap_or(false);
            let started = marker_for_request
                .map(|record| record.state == EffectState::Started)
                .unwrap_or(false);
            if self.front_door.backend().inner().outcome_uncertain() || succeeded || started {
                let reason = "backend effect may have succeeded but its execution outcome is not fully durable";
                self.poisoned = Some(reason.to_string());
                eprintln!("ccos-enterprise-mcp: {reason}");
                return Err((
                    -32000,
                    "Enterprise effect outcome is not durable".to_string(),
                ));
            }

            self.front_door
                .backend_mut()
                .inner_mut()
                .discard_session(&request.tenant);
            let restored = checkpoint
                .restore(self.front_door.deployment())
                .map_err(|error| {
                    self.poisoned = Some(error.clone());
                    (-32000, "Enterprise admission rollback failed".to_string())
                })?;
            *self.front_door.deployment_mut() = restored;
            if let Some(record) = marker_for_request {
                if record.state == EffectState::Failed {
                    if let Err(error) = self.front_door.backend_mut().reconcile_effect(record) {
                        self.poisoned = Some(error.clone());
                        return Err((
                            -32000,
                            "Enterprise failed execution could not be reconciled".to_string(),
                        ));
                    }
                    if let Err(error) = self
                        .front_door
                        .backend_mut()
                        .inner_mut()
                        .settle_marker(&request.request_id)
                    {
                        self.poisoned = Some(error.clone());
                        return Err((
                            -32000,
                            "Enterprise failed effect could not be settled".to_string(),
                        ));
                    }
                }
            }
            return match outcome {
                McpOutcome::BackendError(error) => {
                    eprintln!("ccos-enterprise-mcp: admitted backend call failed: {error}");
                    Ok(tool_error("CCOS Enterprise backend failed"))
                }
                _ => unreachable!("matched BackendError above"),
            };
        }

        if matches!(outcome, McpOutcome::UnknownTool) {
            let restored = checkpoint
                .restore(self.front_door.deployment())
                .map_err(|error| {
                    self.poisoned = Some(error.clone());
                    (-32000, "Enterprise catalogue rollback failed".to_string())
                })?;
            *self.front_door.deployment_mut() = restored;
            return Ok(tool_error("unknown CCOS Enterprise tool"));
        }

        if let Err(error) = persist_deployment(&mut self.store, self.front_door.deployment()) {
            self.poisoned = Some(error.clone());
            eprintln!("ccos-enterprise-mcp: durable governance commit failed: {error}");
            return Err((
                -32000,
                "Enterprise governance state is not durable".to_string(),
            ));
        }

        match outcome {
            McpOutcome::Ok(value) => {
                if request.tool == "memory.ingest" {
                    if let Some(source) = arguments.get("source").and_then(Value::as_str) {
                        let source_hash =
                            effect.skill_source_sha256.as_deref().ok_or_else(|| {
                                self.poisoned = Some(
                                    "successful memory.ingest lost its skill source hash"
                                        .to_string(),
                                );
                                (
                                    -32000,
                                    "Enterprise skill projection state unavailable".to_string(),
                                )
                            })?;
                        if let Err(error) = self
                            .skill_projection
                            .prepare(&request.request_id, source_hash)
                        {
                            self.poisoned = Some(error.clone());
                            eprintln!("ccos-enterprise-mcp: skill projection receipt is not durable: {error}");
                            return Err((
                                -32000,
                                "Enterprise skill projection receipt is not durable".to_string(),
                            ));
                        }
                        if let Err(error) =
                            self.finish_skill_projection(&request.request_id, source)
                        {
                            eprintln!("ccos-enterprise-mcp: successful ingest retained pending skill projection: {error}");
                            return Err((
                                -32000,
                                "Enterprise skill projection remains pending".to_string(),
                            ));
                        }
                    }
                }
                if let Err(error) = self
                    .front_door
                    .backend_mut()
                    .inner_mut()
                    .settle_marker(&request.request_id)
                {
                    self.poisoned = Some(error.clone());
                    eprintln!("ccos-enterprise-mcp: effect settlement marker failed: {error}");
                    return Err((
                        -32000,
                        "Enterprise effect settlement is not durable".to_string(),
                    ));
                }
                Ok(value)
            }
            McpOutcome::Replayed => Ok(json!({
                "content": [{ "type": "text", "text": "CCOS Enterprise replay suppressed" }],
                "structuredContent": { "replayed": true }
            })),
            McpOutcome::Refused(refusal) => {
                eprintln!("ccos-enterprise-mcp: governed request refused: {refusal:?}");
                Ok(tool_error("CCOS Enterprise request refused"))
            }
            McpOutcome::UnknownTool => unreachable!("unknown tools returned before persistence"),
            McpOutcome::BackendError(_) => unreachable!("backend errors returned above"),
        }
    }
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

/// Core's own tools under their governed names, and the skill reader fed by them.
fn core_specs() -> Result<Vec<Value>, (i64, String)> {
    let mut session = AgentSession::new();
    let response = ccos_core::mcp::handle(
        &mut session,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": null }),
    )
    .ok_or_else(|| (-32000, "Core returned no tools/list response".to_string()))?;
    let tools = response
        .get("result")
        .and_then(|v| v.get("tools"))
        .and_then(Value::as_array)
        .ok_or_else(|| (-32000, "Core returned invalid tools/list".to_string()))?;
    let mut governed = Vec::new();
    for tool in tools {
        let Some(core_name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = to_enterprise(core_name) else {
            continue;
        };
        let mut translated = tool.clone();
        translated["name"] = Value::String(name.to_string());
        governed.push(translated);
    }
    if governed
        .iter()
        .any(|tool| tool.get("name").and_then(Value::as_str) == Some(SKILL_READ_TOOL))
    {
        return Err((
            -32000,
            "Enterprise skill capability collides with Core catalogue".to_string(),
        ));
    }
    if governed
        .iter()
        .any(|tool| tool.get("name").and_then(Value::as_str) == Some(SKILL_AUDIT_TOOL))
    {
        return Err((
            -32000,
            "Enterprise audit capability collides with Core catalogue".to_string(),
        ));
    }
    governed.push(skill_tool_spec());
    Ok(governed)
}

fn enterprise_specs(
    include_core: bool,
    include_governed_context: bool,
) -> Result<Vec<Value>, (i64, String)> {
    let mut governed = if include_core {
        core_specs()?
    } else {
        Vec::new()
    };
    if include_governed_context {
        if governed.iter().any(|tool| {
            tool.get("name").and_then(Value::as_str)
                == Some(ccos_enterprise_mcp::GOVERNED_CONTEXT_TOOL)
        }) {
            return Err((
                -32000,
                "Enterprise governed-context capability collides with catalogue".to_string(),
            ));
        }
        governed.push(ccos_enterprise_mcp::governed_context_tool_spec());
        if governed.iter().any(|tool| {
            tool.get("name").and_then(Value::as_str)
                == Some(ccos_enterprise_mcp::GOVERNED_DOCUMENT_RECALL_TOOL)
        }) {
            return Err((
                -32000,
                "Enterprise document-recall capability collides with catalogue".into(),
            ));
        }
        governed.push(ccos_enterprise_mcp::governed_document_recall_tool_spec());
        if governed.iter().any(|tool| {
            tool.get("name").and_then(Value::as_str)
                == Some(ccos_enterprise_mcp::GOVERNED_EVIDENCE_WRITE_TOOL)
        }) {
            return Err((
                -32000,
                "Enterprise governed-evidence capability collides with catalogue".to_string(),
            ));
        }
        governed.push(ccos_enterprise_mcp::governed_evidence_write_tool_spec());
        if governed.iter().any(|tool| {
            tool.get("name").and_then(Value::as_str)
                == Some(ccos_enterprise_mcp::GOVERNED_PURGE_TOOL)
        }) {
            return Err((
                -32000,
                "Enterprise purge capability collides with catalogue".into(),
            ));
        }
        governed.push(ccos_enterprise_mcp::governed_purge_tool_spec());
        if governed.iter().any(|tool| {
            tool.get("name").and_then(Value::as_str)
                == Some(ccos_enterprise_mcp::GOVERNED_KEY_ROTATE_TOOL)
        }) {
            return Err((
                -32000,
                "Enterprise key rotation capability collides with catalogue".into(),
            ));
        }
        governed.push(ccos_enterprise_mcp::governed_key_rotate_tool_spec());
    }
    governed.sort_by(|left, right| {
        left.get("name")
            .and_then(Value::as_str)
            .cmp(&right.get("name").and_then(Value::as_str))
    });
    Ok(governed)
}

fn serve(config: Config) -> Result<(), String> {
    let mut server = Server::new(config)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|error| format!("stdin read failed: {error}"))?;
        let message: Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(_) => {
                write_response(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "parse error" }
                    }),
                )?;
                continue;
            }
        };
        if let Some(response) = server.handle(&message) {
            write_response(&stdout, &response)?;
        }
    }
    Ok(())
}

fn write_response(stdout: &io::Stdout, response: &Value) -> Result<(), String> {
    let mut out = stdout.lock();
    writeln!(out, "{response}").map_err(|error| format!("stdout write failed: {error}"))?;
    out.flush()
        .map_err(|error| format!("stdout flush failed: {error}"))
}

/// `CCOS_ENTERPRISE_HTTP_BIND` selects the HTTP transport (feature `http-gateway`) instead of
/// stdio. Same `Server`, same admission; see `docs/HTTP_GATEWAY.md`.
fn run(config: Config) -> Result<(), String> {
    match std::env::var("CCOS_ENTERPRISE_HTTP_BIND") {
        Err(std::env::VarError::NotPresent) => serve(config),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("CCOS_ENTERPRISE_HTTP_BIND is not valid UTF-8".into())
        }
        #[cfg(feature = "http-gateway")]
        Ok(bind) => http_gateway::serve_http(config, &bind),
        #[cfg(not(feature = "http-gateway"))]
        Ok(_) => Err("CCOS_ENTERPRISE_HTTP_BIND requires the http-gateway feature".into()),
    }
}

fn main() {
    if let Err(error) = Config::from_env().and_then(run) {
        eprintln!("ccos-enterprise-mcp-server: {error}");
        std::process::exit(1);
    }
}

fn open_governed_provider(
    config: &Config,
) -> Result<ccos_enterprise_provider_adapter::generation::ProviderGenerationStore, String> {
    let root = config
        .governed_memory_root
        .as_ref()
        .ok_or("governed provider root is not configured")?;
    let tenant = ccos_enterprise_tenancy::TenantId::validated(&config.tenant)
        .ok_or("invalid governed tenant")?;
    let result = match &config.envelope {
        Some(cipher) => {
            ccos_enterprise_provider_adapter::generation::ProviderGenerationStore::open_encrypted(
                root,
                tenant,
                std::sync::Arc::clone(cipher),
            )
        }
        None => ccos_enterprise_provider_adapter::generation::ProviderGenerationStore::open(
            root, tenant,
        ),
    };
    let mut store = result.map_err(|e| format!("cannot open governed provider generation: {e}"))?;
    if config.segmented_provider {
        store.enable_segmented_append().map_err(|e| e.to_string())?;
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccos_enterprise_auth::{issue_identity_token, IdentityClaims, IDENTITY_TOKEN_VERSION};
    use ed25519_dalek::SigningKey;

    fn at_rest_root(root: PathBuf, protection: AtRestProtection, key_scope: &str) -> AtRestRoot {
        AtRestRoot {
            root,
            protection,
            key_scope: key_scope.into(),
        }
    }

    struct AtRestFixture {
        base: PathBuf,
        provider: PathBuf,
        evidence: (PathBuf, PathBuf),
        policy: DataAtRestPolicy,
        floor_receipt: PathBuf,
        backup_receipts: Vec<PathBuf>,
    }

    impl AtRestFixture {
        fn restore_evidence(&self) -> RestoreEvidence<'_> {
            RestoreEvidence {
                tenant: "acme",
                purge_floor_receipt_path: &self.floor_receipt,
                backup_receipt_paths: &self.backup_receipts,
            }
        }
    }

    fn production_at_rest_fixture(label: &str) -> AtRestFixture {
        let base = std::env::temp_dir().join(format!(
            "ccos-enterprise-at-rest-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let state = base.join("state");
        let provider = base.join("provider");
        let knowledge = base.join("knowledge");
        let sources = base.join("sources");
        let backups = base.join("backups");
        for root in [&state, &provider, &knowledge, &sources, &backups] {
            fs::create_dir_all(root).unwrap();
        }
        fs::write(
            provider.join(PROVIDER_PURGE_FLOOR_FILE),
            br#"{"version":1,"tenant":"acme","generation":7,"purged":["asset-1"]}"#,
        )
        .unwrap();
        fs::write(
            backups.join(BACKUP_MANIFEST_FILE),
            br#"{"schema_version":1,"provider_generation":7,"key_scope":"backups/acme"}"#,
        )
        .unwrap();
        let floor_receipt = base.join("retained-purge-floor-receipt.json");
        fs::write(
            &floor_receipt,
            serde_json::to_vec(&json!({
                "schema_version": 1,
                "tenant": "acme",
                "provider_root": provider.clone(),
                "provider_generation": 7,
                "floor_sha256": sha256_regular_file(
                    &provider.join(PROVIDER_PURGE_FLOOR_FILE),
                    "test purge floor",
                )
                .unwrap(),
            }))
            .unwrap(),
        )
        .unwrap();
        let backup_receipt = base.join("backup-reconciliation-receipt.json");
        fs::write(
            &backup_receipt,
            serde_json::to_vec(&json!({
                "schema_version": 1,
                "backup_root": backups.clone(),
                "key_policy_ref": "kms-policy:tenant/acme/v2",
                "key_scope": "backups/acme",
                "provider_generation": 7,
                "manifest_sha256": sha256_regular_file(
                    &backups.join(BACKUP_MANIFEST_FILE),
                    "test backup manifest",
                )
                .unwrap(),
            }))
            .unwrap(),
        )
        .unwrap();
        let policy = DataAtRestPolicy {
            schema_version: 1,
            key_policy_ref: "kms-policy:tenant/acme/v2".into(),
            state: at_rest_root(
                state.clone(),
                AtRestProtection::OperatorManagedEncryptedVolume,
                "state/acme",
            ),
            governed_provider: at_rest_root(
                provider.clone(),
                AtRestProtection::ApplicationEnvelope,
                "provider/acme-v2",
            ),
            evidence_knowledge: Some(at_rest_root(
                knowledge.clone(),
                AtRestProtection::OperatorManagedEncryptedVolume,
                "evidence/acme",
            )),
            source_blobs: Some(at_rest_root(
                sources.clone(),
                AtRestProtection::OperatorManagedEncryptedVolume,
                "sources/acme",
            )),
            corpus: None,
            backup_roots: vec![at_rest_root(
                backups.clone(),
                AtRestProtection::OperatorManagedEncryptedVolume,
                "backups/acme",
            )],
        };
        AtRestFixture {
            base,
            provider,
            evidence: (knowledge, sources),
            policy,
            floor_receipt,
            backup_receipts: vec![backup_receipt],
        }
    }

    pub(super) fn test_config(label: &str) -> Config {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let now = now().unwrap();
        let claims = IdentityClaims {
            version: IDENTITY_TOKEN_VERSION,
            jti: format!("dsh-{label}"),
            org: "memorithm".into(),
            actor: "alice".into(),
            audience: "ccos-test".into(),
            issued_at: now,
            expires_at: now + 600,
            not_before: None,
        };
        Config {
            audience: "ccos-test".into(),
            issuer_kid: "test-key".into(),
            issuer_public_key: signing.verifying_key().to_bytes(),
            identity_token: issue_identity_token(&seed, "test-key", &claims).unwrap(),
            tenant: "acme".into(),
            model: "deepseek-harness".into(),
            token_budget: 1000,
            call_cost_tokens: 1,
            state_dir: std::env::temp_dir().join(format!(
                "ccos-enterprise-mcp-{label}-{}",
                std::process::id()
            )),
            governed_memory_root: None,
            envelope: None,
            corpus_root: None,
            evidence_roots: None,
            document_ranker: ccos_enterprise_mcp::DocumentRanker::lexical(),
            bootstrap_cost_bounded: false,
            connection_catalog: None,
            segmented_provider: false,
            shard_manifest: None,
            crash_recovery: false,
            core_tools: true,
        }
    }

    #[test]
    fn production_at_rest_policy_covers_every_durable_class() {
        let fixture = production_at_rest_fixture("complete");
        validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("backups")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap();
        cleanup(&fixture.base);
    }

    #[test]
    fn production_at_rest_policy_rejects_missing_backup_encryption() {
        let mut fixture = production_at_rest_fixture("backup");
        fixture.policy.backup_roots.clear();
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("backup root"));
        cleanup(&fixture.base);
    }

    #[test]
    fn production_at_rest_policy_rejects_plaintext_state() {
        let mut fixture = production_at_rest_fixture("state");
        fixture.policy.state.protection = AtRestProtection::ApplicationEnvelope;
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("backups")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("state root"));
        cleanup(&fixture.base);
    }

    #[test]
    fn production_at_rest_policy_rejects_aliasing_lifecycle_roots() {
        let mut fixture = production_at_rest_fixture("alias");
        fixture.policy.backup_roots[0].root = fixture.base.join("state");
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("state")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("must not alias"));
        cleanup(&fixture.base);
    }

    #[test]
    fn production_at_rest_policy_rejects_rolled_back_purge_floor() {
        let fixture = production_at_rest_fixture("stale-floor");
        fs::write(
            fixture.provider.join(PROVIDER_PURGE_FLOOR_FILE),
            br#"{"version":1,"tenant":"acme","generation":6,"purged":[]}"#,
        )
        .unwrap();
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("backups")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("retained external evidence"));
        cleanup(&fixture.base);
    }

    #[test]
    fn production_at_rest_policy_rejects_unreconciled_backup() {
        let fixture = production_at_rest_fixture("stale-backup");
        fs::write(
            fixture.base.join("backups").join(BACKUP_MANIFEST_FILE),
            br#"{"schema_version":1,"provider_generation":6,"key_scope":"backups/acme"}"#,
        )
        .unwrap();
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &fixture.base.join("state"),
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("backups")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("manifest does not match"));
        cleanup(&fixture.base);
    }

    #[cfg(unix)]
    #[test]
    fn production_at_rest_policy_rejects_symlinked_ancestor() {
        use std::os::unix::fs::symlink;

        let fixture = production_at_rest_fixture("symlink-ancestor");
        let alias = fixture.base.join("state-alias");
        symlink(fixture.base.join("state"), &alias).unwrap();
        let error = validate_production_data_at_rest_policy(
            &fixture.policy,
            &alias,
            Some(&fixture.provider),
            Some(&fixture.evidence),
            &[fixture.base.join("backups")],
            fixture.restore_evidence(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("symlink path components"));
        cleanup(&fixture.base);
    }

    #[cfg(unix)]
    #[test]
    fn data_at_rest_profile_rejects_non_utf8_encoding() {
        use std::os::unix::ffi::OsStringExt;

        let error = data_at_rest_profile_from(Err(std::env::VarError::NotUnicode(
            std::ffi::OsString::from_vec(vec![0xff]),
        )))
        .unwrap_err();
        assert!(error.contains("not valid UTF-8"));
    }

    pub(super) fn call(
        id: u64,
        actor: &str,
        request_id: &str,
        tool: &str,
        arguments: Value,
    ) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": arguments,
                "_meta": { "ccos": {
                    "tenant_id": "acme",
                    "actor_id": actor,
                    "agent_id": "deepseek-harness-agent",
                    "host": HOST_KIND,
                    "dsh_profile": "test",
                    "dsh_session_id": "test-session",
                    "request_id": request_id,
                    "trace_id": "0123456789abcdef0123456789abcdef",
                    "model": "deepseek-harness",
                    "turn_id": format!("turn-{id}"),
                    "step_id": "step-1",
                    "execution_attempt_id": format!("attempt-{id}")
                }}
            }
        })
    }

    fn operator_token(actor: &str) -> String {
        let seed = [7u8; 32];
        let now = now().unwrap();
        let claims = IdentityClaims {
            version: IDENTITY_TOKEN_VERSION,
            jti: format!("operator-{actor}"),
            org: "memorithm".into(),
            actor: actor.into(),
            audience: "ccos-test".into(),
            issued_at: now,
            expires_at: now + 600,
            not_before: None,
        };
        issue_identity_token(&seed, "test-key", &claims).unwrap()
    }

    fn operator_audit(id: u64, actor: &str, request_id: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": OPERATOR_AUDIT_METHOD,
            "params": {
                "operator_identity_token": operator_token(actor),
                "arguments": arguments,
                "_meta": { "ccos": {
                    "tenant_id": "acme",
                    "actor_id": actor,
                    "agent_id": "ccos-operator-agent",
                    "host": OPERATOR_HOST_KIND,
                    "dsh_profile": "operator",
                    "dsh_session_id": "operator-session",
                    "request_id": request_id,
                    "trace_id": "0123456789abcdef0123456789abcdef",
                    "model": "deepseek-harness",
                    "turn_id": format!("operator-turn-{id}"),
                    "step_id": "operator-step-1",
                    "execution_attempt_id": format!("operator-attempt-{id}")
                }}
            }
        })
    }

    fn lifecycle(id: u64, actor: &str, event: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "ccos/execution/event",
            "params": {
                "event": event,
                "_meta": { "ccos": {
                    "tenant_id": "acme",
                    "actor_id": actor,
                    "host": HOST_KIND,
                    "model": "deepseek-harness"
                }}
            }
        })
    }

    fn cleanup(root: &Path) {
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn catalogue_uses_governed_names_and_core_schemas() {
        let tools = enterprise_specs(true, false).unwrap();
        assert!(tools.iter().any(|tool| tool["name"] == "memory.recall"));
        assert!(tools.iter().any(|tool| tool["name"] == "memory.ingest"));
        assert!(tools.iter().any(|tool| tool["name"] == SKILL_READ_TOOL));
        assert!(
            !tools.iter().any(|tool| tool["name"] == SKILL_AUDIT_TOOL),
            "operator audit must never be model-visible"
        );
        assert!(tools
            .iter()
            .all(|tool| tool["name"].as_str().unwrap().contains('.')));
        assert!(!tools.iter().any(|tool| tool["name"] == "octa_feedback"));
    }

    #[test]
    fn governed_skill_read_is_journaled_and_replayed_across_restart() {
        let config = test_config("skill-read-replay");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let mut server = Server::new(config.clone()).unwrap();
            let first = server
                .handle(&call(
                    1,
                    "alice",
                    "skill-read-request",
                    SKILL_READ_TOOL,
                    json!({"limit": 4}),
                ))
                .unwrap();
            assert_eq!(first["result"]["structuredContent"]["skills"], json!([]));
            assert_eq!(first["result"]["structuredContent"]["total_active"], 0);
            assert_eq!(server.front_door.deployment().spent("acme"), Some(1));
            assert_eq!(
                read_effect(&effect_path(&root)).unwrap().unwrap().state,
                EffectState::Settled
            );
        }
        {
            let mut restarted = Server::new(config).unwrap();
            let replay = restarted
                .handle(&call(
                    2,
                    "alice",
                    "skill-read-request",
                    SKILL_READ_TOOL,
                    json!({"limit": 99}),
                ))
                .unwrap();
            assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            let recovered = restarted
                .front_door
                .backend_mut()
                .recover_tools("acme")
                .unwrap();
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].call_id, "attempt-1");
            assert!(matches!(
                recovered[0].disposition,
                ToolRecoveryDisposition::Completed { success: true, .. }
            ));
        }
        cleanup(&root);
    }

    #[test]
    fn provenance_audit_is_governed_and_not_model_visible() {
        let config = test_config("skill-audit-replay");
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config.clone()).unwrap();
        // The DSH role grants memory.read/memory.write, NOT audit.provenance:
        // the operator audit must never be reachable from model context.
        let first = server
            .handle(&call(
                1,
                "alice",
                "audit-request",
                SKILL_AUDIT_TOOL,
                json!({"limit": 4}),
            ))
            .unwrap();
        assert_eq!(first["result"]["isError"], true);
        assert!(first["result"]["structuredContent"].is_null());
        assert_eq!(
            server.front_door.deployment().spent("acme"),
            Some(0),
            "a refused audit costs nothing"
        );
        // An operator holding the audit role can run the audit: grant it live
        // through the governed admin handle, then call again under a fresh
        // request id.
        {
            let d = server.front_door.deployment_mut();
            let mut admin = d.as_admin("root", "grant operator audit");
            admin.add_role("auditor", &["audit.provenance"]);
            admin.assign("memorithm", "alice", "auditor");
            admin.assign("memorithm", "operator", "auditor");
        }
        let guessed_from_model = server
            .handle(&call(
                20,
                "alice",
                "audit-model-guess",
                SKILL_AUDIT_TOOL,
                json!({"limit": 4}),
            ))
            .unwrap();
        assert_eq!(guessed_from_model["result"]["isError"], true);
        assert_eq!(server.front_door.deployment().spent("acme"), Some(0));
        let dsh_credential_on_operator_rpc = server
            .handle(&operator_audit(
                21,
                "alice",
                "audit-dsh-credential",
                json!({"limit": 4}),
            ))
            .unwrap();
        assert_eq!(dsh_credential_on_operator_rpc["error"]["code"], -32001);
        assert_eq!(server.front_door.deployment().spent("acme"), Some(0));

        let admitted = server
            .handle(&operator_audit(
                2,
                "operator",
                "audit-request-2",
                json!({"limit": 4}),
            ))
            .unwrap();
        // No skills have ever crystallized in this tenant, so the report is
        // the explicit empty tenant: a fact, not a refusal.
        assert_eq!(admitted["result"]["structuredContent"]["empty"], true);
        assert_eq!(admitted["result"]["structuredContent"]["tenant"], "acme");
        assert_eq!(server.front_door.deployment().spent("acme"), Some(1));
        assert_eq!(
            read_effect(&effect_path(&root)).unwrap().unwrap().state,
            EffectState::Settled
        );
        drop(server);
        cleanup(&root);
    }

    #[test]
    fn provenance_audit_is_replay_idempotent_across_restart() {
        let config = test_config("skill-audit-rbac");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let mut server = Server::new(config.clone()).unwrap();
            {
                let d = server.front_door.deployment_mut();
                let mut admin = d.as_admin("root", "grant operator audit");
                admin.add_role("auditor", &["audit.provenance"]);
                admin.assign("memorithm", "operator", "auditor");
            }
            let first = server
                .handle(&operator_audit(
                    1,
                    "operator",
                    "audit-replay-request",
                    json!({"limit": 4}),
                ))
                .unwrap();
            assert_eq!(first["result"]["structuredContent"]["empty"], true);
            assert_eq!(server.front_door.deployment().spent("acme"), Some(1));
            assert_eq!(
                read_effect(&effect_path(&root)).unwrap().unwrap().state,
                EffectState::Settled
            );
        }
        {
            let mut restarted = Server::new(config).unwrap();
            let replay = restarted
                .handle(&operator_audit(
                    2,
                    "operator",
                    "audit-replay-request",
                    json!({"limit": 99}),
                ))
                .unwrap();
            assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            // The audit request has a complete trail: forwarded once, then the
            // replay journaled explicitly at zero cost — never re-executed.
            let trail: Vec<_> = restarted.front_door.deployment().audit().collect();
            assert_eq!(trail.len(), 2, "forwarded plus explicit replay");
            assert_eq!(trail[0].tool, SKILL_AUDIT_TOOL);
            assert_eq!(trail[0].request_id, "audit-replay-request");
            assert!(trail[0].outcome.is_forwarded());
            assert_eq!(trail[1].request_id, "audit-replay-request");
            assert!(trail[1].outcome.is_replayed());
            assert_eq!(trail[1].cost, 0, "a replay costs nothing");
        }
        cleanup(&root);
    }

    #[test]
    fn completed_skill_read_recovers_missing_governance_without_rerun() {
        let config = test_config("skill-read-crash-settlement");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let server = Server::new(config.clone()).unwrap();
            drop(server);
            let path = execution_root(&root).join("acme").join("execution.jsonl");
            let mut journal = execution::ExecutionJournal::open(&path, "tenant/acme/mcp")
                .unwrap()
                .journal;
            journal
                .append(execution::ExecutionEvent::ToolRequested {
                    turn_id: "skill-turn".into(),
                    step_id: "skill-step".into(),
                    call_id: "skill-crash-attempt".into(),
                    tool: SKILL_READ_TOOL.into(),
                    input_sha256: "skill-input".into(),
                })
                .unwrap();
            journal
                .append(execution::ExecutionEvent::ToolStarted {
                    call_id: "skill-crash-attempt".into(),
                })
                .unwrap();
            journal
                .append(execution::ExecutionEvent::ToolFinished {
                    call_id: "skill-crash-attempt".into(),
                    success: true,
                    output_sha256: "skill-output".into(),
                })
                .unwrap();
            let effect = EffectRecord {
                request_id: "skill-crash-request".into(),
                tenant: "acme".into(),
                actor: "alice".into(),
                tool: SKILL_READ_TOOL.into(),
                model: "deepseek-harness".into(),
                cost_tokens: 1,
                state: EffectState::Succeeded,
                turn_id: Some("skill-turn".into()),
                step_id: Some("skill-step".into()),
                execution_attempt_id: Some("skill-crash-attempt".into()),
                skill_source_sha256: None,
                output_sha256: Some("skill-output".into()),
                governed_base_generation: None,
                governed_generation: None,
                governed_asset_id: None,
                governed_image_sha256: None,
                governed_purged_assets: None,
                governed_key_id: None,
            };
            write_effect(&effect_path(&root), &effect).unwrap();
        }
        {
            let mut restarted = Server::new(config).unwrap();
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            assert_eq!(
                read_effect(&effect_path(&root)).unwrap().unwrap().state,
                EffectState::Settled
            );
            let replay = restarted
                .handle(&call(
                    2,
                    "alice",
                    "skill-crash-request",
                    SKILL_READ_TOOL,
                    json!({"limit": 99}),
                ))
                .unwrap();
            assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            let recovered = restarted
                .front_door
                .backend_mut()
                .recover_tools("acme")
                .unwrap();
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].call_id, "skill-crash-attempt");
            assert!(matches!(
                &recovered[0].disposition,
                ToolRecoveryDisposition::Completed {
                    success: true,
                    output_sha256
                } if output_sha256 == "skill-output"
            ));
        }
        cleanup(&root);
    }

    #[test]
    fn lifecycle_rpc_is_authenticated_idempotent_and_not_a_tool() {
        let config = test_config("lifecycle-rpc");
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config).unwrap();
        let event = json!({
            "type": "turn_started",
            "turn_id": "dsh-session-1:turn:1"
        });
        let first = server
            .handle(&lifecycle(90, "alice", event.clone()))
            .unwrap();
        assert_eq!(first["result"]["recorded"], true);
        assert_eq!(first["result"]["replayed"], false);
        let replay = server.handle(&lifecycle(91, "alice", event)).unwrap();
        assert_eq!(replay["result"]["recorded"], false);
        assert_eq!(replay["result"]["replayed"], true);
        let forged = server
            .handle(&lifecycle(
                92,
                "mallory",
                json!({
                    "type": "turn_finished",
                    "turn_id": "dsh-session-1:turn:1",
                    "success": true
                }),
            ))
            .unwrap();
        assert_eq!(forged["error"]["code"], -32001);
        let tools = enterprise_specs(true, false).unwrap();
        assert!(!tools
            .iter()
            .any(|tool| tool["name"] == "ccos/execution/event"));
        let path = execution_root(&root).join("acme").join("execution.jsonl");
        let reopened = execution::ExecutionJournal::open(&path, "tenant/acme/mcp")
            .unwrap()
            .journal;
        assert_eq!(reopened.len(), 1);
        assert!(matches!(
            &reopened.records()[0].event,
            execution::ExecutionEvent::TurnStarted { turn_id }
                if turn_id == "dsh-session-1:turn:1"
        ));
        drop(server);
        cleanup(&root);
    }

    #[test]
    fn actor_claim_cannot_override_the_verified_token() {
        let config = test_config("forged-actor");
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config).unwrap();
        let response = server
            .handle(&call(1, "mallory", "r-1", "memory.recall", json!({})))
            .unwrap();
        assert_eq!(response["error"]["code"], -32001);
        assert!(server.correlation.records().is_empty());
        drop(server);
        cleanup(&root);
    }

    #[test]
    fn replay_does_not_create_a_second_execution_attempt() {
        let config = test_config("replay-execution");
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config).unwrap();
        let first = server
            .handle(&call(
                1,
                "alice",
                "same-request",
                "memory.ingest",
                json!({
                    "uri": "dsh/test.md", "source": "alpha"
                }),
            ))
            .unwrap();
        assert!(first.get("result").is_some(), "{first}");
        let replay = server
            .handle(&call(
                2,
                "alice",
                "same-request",
                "memory.ingest",
                json!({
                    "uri": "dsh/test.md", "source": "different"
                }),
            ))
            .unwrap();
        assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
        let recovered = server
            .front_door
            .backend_mut()
            .recover_tools("acme")
            .unwrap();
        assert_eq!(
            recovered.len(),
            1,
            "governance replay must never enter the backend journal"
        );
        assert_eq!(recovered[0].call_id, "attempt-1");
        assert!(matches!(
            recovered[0].disposition,
            ToolRecoveryDisposition::Completed { success: true, .. }
        ));
        assert_eq!(server.correlation.records().len(), 2);
        let first_correlation =
            serde_json::to_value(&server.correlation.records()[0].event).unwrap();
        let replay_correlation =
            serde_json::to_value(&server.correlation.records()[1].event).unwrap();
        assert_eq!(first_correlation["type"], "host_call_correlated");
        assert_eq!(first_correlation["request_id"], "same-request");
        assert_eq!(replay_correlation["request_id"], "same-request");
        assert_eq!(first_correlation["call_id"], "attempt-1");
        assert_eq!(replay_correlation["call_id"], "attempt-2");
        assert_eq!(first_correlation["host_session_id"], "test-session");
        assert_eq!(first_correlation["agent_id"], "deepseek-harness-agent");
        assert_eq!(first_correlation["profile"], "test");
        drop(server);
        cleanup(&root);
    }

    #[test]
    fn failed_attempt_and_retry_share_request_id_but_not_execution_call_id() {
        let config = test_config("retry-execution");
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config).unwrap();
        let failed = server
            .handle(&call(1, "alice", "retry-me", "memory.ingest", json!({})))
            .unwrap();
        assert_eq!(failed["result"]["isError"], true);
        assert_eq!(server.front_door.deployment().spent("acme"), Some(0));
        let retry = server
            .handle(&call(
                2,
                "alice",
                "retry-me",
                "memory.ingest",
                json!({
                    "uri": "dsh/retry.md", "source": "second attempt succeeds"
                }),
            ))
            .unwrap();
        assert!(retry.get("result").is_some(), "{retry}");
        assert_eq!(server.front_door.deployment().spent("acme"), Some(1));
        let recovered = server
            .front_door
            .backend_mut()
            .recover_tools("acme")
            .unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].call_id, "attempt-1");
        assert_eq!(recovered[1].call_id, "attempt-2");
        assert!(matches!(
            recovered[0].disposition,
            ToolRecoveryDisposition::Completed { success: false, .. }
        ));
        assert!(matches!(
            recovered[1].disposition,
            ToolRecoveryDisposition::Completed { success: true, .. }
        ));
        drop(server);
        cleanup(&root);
    }

    #[test]
    fn budget_replay_and_execution_journal_survive_restart() {
        let config = test_config("restart-journal");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let mut server = Server::new(config.clone()).unwrap();
            server
                .handle(&call(
                    1,
                    "alice",
                    "restart-request",
                    "memory.ingest",
                    json!({
                        "uri": "dsh/restart.md", "source": "durable"
                    }),
                ))
                .unwrap();
        }
        {
            let mut restarted = Server::new(config).unwrap();
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            let recovered = restarted
                .front_door
                .backend_mut()
                .recover_tools("acme")
                .unwrap();
            assert_eq!(recovered.len(), 1);
            assert!(matches!(
                recovered[0].disposition,
                ToolRecoveryDisposition::Completed { success: true, .. }
            ));
            let replay = restarted
                .handle(&call(
                    2,
                    "alice",
                    "restart-request",
                    "memory.ingest",
                    json!({
                        "uri": "dsh/restart.md", "source": "must-not-run"
                    }),
                ))
                .unwrap();
            assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
        }
        cleanup(&root);
    }

    #[test]
    fn cost_bounded_success_marker_must_recheck_durable_variant_and_exact_tool() {
        let config = test_config("cost-bounded-crash-settlement");
        let root = config.state_dir.clone();
        cleanup(&root);
        let identity = ccos_enterprise_runtime::actor("memorithm", "alice", AuthStrength::Token);
        let effect = EffectRecord {
            request_id: "cost-bounded-recovered".into(),
            tenant: "acme".into(),
            actor: "alice".into(),
            tool: GOVERNED_COST_BOUNDED_RECALL_TOOL.into(),
            model: "deepseek-harness".into(),
            cost_tokens: 1,
            state: EffectState::Succeeded,
            turn_id: None,
            step_id: None,
            execution_attempt_id: None,
            skill_source_sha256: None,
            output_sha256: Some("known-output".into()),
            governed_base_generation: None,
            governed_generation: None,
            governed_asset_id: None,
            governed_image_sha256: None,
            governed_purged_assets: None,
            governed_key_id: None,
        };
        for enabled in [false, true] {
            let mut cfg = config.clone();
            cfg.governed_memory_root = Some(root.join("provider-not-opened"));
            cfg.bootstrap_cost_bounded = enabled;
            let mut deployment = Server::provision(&cfg, "memorithm", "alice").unwrap();
            let mut store =
                Store::open(root.join(if enabled { "enabled" } else { "disabled" })).unwrap();
            store.save_snapshot(&deployment.snapshot()).unwrap();
            let result =
                Server::settle_recovered_success(&mut deployment, &mut store, &identity, &effect);
            if enabled {
                result.unwrap();
                assert_eq!(deployment.spent("acme"), Some(1));
                Server::settle_recovered_success(&mut deployment, &mut store, &identity, &effect)
                    .unwrap();
                assert_eq!(deployment.spent("acme"), Some(1));
                let mut wrong = effect.clone();
                wrong.tool = ccos_enterprise_mcp::GOVERNED_DOCUMENT_RECALL_TOOL.into();
                assert!(Server::settle_recovered_success(
                    &mut deployment,
                    &mut store,
                    &identity,
                    &wrong
                )
                .is_err());
                assert_eq!(deployment.spent("acme"), Some(1));
            } else {
                assert!(result.unwrap_err().contains("VariantNotActivated"));
                assert_eq!(deployment.spent("acme"), Some(0));
                cfg.bootstrap_cost_bounded = true;
                assert!(Server::validate_restored_snapshot(
                    &cfg,
                    "memorithm",
                    "alice",
                    &deployment.snapshot()
                )
                .is_err());
            }
        }
        cleanup(&root);
    }

    #[test]
    fn succeeded_marker_reconciles_outcome_unknown_without_rerunning_core() {
        let config = test_config("recover-execution-success");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let server = Server::new(config.clone()).unwrap();
            drop(server);
            let path = execution_root(&root).join("acme").join("execution.jsonl");
            let mut journal = execution::ExecutionJournal::open(&path, "tenant/acme/mcp")
                .unwrap()
                .journal;
            journal
                .append(execution::ExecutionEvent::ToolRequested {
                    turn_id: "turn-r".into(),
                    step_id: "step-r".into(),
                    call_id: "attempt-r".into(),
                    tool: "ingest".into(),
                    input_sha256: "input".into(),
                })
                .unwrap();
            journal
                .append(execution::ExecutionEvent::ToolStarted {
                    call_id: "attempt-r".into(),
                })
                .unwrap();
            let effect = EffectRecord {
                request_id: "recovered-success".into(),
                tenant: "acme".into(),
                actor: "alice".into(),
                tool: "memory.ingest".into(),
                model: "deepseek-harness".into(),
                cost_tokens: 1,
                state: EffectState::Succeeded,
                turn_id: Some("turn-r".into()),
                step_id: Some("step-r".into()),
                execution_attempt_id: Some("attempt-r".into()),
                skill_source_sha256: None,
                output_sha256: Some("known-output".into()),
                governed_base_generation: None,
                governed_generation: None,
                governed_asset_id: None,
                governed_image_sha256: None,
                governed_purged_assets: None,
                governed_key_id: None,
            };
            write_effect(&effect_path(&root), &effect).unwrap();
        }
        {
            let mut restarted = Server::new(config).unwrap();
            assert_eq!(restarted.front_door.deployment().spent("acme"), Some(1));
            let recovered = restarted
                .front_door
                .backend_mut()
                .recover_tools("acme")
                .unwrap();
            assert!(matches!(
                &recovered[0].disposition,
                ToolRecoveryDisposition::Completed { success: true, output_sha256 }
                    if output_sha256 == "known-output"
            ));
            assert_eq!(
                read_effect(&effect_path(&root)).unwrap().unwrap().state,
                EffectState::Settled
            );
        }
        cleanup(&root);
    }

    #[test]
    fn unexplained_outcome_unknown_fails_closed() {
        let config = test_config("unknown-journal");
        let root = config.state_dir.clone();
        cleanup(&root);
        {
            let server = Server::new(config.clone()).unwrap();
            drop(server);
            let path = execution_root(&root).join("acme").join("execution.jsonl");
            let mut journal = execution::ExecutionJournal::open(&path, "tenant/acme/mcp")
                .unwrap()
                .journal;
            journal
                .append(execution::ExecutionEvent::ToolRequested {
                    turn_id: "turn-u".into(),
                    step_id: "step-u".into(),
                    call_id: "attempt-u".into(),
                    tool: "recall".into(),
                    input_sha256: "input".into(),
                })
                .unwrap();
            journal
                .append(execution::ExecutionEvent::ToolStarted {
                    call_id: "attempt-u".into(),
                })
                .unwrap();
        }
        let error = Server::new(config.clone())
            .err()
            .expect("unexplained unknown must fail closed");
        assert!(error.contains("unresolved outcome-unknown"), "{error}");

        // Only an explicit recovery closes it, as a call that never ran.
        let recovering = Config {
            crash_recovery: true,
            ..config.clone()
        };
        let mut recovered = Server::new(recovering).unwrap();
        assert_eq!(recovered.front_door.deployment().spent("acme"), Some(0));
        let calls = recovered
            .front_door
            .backend_mut()
            .recover_tools("acme")
            .unwrap();
        assert!(matches!(
            calls[0].disposition,
            ToolRecoveryDisposition::Completed { success: false, .. }
        ));
        drop(recovered);
        assert!(recovery_log(&root).contains(r#""call_id":"attempt-u","event""#));
        drop(Server::new(config).unwrap());
        cleanup(&root);
    }

    fn recovery_log(root: &Path) -> String {
        fs::read_to_string(root.join(GOVERNANCE_DIR).join("recovery.jsonl")).unwrap()
    }

    #[test]
    fn recovery_never_claims_an_interrupted_core_write_succeeded() {
        let config = test_config("recover-core-write");
        let root = config.state_dir.clone();
        cleanup(&root);
        drop(Server::new(config.clone()).unwrap());
        let mut effect: EffectRecord = serde_json::from_value(json!({
            "request_id": "interrupted-ingest", "tenant": "acme", "actor": "alice",
            "tool": "memory.ingest", "model": "deepseek-harness", "cost_tokens": 1,
            "state": "started"
        }))
        .unwrap();
        for (tool, outcome) in [
            ("memory.ingest", "unknown"),
            ("memory.recall", "not_applied"),
        ] {
            effect.tool = tool.into();
            effect.state = EffectState::Started;
            write_effect(&effect_path(&root), &effect).unwrap();
            assert!(Server::new(config.clone()).is_err(), "{tool}");
            let recovered = Server::new(Config {
                crash_recovery: true,
                ..config.clone()
            })
            .unwrap();
            assert_eq!(recovered.front_door.deployment().spent("acme"), Some(0));
            drop(recovered);
            let settled = read_effect(&effect_path(&root)).unwrap().unwrap();
            assert_eq!(settled.state, EffectState::Settled);
            let log = recovery_log(&root);
            let last = log.lines().last().unwrap();
            assert!(
                last.contains(&format!(r#""outcome":"{outcome}""#)),
                "{last}"
            );
            assert!(last.contains(tool), "{last}");
        }
        cleanup(&root);
    }

    #[test]
    fn core_tools_can_be_withheld() {
        let mut config = test_config("without-core-tools");
        config.core_tools = false;
        let root = config.state_dir.clone();
        cleanup(&root);
        let mut server = Server::new(config).unwrap();
        let listed = server
            .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
            .unwrap();
        assert_eq!(listed["result"]["tools"], json!([]));
        for (id, tool) in ["memory.ingest", "memory.recall", SKILL_READ_TOOL]
            .iter()
            .enumerate()
        {
            let refused = server
                .handle(&call(
                    id as u64 + 2,
                    "alice",
                    &format!("withheld-{id}"),
                    tool,
                    json!({"uri": "a.md", "source": "text", "query": "text"}),
                ))
                .unwrap();
            assert_eq!(refused["result"]["isError"], true, "{tool}: {refused}");
        }
        assert!(!root
            .join("tenants")
            .join("acme")
            .join("session.json")
            .exists());
        cleanup(&root);
    }

    #[test]
    fn configured_identity_cannot_restart_after_durable_token_revocation() {
        let config = test_config("durably-revoked");
        let root = config.state_dir.clone();
        cleanup(&root);
        std::fs::create_dir_all(&root).unwrap();
        let governance_root = root.join(GOVERNANCE_DIR);
        let shared = ccos_enterprise_auth::SharedRevocations::default();
        {
            let mut store = Store::open(&governance_root).unwrap();
            let current = now().unwrap();
            assert!(store
                .revoke_token(&shared, "dsh-durably-revoked", current + 600, current)
                .unwrap());
        }
        let error = Server::new(config)
            .err()
            .expect("durably revoked configured token must fail closed");
        assert!(
            error.contains("configured identity token was refused"),
            "{error}"
        );
        assert!(error.contains("revoked"), "{error}");
        cleanup(&root);
    }

    #[test]
    fn legacy_settled_effect_marker_remains_readable() {
        let json = r#"{
            "request_id":"old","tenant":"acme","actor":"alice",
            "tool":"memory.ingest","model":"deepseek-harness",
            "cost_tokens":1,"state":"settled"
        }"#;
        let record: EffectRecord = serde_json::from_str(json).unwrap();
        assert_eq!(record.state, EffectState::Settled);
        assert!(record.execution_attempt_id.is_none());
    }

    #[test]
    fn issuer_key_hex_is_exact_and_bounded() {
        assert_eq!(decode_hex_32(&"00".repeat(32)).unwrap(), [0; 32]);
        assert!(decode_hex_32("00").is_err());
        assert!(decode_hex_32(&"zz".repeat(32)).is_err());
    }
}
