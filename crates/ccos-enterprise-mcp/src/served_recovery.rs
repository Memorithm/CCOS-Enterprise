//! Opt-in recovery after a killed process or a power cut.
//!
//! By default the server refuses to start once a request crossed its durable
//! start boundary without a durable outcome, and an operator must intervene.
//! With `CCOS_ENTERPRISE_CRASH_RECOVERY=1` it decides that outcome from what is
//! on disk, records the decision in `recovery.jsonl`, and continues:
//!
//! * a read changed nothing: it is closed as failed;
//! * an evidence write, purge or key rotation is atomic in the provider, so the
//!   selected generation tells whether it happened, and the request is closed
//!   accordingly;
//! * a Core write leaves a consistent Core session but no proof either way: it
//!   is closed as failed and recorded as `unknown`.
//!
//! A request is never executed again. The client was not told that it succeeded
//! and may send a new one.

use super::*;
use ccos_enterprise_mcp::{
    permission_for, GOVERNED_EVIDENCE_WRITE_TOOL, GOVERNED_KEY_ROTATE_TOOL, GOVERNED_PURGE_TOOL,
};
use ccos_enterprise_memory::MemoryAssetId;
use ccos_enterprise_provider_adapter::accepted_write::EvidenceGenerationReceipt;
use ccos_enterprise_provider_adapter::generation::{EncryptionRotationReceipt, PurgeReceipt};
use served_governed_write::{evidence_write_result, hex_digest, purge_result, rotation_result};
use std::io::Seek;

const RECOVERY_FILE: &str = "recovery.jsonl";
const RECOVERY_SCHEMA: &str = "ccos-enterprise-recovery/v1";
const INTERRUPTED: &str = "the process stopped before this request completed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Applied,
    NotApplied,
    Unknown,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::NotApplied => "not_applied",
            Self::Unknown => "unknown",
        }
    }
}

/// Remove what an interrupted write left, before anything reads the stores.
pub(super) fn repair_stores(
    config: &Config,
    tail: ccos_enterprise_store::TailRepair,
) -> Result<(), String> {
    let mut artifacts = 0;
    if config.governed_memory_root.is_some() {
        artifacts = open_governed_provider(config)?
            .discard_interrupted_writes()
            .map_err(|error| format!("cannot clear an interrupted provider write: {error}"))?;
    }
    if artifacts > 0 || !tail.is_empty() {
        record(
            config,
            json!({
                "event": "interrupted_write_removed",
                "audit_bytes": tail.audit_bytes,
                "governance_bytes": tail.governance_bytes,
                "provider_files": artifacts,
            }),
        )?;
    }
    Ok(())
}

/// Give an interrupted request the outcome its durable effects prove.
pub(super) fn resolve_started(
    config: &Config,
    mut effect: EffectRecord,
) -> Result<EffectRecord, String> {
    let outcome = match effect.tool.as_str() {
        GOVERNED_EVIDENCE_WRITE_TOOL | GOVERNED_PURGE_TOOL | GOVERNED_KEY_ROTATE_TOOL => {
            resolve_mutation(config, &mut effect)?
        }
        tool if to_core(tool).and_then(permission_for) == Some("memory.write") => Outcome::Unknown,
        _ => Outcome::NotApplied,
    };
    effect.state = match outcome {
        Outcome::Applied => EffectState::Succeeded,
        Outcome::NotApplied | Outcome::Unknown => {
            effect.output_sha256 = Some(failed_output_sha256(INTERRUPTED));
            EffectState::Failed
        }
    };
    record(
        config,
        json!({
            "event": "interrupted_request_closed",
            "request_id": effect.request_id,
            "tool": effect.tool,
            "outcome": outcome.label(),
        }),
    )?;
    Ok(effect)
}

fn resolve_mutation(config: &Config, effect: &mut EffectRecord) -> Result<Outcome, String> {
    let base = effect.governed_base_generation.ok_or(
        "the interrupted write was started by a version that did not record its starting point; \
         restore a backup",
    )?;
    // Opening completes a purge or rotation whose intent was already durable.
    let store = open_governed_provider(config)?;
    let generation = store.generation();
    let image_digest = store.recovered().digest();
    let value = if effect.tool == GOVERNED_KEY_ROTATE_TOOL {
        let receipt = EncryptionRotationReceipt {
            generation,
            image_digest,
            key_id: store
                .encryption_key_id()
                .ok_or("a key rotation was interrupted but encryption is not configured")?
                .to_owned(),
        };
        if !store
            .matches_encryption_receipt(&receipt)
            .map_err(|error| error.to_string())?
        {
            return Ok(Outcome::NotApplied);
        }
        effect.governed_key_id = Some(receipt.key_id.clone());
        rotation_result(&receipt)
    } else if generation == base {
        return Ok(Outcome::NotApplied);
    } else {
        let asset_id = MemoryAssetId::new(
            effect
                .governed_asset_id
                .clone()
                .ok_or("the interrupted write does not name its asset")?,
        )
        .map_err(|error| error.to_string())?;
        let (value, matches) = if effect.tool == GOVERNED_PURGE_TOOL {
            let receipt = PurgeReceipt {
                generation,
                asset_id,
                image_digest,
                purged_assets: store.operator_records().filter(|r| r.purged).count(),
            };
            effect.governed_purged_assets = Some(receipt.purged_assets);
            (
                purge_result(&receipt),
                store.matches_purge_receipt(&receipt),
            )
        } else {
            let receipt = EvidenceGenerationReceipt {
                generation,
                asset_id,
                image_digest,
            };
            (
                evidence_write_result(&receipt),
                store.matches_evidence_receipt(&receipt),
            )
        };
        if Some(generation) != base.checked_add(1) || !matches {
            return Err(
                "the provider does not hold the result of the interrupted write; restore a backup"
                    .into(),
            );
        }
        value
    };
    effect.governed_generation = Some(generation);
    effect.governed_image_sha256 = Some(hex_digest(image_digest));
    effect.output_sha256 = Some(
        successful_output_sha256(&value)
            .map_err(|error| format!("cannot hash the recovered result: {error}"))?,
    );
    Ok(Outcome::Applied)
}

/// Close calls that were announced in the journal but never dispatched. The
/// effect marker is durable before any dispatch and is settled by now, so a
/// call still open here has no marker and did nothing.
pub(super) fn close_undispatched(
    config: &Config,
    backend: &mut JournaledBackend,
) -> Result<(), String> {
    for call_id in backend.close_undispatched(&config.tenant, INTERRUPTED)? {
        record(
            config,
            json!({
                "event": "interrupted_request_closed",
                "call_id": call_id,
                "outcome": Outcome::NotApplied.label(),
            }),
        )?;
    }
    Ok(())
}

/// Give up a skill projection whose source text died with the client. The
/// ingested text itself is already durable in the Core session.
pub(super) fn abandon_projection(
    config: &Config,
    projection: &mut ProjectionState,
) -> Result<(), String> {
    let Some(request_id) = projection.pending().map(|p| p.request_id.clone()) else {
        return Ok(());
    };
    record(
        config,
        json!({"event": "skill_projection_abandoned", "request_id": request_id}),
    )?;
    projection.abandon()
}

/// Append one durable line. Recording precedes the change it describes, so a
/// second interruption can repeat a line but never lose one.
fn record(config: &Config, event: Value) -> Result<(), String> {
    let path = config.state_dir.join(GOVERNANCE_DIR).join(RECOVERY_FILE);
    let line = json!({"schema": RECOVERY_SCHEMA, "at": now()?, "detail": event}).to_string();
    eprintln!("ccos-enterprise-mcp: recovered after an interruption: {event}");
    let append = || -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let mut existing = Vec::new();
        file.read_to_end(&mut existing)?;
        // Drop a line cut by an earlier interruption.
        let complete = existing
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |end| end + 1) as u64;
        file.set_len(complete)?;
        file.seek(io::SeekFrom::Start(complete))?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        fs::File::open(config.state_dir.join(GOVERNANCE_DIR))?.sync_all()
    };
    append().map_err(|error| format!("cannot record the recovery: {error}"))
}
