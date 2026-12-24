//! Notes proposed by the connected model: review, verify and purge.
//!
//! A model can only propose a note. It is recalled once an operator verified it
//! here. Verification and purge have no served permission in this deployment:
//! they are operator decisions, protected by the key file and recorded in the
//! operator journal.

use std::collections::BTreeSet;

use ccos_enterprise_memory::{MemoryAssetId, MemoryAssetState, MemoryValidationState};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_provider_adapter::operator_review::OperatorRecord;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::home::{printable, Home};

/// Dimension of the vectors stored with each note. Text recall ranks the
/// text itself; these vectors only satisfy the store's vector contract.
pub const EMBEDDING_DIMENSION: usize = 64;
/// Longest note.
pub const MAX_NOTE_BYTES: usize = 4000;
/// Bound shared by all notes of one home, enforced by the store.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub fn run(mut raw: Vec<String>) -> Result<(), String> {
    if raw.is_empty() {
        return Err("notes needs an action: list, show, verify or purge".into());
    }
    match raw.remove(0).as_str() {
        "list" => list(&Args::parse(raw, &["home"], &["pending", "json"])?),
        "show" => show(&Args::parse(raw, &["home"], &[])?),
        "verify" => verify(&Args::parse(raw, &["home", "reason"], &["all-pending"])?),
        "purge" => purge(&Args::parse(raw, &["home"], &["yes"])?),
        other => Err(format!("unknown notes action {other:?}")),
    }
}

/// Deterministic hashed bag of words, normalised to unit length.
pub fn embed(text: &str) -> Vec<f32> {
    let mut vector = vec![0f32; EMBEDDING_DIMENSION];
    for word in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
    {
        let digest = Sha256::digest(word.to_lowercase().as_bytes());
        let slot = usize::from(digest[0]) % EMBEDDING_DIMENSION;
        vector[slot] += if digest[1] & 1 == 0 { 1.0 } else { -1.0 };
    }
    let norm = vector.iter().map(|value| value * value).sum::<f32>().sqrt();
    if norm > 0.0 {
        vector.iter_mut().for_each(|value| *value /= norm);
    } else {
        vector[0] = 1.0;
    }
    vector
}

fn asset(id: &str) -> Result<MemoryAssetId, String> {
    MemoryAssetId::new(id).map_err(|error| format!("invalid note identifier: {error}"))
}

fn evidence_of(store: &ProviderGenerationStore, id: &MemoryAssetId) -> String {
    store
        .governance()
        .graph
        .descriptor(id)
        .and_then(|descriptor| descriptor.lineage.evidence().next())
        .map(|evidence| evidence.as_str().to_owned())
        .unwrap_or_default()
}

fn pending(store: &ProviderGenerationStore) -> BTreeSet<MemoryAssetId> {
    store
        .operator_records()
        .filter(is_pending)
        .map(|record| record.asset_id.clone())
        .collect()
}

fn is_pending(record: &OperatorRecord<'_>) -> bool {
    record.state == MemoryAssetState::Active
        && matches!(
            record.trust,
            MemoryValidationState::Unverified | MemoryValidationState::Corroborated
        )
}

fn names(ids: impl IntoIterator<Item = impl std::borrow::Borrow<MemoryAssetId>>) -> Vec<String> {
    // Bounded, so that a journal entry stays small.
    ids.into_iter()
        .take(1000)
        .map(|id| id.borrow().as_str().to_owned())
        .collect()
}

fn promote(
    home: &Home,
    store: ProviderGenerationStore,
    ids: BTreeSet<MemoryAssetId>,
    reason: &str,
) -> Result<ProviderGenerationStore, String> {
    if ids.is_empty() {
        println!("Nothing to verify: every selected note is already verified");
        return Ok(store);
    }
    let prepared = store
        .prepare_verification(
            &home.config.tenant_id()?,
            &ids,
            &format!("operator:{reason}"),
        )
        .map_err(|error| format!("cannot verify: {error}"))?;
    let detail = json!({ "notes": names(&ids) });
    home.journal("verify-notes", "started", detail)?;
    let (store, receipt) = store
        .commit_prepared_verification(prepared)
        .map_err(|error| format!("cannot verify: {error}"))?;
    home.journal(
        "verify-notes",
        "completed",
        json!({"generation": receipt.generation, "promoted": receipt.promoted}),
    )?;
    println!("{} note(s) verified and recallable", receipt.promoted);
    Ok(store)
}

fn erase(
    home: &Home,
    mut store: ProviderGenerationStore,
    ids: Vec<MemoryAssetId>,
) -> Result<(), String> {
    if ids.is_empty() {
        println!("Nothing to purge");
        return Ok(());
    }
    let tenant = home.config.tenant_id()?;
    home.journal("purge-notes", "started", json!({"notes": names(&ids)}))?;
    let count = ids.len();
    for id in ids {
        // A purge also removes everything derived from the asset.
        let gone = store
            .operator_records()
            .any(|record| record.asset_id == &id && record.purged);
        if gone {
            continue;
        }
        let prepared = store
            .prepare_purge(&tenant, id)
            .map_err(|error| format!("cannot purge: {error}"))?;
        store = store
            .commit_prepared_purge(prepared)
            .map_err(|error| format!("cannot purge: {error}"))?
            .0;
    }
    home.journal(
        "purge-notes",
        "completed",
        json!({"generation": store.generation()}),
    )?;
    println!("{count} note(s) purged. Existing backups still contain them.");
    Ok(())
}

/// Notes named by identifier; every one must exist.
fn selection(
    args: &Args,
    store: &ProviderGenerationStore,
) -> Result<BTreeSet<MemoryAssetId>, String> {
    if args.positional.is_empty() {
        return Err("name the notes by identifier; see `notes list`".into());
    }
    let selected = args
        .positional
        .iter()
        .map(|id| asset(id))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if let Some(unknown) = selected
        .iter()
        .find(|id| store.governance().graph.descriptor(id).is_none())
    {
        return Err(format!("unknown note {:?}", unknown.as_str()));
    }
    Ok(selected)
}

fn verify(args: &Args) -> Result<(), String> {
    let reason = args.required("reason")?;
    let home = Home::open(&args.home()?)?;
    let _session = home.session()?;
    let store = home.open_provider()?;
    let ids = if args.has("all-pending") {
        if !args.positional.is_empty() {
            return Err("--all-pending cannot be combined with another selection".into());
        }
        pending(&store)
    } else {
        // Explicit identifiers are taken literally: an ineligible one is an error.
        selection(args, &store)?
    };
    promote(&home, store, ids, reason).map(drop)
}

fn purge(args: &Args) -> Result<(), String> {
    if !args.has("yes") {
        return Err("a purge is permanent; repeat the command with --yes".into());
    }
    let home = Home::open(&args.home()?)?;
    let _session = home.session()?;
    let store = home.open_provider()?;
    let ids = selection(args, &store)?;
    erase(&home, store, ids.into_iter().collect())
}

fn list(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let home = Home::open(&args.home()?)?;
    let _session = home.session()?;
    let store = home.open_provider()?;
    let mut shown = 0;
    for record in store.operator_records() {
        if record.purged || (args.has("pending") && !is_pending(&record)) {
            continue;
        }
        shown += 1;
        let text = String::from_utf8_lossy(record.payload);
        let evidence = evidence_of(&store, record.asset_id);
        if args.has("json") {
            println!(
                "{}",
                json!({
                    "id": record.asset_id.as_str(), "trust": trust(record.trust),
                    "active": record.state == MemoryAssetState::Active,
                    "bytes": record.payload.len(), "evidence": evidence,
                })
            );
        } else {
            let preview: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            println!(
                "{}  {:<11}  {}\n    {}",
                record.asset_id.as_str(),
                trust(record.trust),
                printable(&evidence),
                printable(&preview.chars().take(100).collect::<String>()),
            );
        }
    }
    if !args.has("json") {
        println!("{shown} note(s)");
    }
    Ok(())
}

fn show(args: &Args) -> Result<(), String> {
    let [id] = args.positional.as_slice() else {
        return Err("notes show needs exactly one identifier".into());
    };
    let home = Home::open(&args.home()?)?;
    let _session = home.session()?;
    let store = home.open_provider()?;
    let record = store
        .operator_records()
        .find(|record| record.asset_id.as_str() == id && !record.purged)
        .ok_or_else(|| format!("unknown note {id:?}"))?;
    println!(
        "id: {id}\ntrust: {}\nevidence: {}\n",
        trust(record.trust),
        printable(&evidence_of(&store, record.asset_id))
    );
    println!("{}", printable(&String::from_utf8_lossy(record.payload)));
    Ok(())
}

fn trust(state: MemoryValidationState) -> &'static str {
    match state {
        MemoryValidationState::Unverified => "unverified",
        MemoryValidationState::Corroborated => "corroborated",
        MemoryValidationState::Verified => "verified",
        MemoryValidationState::Disputed => "disputed",
        MemoryValidationState::Quarantined => "quarantined",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeddings_are_deterministic_unit_vectors() {
        for text in ["Refund policy: 30 days", "", "!!!"] {
            let vector = embed(text);
            assert_eq!(vector, embed(text));
            assert_eq!(vector.len(), EMBEDDING_DIMENSION);
            let norm: f32 = vector.iter().map(|value| value * value).sum();
            assert!((norm - 1.0).abs() < 1e-5, "{text:?}: {norm}");
        }
    }
}
