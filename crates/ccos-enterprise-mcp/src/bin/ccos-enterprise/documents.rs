//! Offline document administration: import, review, verify and purge.
//!
//! Imports cross the same admission gates as a served write: the configured
//! principal is authenticated, and every batch is admitted, charged to the
//! token budget and appended to the durable audit before the store changes.
//! Verification and purge have no served permission in this deployment. They
//! are operator decisions, protected by access to the home and recorded in the
//! operator journal.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ccos_enterprise_auth::AuthenticatedActor;
use ccos_enterprise_gateway::GatewayRequest;
use ccos_enterprise_mcp::GOVERNED_EVIDENCE_WRITE_TOOL;
use ccos_enterprise_memory::{
    MemoryAssetId, MemoryAssetState, MemoryEvidenceRef, MemoryValidationState,
};
use ccos_enterprise_provider_adapter::accepted_write::{AcceptedEvidenceWrite, MAX_EVIDENCE_BATCH};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_provider_adapter::operator_review::OperatorRecord;
use ccos_enterprise_runtime::{Call, Deployment, Outcome};
use ccos_enterprise_store::Store;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::home::{hex, now, Home};
use crate::identity::{authenticate, random_hex};

/// Dimension of the vectors stored with each document. Text recall ranks the
/// text itself; these vectors only satisfy the store's vector contract.
pub const EMBEDDING_DIMENSION: usize = 64;
/// Longest stored passage. Longer files are split at paragraph boundaries.
pub const MAX_CHUNK_BYTES: usize = 4000;
/// Bound shared by all stored documents of one home, enforced by the store.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const TEXT_EXTENSIONS: &[&str] = &["txt", "md", "markdown", "rst", "adoc", "csv"];
const GOVERNANCE_DIR: &str = ".enterprise";
const MAX_DEPTH: usize = 32;

pub fn run(mut raw: Vec<String>) -> Result<(), String> {
    if raw.is_empty() {
        return Err("documents needs an action: import, list, show, verify or purge".into());
    }
    match raw.remove(0).as_str() {
        "import" => import(&Args::parse(
            raw,
            &["home", "reason"],
            &["verify", "replace"],
        )?),
        "list" => list(&Args::parse(raw, &["home"], &["pending", "json"])?),
        "show" => show(&Args::parse(raw, &["home"], &[])?),
        "verify" => verify(&Args::parse(
            raw,
            &["home", "source", "reason"],
            &["all-pending"],
        )?),
        "purge" => purge(&Args::parse(raw, &["home", "source"], &["yes"])?),
        other => Err(format!("unknown documents action {other:?}")),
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

/// Split at blank lines, then lines, then characters, to pieces of bounded size.
/// Joining the pieces gives back the exact text.
fn split(text: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while rest.len() > MAX_CHUNK_BYTES {
        let mut limit = MAX_CHUNK_BYTES;
        while !rest.is_char_boundary(limit) {
            limit -= 1;
        }
        let window = &rest[..limit];
        let cut = ["\n\n", "\n", " "]
            .iter()
            .find_map(|mark| window.rfind(mark).map(|at| at + mark.len()))
            .unwrap_or(limit);
        let (piece, tail) = rest.split_at(cut);
        pieces.push(piece);
        rest = tail;
    }
    pieces.push(rest);
    pieces.retain(|piece| !piece.trim().is_empty());
    pieces
}

struct Passage {
    id: MemoryAssetId,
    evidence: MemoryEvidenceRef,
    text: String,
}

/// Text files named by the operator. Directories contribute known text formats.
fn collect(paths: &[String]) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut files = BTreeMap::new();
    let mut add = |name: String, path: PathBuf| match files.insert(name.clone(), path) {
        None => Ok(()),
        Some(first) => Err(format!(
            "two files would both be stored as {name:?} (one is {}); import a common parent \
             directory instead",
            first.display()
        )),
    };
    for path in paths {
        let path = Path::new(path);
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if metadata.is_dir() {
            let mut found = Vec::new();
            walk(path, path, 0, &mut found)?;
            for (name, file) in found {
                add(name, file)?;
            }
        } else {
            add(name_of(path.file_name().map(Path::new), path)?, path.into())?;
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no text file found (directories are searched for .{})",
            TEXT_EXTENSIONS.join(", .")
        ));
    }
    Ok(files)
}

fn name_of(relative: Option<&Path>, path: &Path) -> Result<String, String> {
    relative
        .and_then(Path::to_str)
        .filter(|name| name.len() <= 1024 && !name.chars().any(|c| c.is_control() || c == '#'))
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "{} has a name that cannot be recorded as a source",
                path.display()
            )
        })
}

fn walk(
    root: &Path,
    directory: &Path,
    depth: usize,
    found: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{} is nested too deeply", directory.display()));
    }
    let failed = |error| format!("cannot read {}: {error}", directory.display());
    for entry in fs::read_dir(directory).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(failed)?;
        // Hidden entries and links are skipped: neither is an explicit choice.
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if kind.is_dir() {
            walk(root, &path, depth + 1, found)?;
        } else if kind.is_file()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|e| TEXT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        {
            found.push((name_of(path.strip_prefix(root).ok(), &path)?, path));
        }
    }
    Ok(())
}

fn passages(name: &str, path: &Path) -> Result<Vec<Passage>, String> {
    let size = fs::metadata(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?
        .len();
    if size > MAX_TOTAL_BYTES as u64 {
        return Err(format!(
            "{} is larger than the {MAX_TOTAL_BYTES} bytes one deployment can hold",
            path.display()
        ));
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let text = String::from_utf8(bytes)
        .ok()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| {
            format!(
                "{} is not UTF-8 text; convert it to text first (PDF and office files are not read)",
                path.display()
            )
        })?;
    let file_digest = hex(&Sha256::digest(text.as_bytes()));
    let pieces = split(&text);
    if pieces.is_empty() {
        return Err(format!("{} holds no text", path.display()));
    }
    let count = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(index, piece)| {
            let part = index + 1;
            let digest = Sha256::digest(json!([name, file_digest, part]).to_string().as_bytes());
            Ok(Passage {
                id: asset(&format!("doc-{}", hex(&digest[..12])))?,
                evidence: MemoryEvidenceRef::new(format!(
                    "file:{name}#sha256={file_digest};part={part}/{count}"
                ))
                .map_err(|error| error.to_string())?,
                text: piece.to_owned(),
            })
        })
        .collect()
}

fn asset(id: &str) -> Result<MemoryAssetId, String> {
    MemoryAssetId::new(id).map_err(|error| format!("invalid document identifier: {error}"))
}

/// Source name recorded at import, if the asset came from a file.
fn source_of(store: &ProviderGenerationStore, id: &MemoryAssetId) -> String {
    evidence_of(store, id)
        .strip_prefix("file:")
        .and_then(|reference| reference.split('#').next())
        .unwrap_or_default()
        .to_owned()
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

/// The durable admission gates of this deployment, opened offline.
struct Gate<'a> {
    home: &'a Home,
    store: Store,
    deployment: Deployment,
    actor: AuthenticatedActor,
    batch: String,
    calls: u64,
}

impl<'a> Gate<'a> {
    fn open(home: &'a Home) -> Result<Self, String> {
        let store = Store::open(home.state_dir().join(GOVERNANCE_DIR))
            .map_err(|error| format!("cannot open the governance state: {error}"))?;
        let revocations = store
            .load_revocations(now()?)
            .map_err(|error| format!("cannot read revocations: {error}"))?;
        let actor = authenticate(home, Arc::new(Mutex::new(revocations)))?;
        let loaded = store
            .load()
            .map_err(|error| format!("cannot read the governance state: {error}"))?
            .ok_or("the governance state is missing; run `doctor`")?;
        if loaded.torn_tail != 0 {
            return Err("the audit journal ends with a torn record; restore a backup".into());
        }
        let deployment = Deployment::restore(loaded.snapshot, &loaded.journal, &loaded.governance)
            .map_err(|error| format!("cannot restore the governance state: {error}"))?;
        Ok(Self {
            home,
            store,
            deployment,
            actor,
            batch: random_hex(8),
            calls: 0,
        })
    }

    /// Admit and durably audit the write of `count` passages.
    fn admit(&mut self, count: usize) -> Result<(), String> {
        self.calls += 1;
        let config = &self.home.config;
        let request = GatewayRequest {
            tenant: config.tenant.clone(),
            actor: config.actor.clone(),
            tool: GOVERNED_EVIDENCE_WRITE_TOOL.into(),
            request_id: format!("import-{}-{}", self.batch, self.calls),
        };
        let cost_tokens = config
            .call_cost_tokens
            .checked_mul(count as u64)
            .ok_or("the import cost overflows")?;
        let outcome = self.deployment.admit(Call {
            actor: &self.actor,
            request: &request,
            model: &config.model,
            cost_tokens,
            variant: None,
            justification: None,
        });
        let first = self.store.next_sequence();
        let decisions: Vec<_> = self
            .deployment
            .audit()
            .filter(|record| record.sequence >= first)
            .cloned()
            .collect();
        // Journal first, snapshot second, as the server does.
        self.store
            .append(&decisions)
            .map_err(|error| format!("cannot write the audit journal: {error}"))?;
        self.store
            .save_snapshot(&self.deployment.snapshot())
            .map_err(|error| format!("cannot save the governance state: {error}"))?;
        match outcome {
            Outcome::Forwarded => Ok(()),
            Outcome::Replayed => Err("the import request identifier was already used".into()),
            Outcome::Refused(refusal) => Err(format!("the import was refused: {refusal:?}")),
        }
    }
}

fn import(args: &Args) -> Result<(), String> {
    if args.positional.is_empty() {
        return Err("documents import needs at least one file or directory".into());
    }
    let reason = match (args.has("verify"), args.get("reason")) {
        (true, Some(reason)) => Some(reason),
        (true, None) => return Err("--verify requires --reason TEXT".into()),
        (false, Some(_)) => return Err("--reason is only used with --verify".into()),
        (false, None) => None,
    };
    if args.has("replace") && reason.is_none() {
        // Otherwise the old version would disappear before the new one is usable.
        return Err("--replace requires --verify".into());
    }
    // Read and split everything before the first change.
    let mut imported = BTreeMap::new();
    for (name, path) in collect(&args.positional)? {
        let passages = passages(&name, &path)?;
        imported.insert(name, passages);
    }
    let selected: BTreeSet<MemoryAssetId> = imported
        .values()
        .flatten()
        .map(|passage| passage.id.clone())
        .collect();

    let home = Home::open(&args.home()?)?;
    let mut store = home.open_provider()?;
    let known: BTreeSet<_> = store
        .operator_records()
        .map(|record| record.asset_id.clone())
        .collect();
    let purged: BTreeSet<_> = store
        .operator_records()
        .filter(|record| record.purged)
        .map(|record| record.asset_id.clone())
        .collect();
    if let Some((name, _)) = imported
        .iter()
        .find(|(_, passages)| passages.iter().any(|passage| purged.contains(&passage.id)))
    {
        return Err(format!(
            "this exact version of {name:?} was purged and purged content never comes back; \
             store it under another file name if that is intended"
        ));
    }
    // An identifier is derived from the content; anything else under it is foreign.
    let foreign = store.operator_records().any(|record| {
        imported.values().flatten().any(|passage| {
            &passage.id == record.asset_id && passage.text.as_bytes() != record.payload
        })
    });
    if foreign {
        return Err("a stored document has the identifier but not the content of this file".into());
    }
    let stored: usize = store.operator_records().map(|r| r.payload.len()).sum();
    let files = imported.len();
    let fresh: Vec<Passage> = imported
        .values_mut()
        .flat_map(std::mem::take)
        .filter(|passage| !known.contains(&passage.id))
        .collect();
    let added: usize = fresh.iter().map(|passage| passage.text.len()).sum();
    if stored + added > MAX_TOTAL_BYTES {
        return Err(format!(
            "this import needs {added} bytes but only {} of {MAX_TOTAL_BYTES} are free; \
             purge documents or use another deployment",
            MAX_TOTAL_BYTES - stored
        ));
    }

    let new_passages = fresh.len();
    if new_passages > 0 {
        let mut gate = Gate::open(&home)?;
        let mut queue = fresh.into_iter().peekable();
        while queue.peek().is_some() {
            let writes: Vec<_> = queue
                .by_ref()
                .take(MAX_EVIDENCE_BATCH)
                .map(|passage| AcceptedEvidenceWrite {
                    asset_id: passage.id,
                    evidence: passage.evidence,
                    embedding: embed(&passage.text),
                    payload: passage.text.into_bytes(),
                })
                .collect();
            let count = writes.len();
            // Validate completely, then charge, then publish.
            let prepared = store
                .prepare_unverified_evidence_batch(writes)
                .map_err(|error| error.to_string())?;
            gate.admit(count)?;
            store = store
                .commit_prepared_evidence_batch(prepared)
                .map_err(|error| error.to_string())?
                .0;
        }
    }
    println!("{files} file(s) read, {new_passages} new passage(s) stored");

    if let Some(reason) = reason {
        let pending = pending(&store, |record| selected.contains(record.asset_id));
        store = promote(&home, store, pending, reason)?;
    } else if new_passages > 0 {
        println!(
            "Not recallable yet: review with `documents list --pending`, then `documents verify`."
        );
    }

    let outdated: Vec<MemoryAssetId> = store
        .operator_records()
        .filter(|record| !record.purged && !selected.contains(record.asset_id))
        .filter(|record| imported.contains_key(&source_of(&store, record.asset_id)))
        .map(|record| record.asset_id.clone())
        .collect();
    if args.has("replace") {
        erase(&home, store, outdated)?;
    } else if !outdated.is_empty() {
        println!(
            "Warning: {} passage(s) from earlier versions of these files are still stored; \
             run the import again with --replace to purge them.",
            outdated.len()
        );
    }
    Ok(())
}

fn pending(
    store: &ProviderGenerationStore,
    selected: impl Fn(&OperatorRecord<'_>) -> bool,
) -> BTreeSet<MemoryAssetId> {
    store
        .operator_records()
        .filter(is_pending)
        .filter(selected)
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
    ids.into_iter()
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
        println!("Nothing to verify: every selected document is already verified");
        return Ok(store);
    }
    let prepared = store
        .prepare_verification(
            &home.config.tenant_id()?,
            &ids,
            &format!("operator:{reason}"),
        )
        .map_err(|error| format!("cannot verify: {error}"))?;
    let detail = json!({"assets": names(&ids), "reason": reason});
    home.journal("verify", "started", detail)?;
    let (store, receipt) = store
        .commit_prepared_verification(prepared)
        .map_err(|error| format!("cannot verify: {error}"))?;
    home.journal(
        "verify",
        "completed",
        json!({"generation": receipt.generation, "promoted": receipt.promoted}),
    )?;
    println!("{} passage(s) verified and recallable", receipt.promoted);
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
    home.journal("purge", "started", json!({"assets": names(&ids)}))?;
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
        "purge",
        "completed",
        json!({"generation": store.generation()}),
    )?;
    println!("{count} passage(s) purged. Existing backups still contain them.");
    Ok(())
}

/// Identifiers named by position or by `--source`; every one must exist.
fn selection(
    args: &Args,
    store: &ProviderGenerationStore,
) -> Result<BTreeSet<MemoryAssetId>, String> {
    let selected: BTreeSet<_> = match (args.get("source"), args.positional.is_empty()) {
        (Some(source), true) => store
            .operator_records()
            .filter(|record| !record.purged && source_of(store, record.asset_id) == source)
            .map(|record| record.asset_id.clone())
            .collect(),
        (None, false) => args
            .positional
            .iter()
            .map(|id| asset(id))
            .collect::<Result<_, _>>()?,
        _ => return Err("name documents either by identifier or with --source NAME".into()),
    };
    if selected.is_empty() {
        return Err("no stored document matches".into());
    }
    if let Some(unknown) = selected
        .iter()
        .find(|id| store.governance().graph.descriptor(id).is_none())
    {
        return Err(format!("unknown document {:?}", unknown.as_str()));
    }
    Ok(selected)
}

fn verify(args: &Args) -> Result<(), String> {
    let reason = args.required("reason")?;
    let home = Home::open(&args.home()?)?;
    let store = home.open_provider()?;
    let ids = if args.has("all-pending") {
        if !args.positional.is_empty() || args.get("source").is_some() {
            return Err("--all-pending cannot be combined with another selection".into());
        }
        pending(&store, |_| true)
    } else if args.get("source").is_some() {
        let named = selection(args, &store)?;
        pending(&store, |record| named.contains(record.asset_id))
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
    let store = home.open_provider()?;
    let ids = selection(args, &store)?;
    erase(&home, store, ids.into_iter().collect())
}

fn list(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let home = Home::open(&args.home()?)?;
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
        println!("{shown} passage(s)");
    }
    Ok(())
}

fn show(args: &Args) -> Result<(), String> {
    let [id] = args.positional.as_slice() else {
        return Err("documents show needs exactly one identifier".into());
    };
    let home = Home::open(&args.home()?)?;
    let store = home.open_provider()?;
    let record = store
        .operator_records()
        .find(|record| record.asset_id.as_str() == id && !record.purged)
        .ok_or_else(|| format!("unknown document {id:?}"))?;
    println!(
        "id: {id}\ntrust: {}\nevidence: {}\n",
        trust(record.trust),
        printable(&evidence_of(&store, record.asset_id))
    );
    println!("{}", printable(&String::from_utf8_lossy(record.payload)));
    Ok(())
}

/// Stored text may come from a model: never let it drive the operator's terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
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
    fn splitting_is_lossless_and_bounded() {
        let paragraphs = "First paragraph, été.\n\n".repeat(900);
        let unbroken = "é".repeat(MAX_CHUNK_BYTES);
        for text in [paragraphs.as_str(), unbroken.as_str(), "short"] {
            let pieces = split(text);
            assert_eq!(pieces.concat(), text);
            assert!(pieces.iter().all(|piece| piece.len() <= MAX_CHUNK_BYTES));
        }
        assert!(split(&paragraphs)
            .iter()
            .all(|piece| piece.starts_with("First")));
        assert!(split(" \n\n ").is_empty());
    }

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

    #[test]
    fn terminal_escapes_are_neutralised() {
        assert_eq!(printable("a\u{1b}[2Jb\n"), "a\u{fffd}[2Jb\n");
    }
}
