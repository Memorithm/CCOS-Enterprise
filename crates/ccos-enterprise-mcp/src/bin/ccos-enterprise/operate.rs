//! Installation, client configuration, diagnosis and key rotation.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ccos_enterprise_corpus::Writer;
use ccos_enterprise_envelope::local::Keyring;
use ccos_enterprise_envelope::EnvelopeCipher;
use ccos_enterprise_memory::{
    GovernedMemoryProjection, MemoryLineageGraph, MemoryLoadoutBinding, MemoryLoadoutPlan,
    MemorySpace, MemoryUsageMode, MemoryValidationState,
};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_provider_adapter::recovery::RecoveryConfig;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;

use crate::archive::disk_usage;
use crate::args::Args;
use crate::bridge::{probe, server_binary};
use crate::home::{
    key_file_variable, open_key_file, private_dir, remove, replace, write_new, Config, Home,
    Layout, CONFIG_FILE, CONFIG_SCHEMA, CORPUS_DIR, JOURNAL_FILE, KEYS_FILE, KEY_FILE_VARIABLE,
    PROVIDER_DIR,
};
use crate::identity::Secrets;
use crate::journal;
use crate::notes::{EMBEDDING_DIMENSION, MAX_TOTAL_BYTES};

/// Large enough never to interrupt an ordinary installation. The server treats
/// the limit as fixed for the life of the tenant.
const DEFAULT_TOKEN_BUDGET: u64 = 1_000_000_000;
const DEFAULT_CORPUS_GB: u64 = 100;
const TOKEN_LIFETIME_SECS: u64 = 12 * 60 * 60;
const MODEL: &str = "mcp-client";
/// Bounded by the store: 131,072 vectors of 64 `f32` fill its 32 MiB limit.
const NOTE_CAPACITY: usize = 131_072;

/// An absolute path for a file that may not exist yet.
pub fn absolute(path: &Path) -> Result<PathBuf, String> {
    let failed = |error| format!("cannot resolve {}: {error}", path.display());
    let path = std::path::absolute(path).map_err(failed)?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} does not name a file", path.display()));
    };
    // The file itself may be a link the operator chose; its directory must exist.
    Ok(fs::canonicalize(parent)
        .map_err(|error| format!("cannot open {}: {error}", parent.display()))?
        .join(name))
}

/// The key file named by `--key-file` or by the environment.
pub fn chosen_key_file(args: &Args) -> Result<Option<PathBuf>, String> {
    let chosen = args
        .get("key-file")
        .map(Path::new)
        .map(absolute)
        .transpose()?;
    // The variable wins over a home's own setting, so it must name the same file.
    let variable = key_file_variable().as_deref().map(absolute).transpose()?;
    if let (Some(chosen), Some(variable)) = (&chosen, &variable) {
        if chosen != variable {
            return Err(format!(
                "--key-file names {} but {KEY_FILE_VARIABLE} names {}; unset the variable",
                chosen.display(),
                variable.display()
            ));
        }
    }
    Ok(chosen.or(variable))
}

/// `home` and `home.key.json` side by side, unless the operator chose a place.
fn key_file(args: &Args, home: &Path) -> Result<PathBuf, String> {
    let path = match chosen_key_file(args)? {
        Some(path) => path,
        None => {
            let home = std::path::absolute(home)
                .map_err(|error| format!("cannot resolve {}: {error}", home.display()))?;
            let mut name = home
                .file_name()
                .ok_or("the home directory has no name; choose a place with --key-file")?
                .to_owned();
            name.push(".key.json");
            home.with_file_name(name)
        }
    };
    Ok(path)
}

/// Use an existing key file, or create one that only the operator can read.
fn prepare_key_file(path: &Path, config: &Config) -> Result<(), String> {
    if fs::symlink_metadata(path).is_err() {
        let keyring = Keyring::generate(config.tenant_id()?)
            .and_then(|keyring| keyring.encode())
            .map_err(|error| format!("cannot create a key: {error}"))?;
        // An interruption must not leave an empty key file behind.
        replace(path, &keyring)?;
    }
    Ok(())
}

pub fn init(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let requested = args.home()?;
    let tenant = args.required("tenant")?.to_owned();
    let mut config = Config {
        schema: CONFIG_SCHEMA.into(),
        org: args.required("org")?.to_owned(),
        actor: args.required("actor")?.to_owned(),
        audience: args
            .get("audience")
            .map_or_else(|| format!("ccos-enterprise-{tenant}"), str::to_owned),
        tenant,
        model: MODEL.into(),
        token_budget: args.number("token-budget", DEFAULT_TOKEN_BUDGET)?,
        call_cost_tokens: 1,
        token_lifetime_secs: TOKEN_LIFETIME_SECS,
        key_file: key_file(args, &requested)?,
        max_corpus_bytes: args
            .number("max-corpus-gb", DEFAULT_CORPUS_GB)?
            .saturating_mul(1_000_000_000),
        code_memory: args.has("code-memory"),
        ask_model: None,
        server_options: BTreeMap::new(),
    };
    config.validate()?;
    server_binary()?;

    let layout = Layout::create(&requested)?;
    config.key_file = absolute(&config.key_file)?;
    if config.key_file.starts_with(&layout.root) {
        return Err("the key file must be outside the home that it protects".into());
    }
    prepare_key_file(&config.key_file, &config)?;
    let cipher = open_key_file(&config.key_file, &config.tenant)?;
    Writer::create(&layout.root.join(CORPUS_DIR), &cipher)
        .map_err(|error| format!("cannot create the corpus: {error}"))?;
    initialize_provider(&layout.root.join(PROVIDER_DIR), &config, &cipher)?;
    write_new(
        &layout.root.join(KEYS_FILE),
        &Secrets::generate().seal(&cipher)?,
    )?;
    write_new(&layout.root.join(CONFIG_FILE), &config.encode()?)?;
    let root = layout.finish()?;

    let home = Home::open(&root)?;
    home.journal("init", "completed", json!({}))?;
    // The first server start creates the durable governance state.
    let tools = probe(&home)?;
    println!(
        "Deployment ready in {} ({tools} tools).\n\
         Its key file is {}. Copy it to a safe place now: without it, neither this \
         deployment nor its backups can ever be read.\n\
         Next: `ccos-enterprise documents import`, then `ccos-enterprise client-config`.",
        root.display(),
        config.key_file.display()
    );
    if config.code_memory {
        println!(
            "Code memory is on: what the client stores with it is kept in clear in {}.",
            home.state_dir().display()
        );
    }
    Ok(())
}

fn initialize_provider(
    root: &Path,
    config: &Config,
    cipher: &Arc<EnvelopeCipher>,
) -> Result<(), String> {
    let failed = |error: &dyn std::fmt::Display| format!("cannot create the note store: {error}");
    let binding = MemoryLoadoutBinding::new(
        MemorySpace::Tenant,
        100,
        MemoryUsageMode::BootstrapAndOnDemand,
    )
    .map_err(|error| failed(&error))?;
    let authority = GovernedMemoryProjection::new(
        config.tenant_id()?,
        MemoryLineageGraph::new(),
        BTreeMap::new(),
        MemoryLoadoutPlan::new([binding]).map_err(|error| failed(&error))?,
    )
    .map_err(|error| failed(&error))?;
    let recovery = RecoveryConfig {
        dimension: EMBEDDING_DIMENSION,
        simhash_bits: 64,
        per_tenant_capacity: NOTE_CAPACITY,
        seed: OsRng.next_u64(),
    };
    ProviderGenerationStore::initialize_encrypted(
        root,
        authority,
        recovery,
        &[],
        Arc::clone(cipher),
    )
    .map(drop)
    .map_err(|error| failed(&error))
}

pub fn client_config(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    // No lock: this must work while a client is already connected.
    let (root, config) = Home::read_config(&args.home()?)?;
    let program =
        std::env::current_exe().map_err(|error| format!("cannot locate this program: {error}"))?;
    let (Some(program), Some(home)) = (program.to_str(), root.to_str()) else {
        return Err("the installation path is not valid UTF-8".into());
    };
    let entry = json!({"mcpServers": {
        format!("ccos-{}", config.tenant): {
            "command": program, "args": ["serve", "--home", home]
        }
    }});
    let text = serde_json::to_string_pretty(&entry)
        .map_err(|error| format!("cannot encode the client configuration: {error}"))?;
    println!("{text}");
    Ok(())
}

pub fn doctor(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    println!("ccos-enterprise {}", env!("CARGO_PKG_VERSION"));
    println!("ok  server program: {}", server_binary()?.display());
    let home = Home::open(&args.home()?)?;
    let config = &home.config;
    println!(
        "ok  home: {} (organisation {}, tenant {}, actor {})",
        home.root.display(),
        config.org,
        config.tenant,
        config.actor
    );
    println!("ok  key file: {}", home.key_file().display());
    let mode = fs::metadata(&home.root)
        .map_err(|error| format!("cannot inspect the home: {error}"))?
        .mode();
    if mode & 0o077 == 0 {
        println!("ok  home is private");
    } else {
        println!(
            "WARN home is accessible to other users: chmod 700 {}",
            home.root.display()
        );
    }
    let (entries, code) =
        journal::verify(&home.root.join(JOURNAL_FILE), &home.secrets.journal_key)?;
    println!("ok  operator journal: {entries} entries, last code {code}");

    let corpus = home.corpus()?;
    let checked = corpus
        .verify()
        .map_err(|error| format!("the documents are damaged, restore a backup: {error}"))?;
    let status = corpus.status().map_err(|error| error.to_string())?;
    println!(
        "ok  documents: {} served ({} bytes of text), {} waiting for a review, {checked} bytes \
         on disk checked",
        status.sources, status.bytes, status.pending_sources
    );
    if status.from_copy {
        println!(
            "WARN the list of documents was damaged and its copy is in use; the next change \
             repairs it"
        );
    }
    println!("ok  disk: {} bytes", disk_usage(&home.root)?);

    match home.try_session()? {
        None => println!("ok  a client is connected; its server and notes were not tested"),
        Some(session) => {
            let busy = home.activity()?;
            let store = home.open_provider()?;
            let (mut notes, mut verified, mut bytes) = (0, 0, 0);
            for record in store.operator_records().filter(|record| !record.purged) {
                notes += 1;
                bytes += record.payload.len();
                verified += usize::from(record.trust == MemoryValidationState::Verified);
            }
            println!("ok  notes: {notes}, {verified} verified, {bytes} of {MAX_TOTAL_BYTES} bytes");
            drop(store);
            drop(busy);
            drop(session);
            println!("ok  server started and listed {} tools", probe(&home)?);
        }
    }
    if config.code_memory {
        println!("WARN code memory is on: its content is not encrypted");
    }
    Ok(())
}

/// Put a new signing key, the documents and the notes under the active key.
/// Returns the identifier of the signing key.
fn renew(home: &Home, cipher: &Arc<EnvelopeCipher>) -> Result<String, String> {
    let mut secrets = Secrets::open(
        cipher,
        &fs::read(home.root.join(KEYS_FILE))
            .map_err(|error| format!("cannot read the sealed keys: {error}"))?,
    )?;
    secrets.renew_signing_key();
    replace(&home.root.join(KEYS_FILE), &secrets.seal(cipher)?)?;
    let mut corpus =
        Writer::open(&home.corpus_dir(), Arc::clone(cipher)).map_err(|error| error.to_string())?;
    corpus
        .rewrap()
        .map_err(|error| format!("cannot renew the key of the documents: {error}"))?;
    let (notes, receipt) = home
        .open_provider_with(cipher)?
        .rotate_encryption(&home.config.tenant_id()?)
        .map_err(|error| format!("cannot renew the key of the notes: {error}"))?;
    let renewed = notes
        .matches_encryption_receipt(&receipt)
        .map_err(|error| format!("cannot check the notes: {error}"))?;
    if !renewed {
        return Err("some notes still use the old key; run `rotate-key` again".into());
    }
    drop(notes);
    // Unfinished answers were sealed with the old key.
    remove(&home.answers_dir())?;
    private_dir(&home.answers_dir(), false)?;
    Ok(secrets.issuer_kid.clone())
}

/// Replace the master key and the signing key. Every step leaves a deployment
/// that works, so an interrupted rotation is simply run again.
pub fn rotate_key(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let requested = args.home()?;
    let home = Home::open_exclusive(&requested)?;
    let path = home.key_file();
    let bytes = zeroize::Zeroizing::new(
        fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?,
    );
    let mut keyring = Keyring::recognizes(&bytes)
        .then(|| Keyring::decode(&bytes))
        .transpose()
        .map_err(|error| format!("invalid key file: {error}"))?;
    if keyring.is_none() && args.has("forget-old-keys") {
        return Err("the old keys belong to the key service; remove them there".into());
    }
    // Completes a rotation of the notes that was interrupted. It can only be
    // completed while its key is still the active one.
    drop(home.open_provider()?);
    home.journal("rotate-key", "started", json!({}))?;
    let store_keyring = |keyring: &Keyring| -> Result<(), String> {
        let encoded = keyring.encode().map_err(|error| error.to_string())?;
        // A link is followed, so that the file itself is replaced.
        let target = fs::canonicalize(&path)
            .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
        replace(&target, &encoded)
    };
    let mut forgotten = 0;
    if let Some(keyring) = &mut keyring {
        if keyring.is_full() {
            if !args.has("forget-old-keys") {
                return Err("the key file holds too many old keys; add --forget-old-keys".into());
            }
            // Makes room for the new key. An interrupted rotation may have left
            // data under any old key, so the active one takes everything first.
            renew(&home, &open_key_file(&path, &home.config.tenant)?)?;
            forgotten += keyring.forget_retired();
            store_keyring(keyring)?;
        }
        keyring
            .rotate()
            .map_err(|error| format!("cannot make a new key: {error}"))?;
        store_keyring(keyring)?;
    }
    let cipher = open_key_file(&path, &home.config.tenant)?;
    let issuer_kid = renew(&home, &cipher)?;

    if let Some(mut keyring) = keyring.filter(|_| args.has("forget-old-keys")) {
        forgotten += keyring.forget_retired();
        store_keyring(&keyring)?;
    }
    home.journal(
        "rotate-key",
        "completed",
        json!({
            "issuer_kid": issuer_kid, "key": cipher.active_key(), "forgotten": forgotten
        }),
    )?;
    drop(home);
    // Prove that everything opens with what is now on disk.
    let home = Home::open(&requested)?;
    home.corpus()?;
    probe(&home)?;
    println!(
        "New keys are in use. Copy the key file {} to your safe place again.",
        path.display()
    );
    if forgotten > 0 {
        println!(
            "{forgotten} old key(s) forgotten: earlier backups can no longer be read. Make a new \
             one now."
        );
    } else {
        println!("The key file still holds the old keys, which earlier backups need.");
    }
    Ok(())
}
