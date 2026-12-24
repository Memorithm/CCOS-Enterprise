//! Layout, configuration, keys and locks of one deployment directory.
//!
//! ```text
//! HOME/config.json            identity, limits and options (no secret)
//! HOME/keys.sealed            signing and journal keys, encrypted
//! HOME/corpus/                documents, encrypted
//! HOME/provider/              notes proposed by the model, encrypted
//! HOME/state/                 server state: decisions, audit, budgets
//! HOME/answers/               progress of `ask --read-all`, encrypted
//! HOME/operator-journal.jsonl offline operator actions, tamper-evident
//! HOME/*.lock                 see [`Home`]
//! ```
//!
//! The key file that opens all of it is kept outside the home.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ccos_enterprise_auth::{is_canonical_identity, MAX_TOKEN_LIFETIME_SECS};
use ccos_enterprise_corpus::{Corpus, Writer};
use ccos_enterprise_envelope::EnvelopeCipher;
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_tenancy::TenantId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity::Secrets;
use crate::journal;
use crate::model::Endpoint;

pub const CONFIG_SCHEMA: &str = "ccos-enterprise-home/v2";
pub const CONFIG_FILE: &str = "config.json";
pub const KEYS_FILE: &str = "keys.sealed";
pub const JOURNAL_FILE: &str = "operator-journal.jsonl";
pub const STATE_DIR: &str = "state";
pub const PROVIDER_DIR: &str = "provider";
pub const CORPUS_DIR: &str = "corpus";
const ANSWERS_DIR: &str = "answers";
/// Present while `init` or `restore` is filling the directory.
const INCOMPLETE: &str = "incomplete";
const HOME_LOCK: &str = "home.lock";
const SESSION_LOCK: &str = "session.lock";
const ACTIVITY_LOCK: &str = "activity.lock";
/// Names a key file, instead of the one recorded in the configuration.
pub const KEY_FILE_VARIABLE: &str = "CCOS_ENTERPRISE_KEY_FILE";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Server settings an operator may add to `server_options`. Identity, key,
/// budget and path variables are derived from the home and cannot be overridden.
const SERVER_OPTIONS: &[&str] = &[
    "CCOS_ENTERPRISE_DOCUMENT_RANKING",
    "CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR",
    "CCOS_ENTERPRISE_DOCUMENT_ENCODER_LABEL",
    "CCOS_ENTERPRISE_DOCUMENT_FUSED_ALPHA",
    "CCOS_ENTERPRISE_DOCUMENT_FUSED_POOL",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema: String,
    pub org: String,
    pub tenant: String,
    pub actor: String,
    pub audience: String,
    /// Model name the server records and admits for the connected client.
    pub model: String,
    pub token_budget: u64,
    pub call_cost_tokens: u64,
    pub token_lifetime_secs: u64,
    /// Master keys, or the key service that holds them. Outside the home.
    pub key_file: PathBuf,
    /// Text the corpus may hold.
    pub max_corpus_bytes: u64,
    /// Serve Core's code memory too, whose session file is not encrypted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub code_memory: bool,
    /// Model that `ask` uses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_model: Option<Endpoint>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub server_options: BTreeMap<String, String>,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("org", &self.org),
            ("tenant", &self.tenant),
            ("actor", &self.actor),
        ] {
            if !is_canonical_identity(value) {
                return Err(format!(
                    "{label} {value:?} must use lowercase ASCII letters, digits, '_' or '-' \
                     and start with a letter or digit"
                ));
            }
        }
        for (label, value) in [("audience", &self.audience), ("model", &self.model)] {
            if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
                return Err(format!("{label} must be 1 to 128 printable characters"));
            }
        }
        if self.token_budget == 0 || self.call_cost_tokens == 0 || self.max_corpus_bytes == 0 {
            return Err(
                "token_budget, call_cost_tokens and max_corpus_bytes must be positive".into(),
            );
        }
        if !(4..=MAX_TOKEN_LIFETIME_SECS).contains(&self.token_lifetime_secs) {
            return Err(format!(
                "token_lifetime_secs must be between 4 and {MAX_TOKEN_LIFETIME_SECS}"
            ));
        }
        if !self.key_file.is_absolute() {
            return Err("key_file must be an absolute path".into());
        }
        if let Some(endpoint) = &self.ask_model {
            endpoint.validate()?;
        }
        for name in self.server_options.keys() {
            if !SERVER_OPTIONS.contains(&name.as_str()) {
                return Err(format!(
                    "server_options may not set {name:?}; allowed: {}",
                    SERVER_OPTIONS.join(", ")
                ));
            }
        }
        Ok(())
    }

    pub fn tenant_id(&self) -> Result<TenantId, String> {
        TenantId::validated(&self.tenant).ok_or_else(|| "tenant is not canonical".into())
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("cannot encode the configuration: {error}"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Header {
            schema: String,
        }
        let invalid = |error| format!("invalid {CONFIG_FILE}: {error}");
        let header: Header = serde_json::from_slice(bytes).map_err(invalid)?;
        if header.schema != CONFIG_SCHEMA {
            return Err(format!(
                "unsupported configuration schema {:?}; this version reads {CONFIG_SCHEMA:?}. \
                 A home of the first version was not encrypted: create a new one with `init` and \
                 import the documents again",
                header.schema
            ));
        }
        let config: Self = serde_json::from_slice(bytes).map_err(invalid)?;
        config.validate()?;
        Ok(config)
    }
}

/// An existing deployment, opened with its key file.
///
/// Commands share a home and take only what they change:
///
/// * `home.lock` is shared by every command, and exclusive while keys change;
/// * `session.lock` belongs to the one process that runs the server or changes
///   the notes, so an MCP client keeps it as long as it is connected;
/// * `activity.lock` is held while the server works on a request, which leaves a
///   backup the time between two requests;
/// * the corpus has its own writer lock, so documents can be imported while a
///   client is connected.
#[derive(Debug)]
pub struct Home {
    pub root: PathBuf,
    pub config: Config,
    pub secrets: Secrets,
    pub cipher: Arc<EnvelopeCipher>,
    _lock: File,
}

impl Home {
    pub fn open(root: &Path) -> Result<Self, String> {
        Self::open_with(root, false)
    }

    /// Open a home that no other command uses.
    pub fn open_exclusive(root: &Path) -> Result<Self, String> {
        Self::open_with(root, true)
    }

    fn open_with(root: &Path, exclusive: bool) -> Result<Self, String> {
        let (root, _) = Self::read_config(root)?;
        let lock = home_lock(&root, exclusive)?;
        // Read under the lock: a key rotation may have just finished.
        let (root, config) = Self::read_config(&root)?;
        let cipher = open_key_file(&key_file(&config), &config.tenant)?;
        let path = root.join(KEYS_FILE);
        let sealed =
            fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let secrets = Secrets::open(&cipher, &sealed)?;
        Ok(Self {
            root,
            config,
            secrets,
            cipher,
            _lock: lock,
        })
    }

    /// Read the configuration without any lock or key.
    pub fn read_config(root: &Path) -> Result<(PathBuf, Config), String> {
        let root = fs::canonicalize(root)
            .map_err(|error| format!("cannot open home {}: {error}", root.display()))?;
        if root.join(INCOMPLETE).exists() {
            return Err(format!(
                "{} is not complete: its `init` or `restore` was interrupted. Run it again",
                root.display()
            ));
        }
        let path = root.join(CONFIG_FILE);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            format!(
                "{} is not a CCOS Enterprise home ({CONFIG_FILE}: {error}); run `init` first",
                root.display()
            )
        })?;
        if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
            return Err(format!("{} must be a small regular file", path.display()));
        }
        let bytes =
            fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Ok((root, Config::decode(&bytes)?))
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join(STATE_DIR)
    }

    pub fn provider_dir(&self) -> PathBuf {
        self.root.join(PROVIDER_DIR)
    }

    pub fn corpus_dir(&self) -> PathBuf {
        self.root.join(CORPUS_DIR)
    }

    pub fn answers_dir(&self) -> PathBuf {
        self.root.join(ANSWERS_DIR)
    }

    pub fn key_file(&self) -> PathBuf {
        key_file(&self.config)
    }

    /// Become the process that runs the server or changes the notes.
    pub fn session(&self) -> Result<File, String> {
        self.try_session()?.ok_or_else(|| in_use(&self.root))
    }

    /// Like [`Home::session`]; `None` when another process has it.
    pub fn try_session(&self) -> Result<Option<File>, String> {
        let (path, file) = lock_file(&self.root, SESSION_LOCK)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => {
                Err(format!("cannot lock {}: {error}", path.display()))
            }
        }
    }

    /// Wait until the server state is at rest, and keep it so.
    pub fn activity(&self) -> Result<File, String> {
        let (path, file) = lock_file(&self.root, ACTIVITY_LOCK)?;
        file.lock()
            .map_err(|error| format!("cannot lock {}: {error}", path.display()))?;
        Ok(file)
    }

    /// Own the notes while no client is connected and no backup copies them.
    pub fn offline(&self) -> Result<(File, File), String> {
        Ok((self.session()?, self.activity()?))
    }

    /// Open the notes. The caller must own the session and the activity:
    /// opening them clears what an interrupted write left.
    pub fn open_provider(&self) -> Result<ProviderGenerationStore, String> {
        self.open_provider_with(&self.cipher)
    }

    pub fn open_provider_with(
        &self,
        cipher: &Arc<EnvelopeCipher>,
    ) -> Result<ProviderGenerationStore, String> {
        let store = ProviderGenerationStore::open_encrypted(
            self.provider_dir(),
            self.config.tenant_id()?,
            Arc::clone(cipher),
        )
        .map_err(|error| format!("cannot open the notes: {error}"))?;
        store
            .discard_interrupted_writes()
            .map_err(|error| format!("cannot clear an interrupted write: {error}"))?;
        Ok(store)
    }

    pub fn corpus(&self) -> Result<Corpus, String> {
        Corpus::open(&self.corpus_dir(), Arc::clone(&self.cipher)).map_err(|e| e.to_string())
    }

    pub fn corpus_writer(&self) -> Result<Writer, String> {
        Writer::open(&self.corpus_dir(), Arc::clone(&self.cipher)).map_err(|e| e.to_string())
    }

    /// Record one operator action durably.
    pub fn journal(&self, action: &str, phase: &str, detail: Value) -> Result<(), String> {
        let path = self.root.join(JOURNAL_FILE);
        journal::append(&path, &self.secrets.journal_key, action, phase, detail)
    }
}

pub fn key_file_variable() -> Option<PathBuf> {
    std::env::var_os(KEY_FILE_VARIABLE)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

fn key_file(config: &Config) -> PathBuf {
    key_file_variable().unwrap_or_else(|| config.key_file.clone())
}

pub fn open_key_file(path: &Path, tenant: &str) -> Result<Arc<EnvelopeCipher>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "cannot read the key file {}: {error}. Nothing in this deployment can be read \
             without it; set {KEY_FILE_VARIABLE} if it was moved",
            path.display()
        )
    })?;
    if metadata.is_file() && metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "the key file {} is accessible to other users; run `chmod 600` on it, \
             then `ccos-enterprise rotate-key`",
            path.display()
        ));
    }
    let id = TenantId::validated(tenant).ok_or("tenant is not canonical")?;
    ccos_enterprise_envelope::from_config_file(id, path).map_err(|_| {
        format!(
            "{} is not a usable key file for tenant {tenant:?}",
            path.display()
        )
    })
}

/// A directory being filled by `init` or `restore`. Until [`Layout::finish`],
/// it is not a home, and running the same command again starts over.
pub struct Layout {
    pub root: PathBuf,
    _lock: File,
}

impl Layout {
    pub fn create(root: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(root) {
            Ok(metadata) if metadata.is_dir() => {
                if metadata.mode() & 0o022 != 0 {
                    return Err(format!(
                        "{} is writable by other users; run `chmod 700` on it first",
                        root.display()
                    ));
                }
                if !root.join(INCOMPLETE).exists() {
                    require_empty(root)?;
                }
            }
            Ok(_) => return Err(format!("{} is not a directory", root.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => private_dir(root, true)?,
            Err(error) => return Err(format!("cannot inspect {}: {error}", root.display())),
        }
        let root = fs::canonicalize(root)
            .map_err(|error| format!("cannot open {}: {error}", root.display()))?;
        let lock = home_lock(&root, true)?;
        if root.join(INCOMPLETE).exists() {
            clear(&root)?;
        } else {
            // Another command may have finished while this one waited.
            require_empty(&root)?;
            write_new(&root.join(INCOMPLETE), b"")?;
        }
        sync_dir(&root)?;
        for name in [STATE_DIR, PROVIDER_DIR, ANSWERS_DIR] {
            private_dir(&root.join(name), false)?;
        }
        Ok(Self { root, _lock: lock })
    }

    /// The directory is complete: make it a home.
    pub fn finish(self) -> Result<PathBuf, String> {
        sync_dir(&self.root)?;
        remove(&self.root.join(INCOMPLETE))?;
        sync_dir(&self.root)?;
        Ok(self.root)
    }
}

/// A lock file may remain alone from a command that stopped at once.
fn require_empty(root: &Path) -> Result<(), String> {
    let failed = |error| format!("cannot read {}: {error}", root.display());
    for entry in fs::read_dir(root).map_err(failed)? {
        if entry.map_err(failed)?.file_name() != HOME_LOCK {
            return Err(format!(
                "{} is not empty; refusing to write a deployment over existing files",
                root.display()
            ));
        }
    }
    Ok(())
}

/// Remove what an interrupted `init` or `restore` wrote, and nothing else.
fn clear(root: &Path) -> Result<(), String> {
    for name in [
        STATE_DIR,
        PROVIDER_DIR,
        CORPUS_DIR,
        ANSWERS_DIR,
        CONFIG_FILE,
        KEYS_FILE,
        JOURNAL_FILE,
    ] {
        remove(&root.join(name))?;
    }
    Ok(())
}

/// Remove a file or a directory tree that may not exist.
pub fn remove(path: &Path) -> Result<(), String> {
    let removed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    removed.map_err(|error| format!("cannot remove {}: {error}", path.display()))
}

pub fn private_dir(path: &Path, recursive: bool) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(recursive)
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))
}

/// Durably create a new owner-only file; an existing path is never replaced.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Create or replace a file atomically through a synchronized sibling.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let staged = path.with_file_name(name);
    remove(&staged)?;
    write_new(&staged, bytes)?;
    fs::rename(&staged, path)
        .map_err(|error| format!("cannot replace {}: {error}", path.display()))?;
    match path.parent() {
        Some(parent) => sync_dir(parent),
        None => Ok(()),
    }
}

pub fn sync_dir(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("cannot synchronize {}: {error}", path.display()))
}

fn lock_file(root: &Path, name: &str) -> Result<(PathBuf, File), String> {
    let path = root.join(name);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    Ok((path, file))
}

fn home_lock(root: &Path, exclusive: bool) -> Result<File, String> {
    let (path, file) = lock_file(root, HOME_LOCK)?;
    let locked = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match locked {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(in_use(root)),
        Err(TryLockError::Error(error)) => Err(format!("cannot lock {}: {error}", path.display())),
    }
}

fn in_use(root: &Path) -> String {
    format!(
        "{} is already in use: close the MCP client that runs `serve`, or wait for the other \
         command to finish",
        root.display()
    )
}

pub fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "the system clock is before 1970".into())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Text from a document or a model must never drive the operator's terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            schema: CONFIG_SCHEMA.into(),
            org: "acme".into(),
            tenant: "support".into(),
            actor: "assistant".into(),
            audience: "ccos-enterprise-support".into(),
            model: "mcp-client".into(),
            token_budget: 10,
            call_cost_tokens: 1,
            token_lifetime_secs: 60,
            key_file: "/keys/support.json".into(),
            max_corpus_bytes: 10,
            code_memory: false,
            ask_model: None,
            server_options: BTreeMap::new(),
        }
    }

    #[test]
    fn configuration_round_trips_and_rejects_unsafe_values() {
        let good = config();
        assert_eq!(Config::decode(&good.encode().unwrap()).unwrap(), good);
        let mutations: [fn(&mut Config); 7] = [
            |c| c.tenant = "../etc".into(),
            |c| c.org = "Acme".into(),
            |c| c.audience = String::new(),
            |c| c.token_budget = 0,
            |c| c.key_file = "relative.json".into(),
            |c| c.token_lifetime_secs = MAX_TOKEN_LIFETIME_SECS + 1,
            |c| {
                c.server_options
                    .insert("CCOS_ENTERPRISE_STATE_DIR".into(), "/tmp".into());
            },
        ];
        for mutate in mutations {
            let mut bad = config();
            mutate(&mut bad);
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(Config::decode(br#"{"schema":"ccos-enterprise-home/v2","extra":1}"#).is_err());
        let old = Config::decode(br#"{"schema":"ccos-enterprise-home/v1"}"#).unwrap_err();
        assert!(old.contains("not encrypted"), "{old}");
    }

    #[test]
    fn terminal_escapes_are_neutralised() {
        assert_eq!(printable("a\u{1b}[2Jb\n"), "a\u{fffd}[2Jb\n");
    }
}
