//! Layout, configuration and exclusive ownership of one deployment directory.
//!
//! ```text
//! HOME/config.json            identity, budget and server options (no secret)
//! HOME/keys/issuer.seed       token signing key, mode 0600
//! HOME/state/                 server state: governance, audit, Core memory
//! HOME/provider/              governed document store
//! HOME/operator-journal.jsonl offline operator actions
//! HOME/home.lock              held while any command uses the home
//! ```

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ccos_enterprise_auth::{is_canonical_identity, MAX_TOKEN_LIFETIME_SECS};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_tenancy::TenantId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const CONFIG_SCHEMA: &str = "ccos-enterprise-home/v1";
pub const CONFIG_FILE: &str = "config.json";
pub const JOURNAL_FILE: &str = "operator-journal.jsonl";
pub const STATE_DIR: &str = "state";
pub const PROVIDER_DIR: &str = "provider";
const KEYS_DIR: &str = "keys";
const SEED_FILE: &str = "issuer.seed";
const LOCK_FILE: &str = "home.lock";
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
    pub issuer_kid: String,
    pub model: String,
    pub token_budget: u64,
    pub call_cost_tokens: u64,
    pub token_lifetime_secs: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub server_options: BTreeMap<String, String>,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != CONFIG_SCHEMA {
            return Err(format!(
                "unsupported configuration schema {:?}; this version reads {CONFIG_SCHEMA:?}",
                self.schema
            ));
        }
        for (label, value) in [
            ("org", &self.org),
            ("tenant", &self.tenant),
            ("actor", &self.actor),
            ("issuer_kid", &self.issuer_kid),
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
        if self.token_budget == 0 || self.call_cost_tokens == 0 {
            return Err("token_budget and call_cost_tokens must be positive".into());
        }
        if !(4..=MAX_TOKEN_LIFETIME_SECS).contains(&self.token_lifetime_secs) {
            return Err(format!(
                "token_lifetime_secs must be between 4 and {MAX_TOKEN_LIFETIME_SECS}"
            ));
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
        let config: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid {CONFIG_FILE}: {error}"))?;
        config.validate()?;
        Ok(config)
    }
}

/// An existing deployment directory. The lock lives as long as this value.
#[derive(Debug)]
pub struct Home {
    pub root: PathBuf,
    pub config: Config,
    _lock: File,
}

impl Home {
    /// Open and lock a home. Fails when any other command, including a running
    /// `serve`, already owns it.
    pub fn open(root: &Path) -> Result<Self, String> {
        let (root, config) = Self::read_config(root)?;
        let lock = lock(&root)?;
        // Read again under the lock: a key rotation may have just finished.
        let (_, config_now) = Self::read_config(&root)?;
        drop(config);
        Ok(Self {
            root,
            config: config_now,
            _lock: lock,
        })
    }

    /// Read the configuration without taking the lock.
    pub fn read_config(root: &Path) -> Result<(PathBuf, Config), String> {
        let root = fs::canonicalize(root)
            .map_err(|error| format!("cannot open home {}: {error}", root.display()))?;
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

    pub fn open_provider(&self) -> Result<ProviderGenerationStore, String> {
        ProviderGenerationStore::open(self.provider_dir(), self.config.tenant_id()?)
            .map_err(|error| format!("cannot open the document store: {error}"))
    }

    pub fn seed(&self) -> Result<[u8; 32], String> {
        let path = seed_path(&self.root);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("{} must be a regular file", path.display()));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is readable by other users; run `chmod 600` on it, \
                 then `ccos-enterprise rotate-key`",
                path.display()
            ));
        }
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        decode_seed(text.trim())
    }

    /// Append one durable line describing an offline operator action.
    pub fn journal(&self, action: &str, phase: &str, detail: Value) -> Result<(), String> {
        let path = self.root.join(JOURNAL_FILE);
        let line = json!({
            "at": now()?, "action": action, "phase": phase, "detail": detail
        });
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        writeln!(file, "{line}")
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("cannot write {}: {error}", path.display()))
    }
}

pub fn seed_path(root: &Path) -> PathBuf {
    root.join(KEYS_DIR).join(SEED_FILE)
}

/// Create the empty directory layout in a directory that holds nothing yet.
pub fn create_layout(root: &Path) -> Result<PathBuf, String> {
    match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.is_dir() => {
            let mut entries = fs::read_dir(root)
                .map_err(|error| format!("cannot read {}: {error}", root.display()))?;
            if entries.next().is_some() {
                return Err(format!(
                    "{} is not empty; refusing to write a deployment over existing files",
                    root.display()
                ));
            }
            if metadata.mode() & 0o022 != 0 {
                return Err(format!(
                    "{} is writable by other users; run `chmod 700` on it first",
                    root.display()
                ));
            }
        }
        Ok(_) => return Err(format!("{} is not a directory", root.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => private_dir(root, true)?,
        Err(error) => return Err(format!("cannot inspect {}: {error}", root.display())),
    }
    let root = fs::canonicalize(root)
        .map_err(|error| format!("cannot open {}: {error}", root.display()))?;
    for name in [KEYS_DIR, STATE_DIR, PROVIDER_DIR] {
        private_dir(&root.join(name), false)?;
    }
    Ok(root)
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

/// Replace a file atomically through a synchronized sibling.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let staged = path.with_extension("new");
    match fs::remove_file(&staged) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot clear {}: {error}", staged.display())),
    }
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

pub fn lock(root: &Path) -> Result<File, String> {
    let path = root.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(format!(
            "{} is already in use. One process at a time can own a home: close the MCP client \
             that runs `serve`, or wait for the other command to finish",
            root.display()
        )),
        Err(TryLockError::Error(error)) => Err(format!("cannot lock {}: {error}", path.display())),
    }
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

fn decode_seed(text: &str) -> Result<[u8; 32], String> {
    let invalid = || "the signing key file must hold 64 hexadecimal characters".to_string();
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut seed = [0; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(seed)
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
            issuer_kid: "issuer-1".into(),
            model: "mcp-client".into(),
            token_budget: 10,
            call_cost_tokens: 1,
            token_lifetime_secs: 60,
            server_options: BTreeMap::new(),
        }
    }

    #[test]
    fn configuration_round_trips_and_rejects_unsafe_values() {
        let good = config();
        assert_eq!(Config::decode(&good.encode().unwrap()).unwrap(), good);
        let mutations: [fn(&mut Config); 7] = [
            |c| c.schema = "other/v1".into(),
            |c| c.tenant = "../etc".into(),
            |c| c.org = "Acme".into(),
            |c| c.audience = String::new(),
            |c| c.token_budget = 0,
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
        assert!(Config::decode(br#"{"schema":"ccos-enterprise-home/v1","extra":1}"#).is_err());
    }

    #[test]
    fn seed_text_is_exact() {
        assert_eq!(decode_seed(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        for bad in ["", "ab", &"zz".repeat(32), &"é".repeat(32)] {
            assert!(decode_seed(bad).is_err());
        }
    }
}
