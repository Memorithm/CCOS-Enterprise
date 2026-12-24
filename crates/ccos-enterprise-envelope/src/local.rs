//! Master keys held in an operator's key file, for deployments without a KMS.
//!
//! A master key only wraps the random data key of each envelope. Whoever holds
//! the file can read the data, and without it nobody can, the operator
//! included. Keep it apart from the data and from its backups.
//!
//! ```json
//! {"schema": "ccos-enterprise-keyring/v1", "tenant": "acme",
//!  "active": "local-5f0c…", "keys": [{"id": "local-5f0c…", "secret": "<64 hex digits>"}]}
//! ```
use super::*;
use zeroize::Zeroize;

pub const KEYRING_SCHEMA: &str = "ccos-enterprise-keyring/v1";
const MAX_KEYS: usize = 64;
const NONCE_BYTES: usize = 24;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    schema: String,
    tenant: String,
    active: String,
    keys: Vec<KeyEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    id: String,
    secret: String,
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// The master keys of one tenant. Only the active one wraps new data keys; the
/// others still read what they wrapped.
pub struct Keyring {
    tenant: TenantId,
    active: String,
    keys: Vec<(String, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("tenant", &self.tenant)
            .field("active", &self.active)
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl Keyring {
    /// A keyring with one random key.
    pub fn generate(tenant: TenantId) -> Result<Self, EnvelopeError> {
        let mut keyring = Self {
            tenant,
            active: String::new(),
            keys: Vec::new(),
        };
        keyring.rotate()?;
        Ok(keyring)
    }

    /// Whether these bytes declare the keyring schema.
    pub fn recognizes(bytes: &[u8]) -> bool {
        #[derive(Deserialize)]
        struct Header {
            schema: String,
        }
        serde_json::from_slice::<Header>(bytes).is_ok_and(|header| header.schema == KEYRING_SCHEMA)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let file: KeyFile =
            serde_json::from_slice(bytes).map_err(|_| EnvelopeError::Configuration)?;
        let tenant = TenantId::validated(&file.tenant).ok_or(EnvelopeError::Configuration)?;
        let mut ids = BTreeSet::new();
        let mut keys = Vec::new();
        for entry in &file.keys {
            if !valid_key_id(&entry.id) || !ids.insert(entry.id.clone()) {
                return Err(EnvelopeError::Configuration);
            }
            keys.push((entry.id.clone(), decode_key(&entry.secret)?));
        }
        if file.schema != KEYRING_SCHEMA || keys.len() > MAX_KEYS || !ids.contains(&file.active) {
            return Err(EnvelopeError::Configuration);
        }
        Ok(Self {
            tenant,
            active: file.active,
            keys,
        })
    }

    /// The bytes to store in a file that only the operator can read.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        let file = KeyFile {
            schema: KEYRING_SCHEMA.into(),
            tenant: self.tenant.as_str().into(),
            active: self.active.clone(),
            keys: self
                .keys
                .iter()
                .map(|(id, key)| KeyEntry {
                    id: id.clone(),
                    secret: encode_key(key),
                })
                .collect(),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(256 * (1 + self.keys.len())));
        serde_json::to_writer_pretty(&mut *bytes, &file).map_err(|_| EnvelopeError::Format)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub fn active(&self) -> &str {
        &self.active
    }

    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|(id, _)| id.as_str())
    }

    /// No key can be added until old ones are forgotten.
    pub fn is_full(&self) -> bool {
        self.keys.len() >= MAX_KEYS
    }

    /// Add a random key and make it active.
    pub fn rotate(&mut self) -> Result<(), EnvelopeError> {
        if self.is_full() {
            return Err(EnvelopeError::Limit);
        }
        let mut id = [0u8; 8];
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut id)
            .and_then(|()| OsRng.try_fill_bytes(key.as_mut()))
            .map_err(|_| EnvelopeError::Entropy)?;
        let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        self.active = format!("local-{id}");
        self.keys.push((self.active.clone(), key));
        Ok(())
    }

    /// Drop every key but the active one. Data that only they can open, such as
    /// earlier backups, becomes unreadable for good.
    pub fn forget_retired(&mut self) -> usize {
        let before = self.keys.len();
        self.keys.retain(|(id, _)| *id == self.active);
        before - self.keys.len()
    }

    pub fn into_cipher(self) -> Result<EnvelopeCipher, EnvelopeError> {
        EnvelopeCipher::new(
            self.tenant.clone(),
            self.active.clone(),
            self.ids().map(str::to_owned).collect(),
            Arc::new(self),
        )
    }

    fn master(&self, tenant: &TenantId, key_id: &str) -> Result<XChaCha20Poly1305, EnvelopeError> {
        let (_, key) = self
            .keys
            .iter()
            .find(|(id, _)| id == key_id && *tenant == self.tenant)
            .ok_or(EnvelopeError::KeyService)?;
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| EnvelopeError::KeyService)
    }
}

fn wrap_context(
    tenant: &TenantId,
    key_id: &str,
    binding: &[u8; 32],
) -> Result<Vec<u8>, EnvelopeError> {
    serde_json::to_vec(&(KEYRING_SCHEMA, tenant.as_str(), key_id, binding))
        .map_err(|_| EnvelopeError::Format)
}

impl TenantKms for Keyring {
    fn wrap(
        &self,
        tenant: &TenantId,
        key_id: &str,
        binding: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<Vec<u8>, EnvelopeError> {
        let master = self.master(tenant, key_id)?;
        let mut wrapped = vec![0u8; NONCE_BYTES];
        OsRng
            .try_fill_bytes(&mut wrapped)
            .map_err(|_| EnvelopeError::Entropy)?;
        let sealed = master
            .encrypt(
                XNonce::from_slice(&wrapped),
                Payload {
                    msg: key,
                    aad: &wrap_context(tenant, key_id, binding)?,
                },
            )
            .map_err(|_| EnvelopeError::KeyService)?;
        wrapped.extend_from_slice(&sealed);
        Ok(wrapped)
    }

    fn unwrap(
        &self,
        tenant: &TenantId,
        key_id: &str,
        binding: &[u8; 32],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
        let master = self.master(tenant, key_id)?;
        let (nonce, sealed) = wrapped
            .split_at_checked(NONCE_BYTES)
            .ok_or(EnvelopeError::Authentication)?;
        let opened = Zeroizing::new(
            master
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: &wrap_context(tenant, key_id, binding)?,
                    },
                )
                .map_err(|_| EnvelopeError::Authentication)?,
        );
        let mut key = Zeroizing::new([0u8; 32]);
        if opened.len() != key.len() {
            return Err(EnvelopeError::Authentication);
        }
        key.copy_from_slice(&opened);
        Ok(key)
    }
}

fn encode_key(key: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(64);
    for byte in key {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn decode_key(text: &str) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return Err(EnvelopeError::Configuration);
    }
    let digit = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .ok_or(EnvelopeError::Configuration)
    };
    let mut key = Zeroizing::new([0u8; 32]);
    for (byte, pair) in key.iter_mut().zip(digits.chunks_exact(2)) {
        *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(name: &str) -> TenantId {
        TenantId::validated(name).unwrap()
    }

    #[test]
    fn a_stored_keyring_reads_what_it_sealed_and_nothing_else_does() {
        let keyring = Keyring::generate(tenant("acme")).unwrap();
        let stored = keyring.encode().unwrap();
        assert!(Keyring::recognizes(&stored));
        assert!(!Keyring::recognizes(br#"{"vault_address":"https://v"}"#));
        let sealed = keyring
            .into_cipher()
            .unwrap()
            .seal("a/b", b"text", 16)
            .unwrap();
        let again = Keyring::decode(&stored).unwrap().into_cipher().unwrap();
        assert_eq!(*again.open("a/b", &sealed, 16).unwrap(), b"text");
        assert!(again.open("a/c", &sealed, 16).is_err());
        for other in ["acme", "other"] {
            let stranger = Keyring::generate(tenant(other)).unwrap();
            assert!(stranger
                .into_cipher()
                .unwrap()
                .open("a/b", &sealed, 16)
                .is_err());
        }
    }

    #[test]
    fn rotation_reads_old_data_until_the_old_key_is_forgotten() {
        let mut keyring = Keyring::generate(tenant("acme")).unwrap();
        let first = keyring.encode().unwrap();
        let sealed = Keyring::decode(&first)
            .unwrap()
            .into_cipher()
            .unwrap()
            .seal("a", b"text", 16)
            .unwrap();
        keyring.rotate().unwrap();
        let both = Keyring::decode(&keyring.encode().unwrap())
            .unwrap()
            .into_cipher()
            .unwrap();
        assert_eq!(*both.open("a", &sealed, 16).unwrap(), b"text");
        let moved = both.rewrap("a", &sealed, 16).unwrap();
        assert_eq!(keyring.forget_retired(), 1);
        let only = keyring.into_cipher().unwrap();
        assert!(only.open("a", &sealed, 16).is_err());
        assert_eq!(*only.open("a", &moved, 16).unwrap(), b"text");
        assert!(Keyring::decode(&first)
            .unwrap()
            .into_cipher()
            .unwrap()
            .open("a", &moved, 16)
            .is_err());
    }

    #[test]
    fn malformed_key_files_are_refused() {
        let good = Keyring::generate(tenant("acme")).unwrap().encode().unwrap();
        let good: serde_json::Value = serde_json::from_slice(&good).unwrap();
        let mutations: [fn(&mut serde_json::Value); 7] = [
            |v| v["schema"] = "ccos-enterprise-keyring/v2".into(),
            |v| v["tenant"] = "../acme".into(),
            |v| v["active"] = "local-missing".into(),
            |v| v["keys"][0]["secret"] = "ab".repeat(31).into(),
            |v| v["keys"][0]["secret"] = "zz".repeat(32).into(),
            |v| {
                let key = v["keys"][0].clone();
                v["keys"].as_array_mut().unwrap().push(key);
            },
            |v| v["note"] = "unexpected".into(),
        ];
        for mutate in mutations {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(Keyring::decode(bad.to_string().as_bytes()).is_err());
        }
        assert!(!format!("{:?}", Keyring::generate(tenant("acme")).unwrap()).contains("secret"));
    }
}
