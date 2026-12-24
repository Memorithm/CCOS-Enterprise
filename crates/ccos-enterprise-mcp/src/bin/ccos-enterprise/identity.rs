//! The signing key of a deployment and the short-lived tokens derived from it.

use ccos_enterprise_auth::{issue_identity_token, IdentityClaims, IDENTITY_TOKEN_VERSION};
use ccos_enterprise_envelope::EnvelopeCipher;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::home::{hex, now, Config};

const ARTIFACT: &str = "home/secrets";
const MAX_BYTES: usize = 4096;

pub fn random_hex(bytes: usize) -> String {
    let mut random = Zeroizing::new(vec![0; bytes]);
    OsRng.fill_bytes(&mut random);
    hex(&random)
}

/// Secrets of one deployment, stored only in sealed form. Their identifier is
/// kept with them, so that replacing one file replaces both.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    pub issuer_kid: String,
    issuer_seed: [u8; 32],
    pub journal_key: [u8; 32],
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.issuer_seed.zeroize();
        self.journal_key.zeroize();
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("issuer_kid", &self.issuer_kid)
            .finish_non_exhaustive()
    }
}

impl Secrets {
    pub fn generate() -> Self {
        let mut secrets = Self {
            issuer_kid: String::new(),
            issuer_seed: [0; 32],
            journal_key: [0; 32],
        };
        OsRng.fill_bytes(&mut secrets.journal_key);
        secrets.renew_signing_key();
        secrets
    }

    /// Tokens signed by the previous key are refused from now on.
    pub fn renew_signing_key(&mut self) {
        OsRng.fill_bytes(&mut self.issuer_seed);
        self.issuer_kid = format!("issuer-{}", random_hex(4));
    }

    pub fn seal(&self, cipher: &EnvelopeCipher) -> Result<Vec<u8>, String> {
        let plain = Zeroizing::new(
            serde_json::to_vec(self).map_err(|error| format!("cannot encode the keys: {error}"))?,
        );
        cipher
            .seal(ARTIFACT, &plain, MAX_BYTES)
            .map_err(|error| format!("cannot seal the signing key: {error}"))
    }

    pub fn open(cipher: &EnvelopeCipher, sealed: &[u8]) -> Result<Self, String> {
        let plain = cipher.open(ARTIFACT, sealed, MAX_BYTES).map_err(|error| {
            format!("the key file does not open this deployment, or its keys are damaged ({error})")
        })?;
        serde_json::from_slice(&plain).map_err(|_| "the sealed keys have an unknown format".into())
    }

    pub fn public_key_hex(&self) -> String {
        hex(SigningKey::from_bytes(&self.issuer_seed)
            .verifying_key()
            .as_bytes())
    }

    /// Issue a token for the configured principal.
    pub fn mint(&self, config: &Config) -> Result<String, String> {
        let issued_at = now()?;
        let claims = IdentityClaims {
            version: IDENTITY_TOKEN_VERSION,
            jti: format!("home-{issued_at}-{}", random_hex(8)),
            org: config.org.clone(),
            actor: config.actor.clone(),
            audience: config.audience.clone(),
            issued_at,
            expires_at: issued_at + config.token_lifetime_secs,
            not_before: None,
        };
        issue_identity_token(&self.issuer_seed, &self.issuer_kid, &claims)
            .map_err(|error| format!("cannot issue an identity token: {error}"))
    }
}
