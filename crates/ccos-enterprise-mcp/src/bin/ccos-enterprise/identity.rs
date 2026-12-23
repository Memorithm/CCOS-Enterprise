//! Signing keys and the short-lived identity tokens derived from them.

use ccos_enterprise_auth::{
    issue_identity_token, AuthStrength, AuthenticatedActor, Authenticator, IdentityClaims,
    SharedRevocations, TokenAuthenticator, IDENTITY_TOKEN_VERSION,
};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};

use crate::home::{hex, now, Config, Home};

pub fn random_hex(bytes: usize) -> String {
    let mut random = vec![0; bytes];
    OsRng.fill_bytes(&mut random);
    hex(&random)
}

/// A new signing key as file content, with the key identifier that names it.
pub fn new_seed() -> (String, String) {
    (
        format!("{}\n", random_hex(32)),
        format!("issuer-{}", random_hex(4)),
    )
}

pub fn public_key_hex(seed: &[u8; 32]) -> String {
    hex(SigningKey::from_bytes(seed).verifying_key().as_bytes())
}

/// Issue a token for the configured principal. Returns the token and its age limit.
pub fn mint(config: &Config, seed: &[u8; 32]) -> Result<String, String> {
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
    issue_identity_token(seed, &config.issuer_kid, &claims)
        .map_err(|error| format!("cannot issue an identity token: {error}"))
}

/// Authenticate the configured principal exactly as the server does, honouring
/// durable revocations.
pub fn authenticate(
    home: &Home,
    revocations: SharedRevocations,
) -> Result<AuthenticatedActor, String> {
    let seed = home.seed()?;
    let mut authenticator = TokenAuthenticator::new(&home.config.audience, AuthStrength::Token)
        .with_shared_revocations(revocations);
    if !authenticator.add_issuer(
        &home.config.issuer_kid,
        SigningKey::from_bytes(&seed).verifying_key(),
    ) {
        return Err("the issuer key identifier is not canonical".into());
    }
    authenticator
        .authenticate(&mint(&home.config, &seed)?, now()?)
        .map_err(|error| format!("the configured principal was refused: {error}"))
}
