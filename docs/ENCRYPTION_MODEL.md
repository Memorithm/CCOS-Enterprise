# Encryption Model

- **At rest**: CCPS envelopes (Core) are the sealed unit of Core artifacts.
  The governed document provider can additionally be provisioned with tenant
  envelope encryption, whose data keys are wrapped by Vault Transit; see
  [Tenant envelope encryption](TENANT_ENVELOPE_KMS.md). It covers the provider
  root only. Other state (governance, audit, execution journals, Core memory)
  is protected by operator-managed volume encryption, which the
  [production data-at-rest profile](DATA_AT_REST_PRODUCTION.md) requires to be
  declared.
- **Default installation**: `ccos-enterprise init` creates an **encrypted** home.
  Documents (`ccos-enterprise-corpus`), notes, signing key and backups are sealed
  with a local key file kept outside the home; governance, audit and execution
  journals, which hold no document text, are not. Vault is not required. See
  [Deployment](DEPLOYMENT.md#security).
- **In transit**: TLS terminated at the reverse proxy; internal listeners are
  loopback-only (same posture as the license server).
- **Key management**: build-time public-key baking (Core `build.rs` keyring);
  private vendor keys exist only in issuance tooling (`ccos-enterprise-governance::vendor`).
- **No home-grown crypto**: ed25519 / SLH-DSA via `ccos-core`'s verifier; the
  all-zero placeholder key verifies nothing (fail-closed).
