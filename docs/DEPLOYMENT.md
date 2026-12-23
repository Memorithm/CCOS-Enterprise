# Installing and operating CCOS Enterprise

This guide covers the supported third-party installation: **one host, one tenant,
one MCP client at a time, over standard input and output**. Start with the
[Quickstart](QUICKSTART.md).

## What is installed

| Program | Role |
|---|---|
| `ccos-enterprise` | Operator command: installs, administers and serves one deployment. |
| `ccos-enterprise-mcp-server` | Governed server, started by the first one. It takes every admission decision. |

A deployment is one directory, its *home*. Pass it with `--home DIR` or
`CCOS_ENTERPRISE_HOME`; there is no default location.

| Path in the home | Content |
|---|---|
| `config.json` | Identity, budget and server options. No secret. |
| `keys/issuer.seed` | Key that signs the identity tokens. |
| `provider/` | Documents, their vectors, provenance and trust state. |
| `state/` | Governance, audit journal, execution journal, code memory. |
| `operator-journal.jsonl` | Verifications, purges, key rotations and restores. |

Requirements: Linux with a glibc at least as recent as the one of the build host
(archives produced by CI are built on Ubuntu 22.04, glibc 2.35), and a local file
system that supports advisory locks. No network access, GPU or external service is
needed at run time.

## How a call is served

`ccos-enterprise serve` sits between a standard MCP client and the unmodified
server:

- it signs a token for the configured principal and renews it between two requests,
  before the twelve-hour limit, so a client session can stay open for days;
- it replaces any identity claimed by the client with the configured one;
- it exposes portable tool names, such as `memory_document_recall` for
  `memory.document_recall`;
- it does not list the tools that need a caller-made vector or a permission the
  installed role does not hold. The server would refuse the latter anyway.

`CCOS_ENTERPRISE_*` variables of the calling shell are ignored. The bridge appears
in the audit trail as profile `ccos-enterprise-bridge`.

## Documents and trust

1. **Import** stores text as *unverified*. Files are split at paragraph boundaries
   into passages of at most 4,000 bytes. Each passage keeps its file name, the file
   digest and its position. An import is admitted, charged and audited like a
   served write.
2. **Verify** is the operator's decision that a passage may be recalled. It needs a
   reason, which is stored with the passage and in the operator journal.
3. **Recall** (`memory_document_recall`) only ever returns verified passages.

A connected model can call `memory_evidence_write` to *propose* a note. The note
stays invisible to recall until an operator runs `documents verify`. Read it first
with `documents show ID`: it is model output, not evidence of truth.

```bash
ccos-enterprise documents list --json
ccos-enterprise documents import ./handbook --verify --reason "v4" --replace
ccos-enterprise documents purge --source refunds.md --yes
```

Importing a changed file adds its new version next to the old one, with a warning.
`--replace` purges the passages left by earlier versions of the same file names.
Purged content cannot return: importing the exact same version again is refused.
Backups made before a purge still contain the content.

### Better ranking (optional)

Ranking is lexical (BM25) by default: a query must share words with a passage. To
combine it with a sentence encoder, download a supported model directory
(`config.json`, `tokenizer.json`, `model.safetensors`, for instance
all-MiniLM-L6-v2) and add this to `config.json`:

```json
"server_options": {
  "CCOS_ENTERPRISE_DOCUMENT_RANKING": "fused",
  "CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR": "/opt/models/all-MiniLM-L6-v2"
}
```

Run `doctor` afterwards. A wrong setting stops the start; it never falls back
silently.

## Operations

`documents`, `backup`, `rotate-key` and `doctor` need the home for themselves.
Close the MCP client first; otherwise they answer "already in use".

| Task | Command |
|---|---|
| Health check, including a real server start | `ccos-enterprise doctor` |
| Back up | `ccos-enterprise backup --to DIR` |
| Check a backup | `ccos-enterprise backup-verify --from DIR --tenant ID` |
| Restore into a new directory | `ccos-enterprise restore --home NEW --from DIR --tenant ID` |
| Replace the signing key | `ccos-enterprise rotate-key` |

**Backups** are written as new generations next to the previous ones, then read
back and verified. They hold documents and audit data in clear text and never hold
the signing key: a restored home gets a new one. `restore` uses the latest
generation and only writes to a new or empty directory. Old generations are not
deleted automatically. A restore brings back everything purged after the backup.

**Upgrade.** Back up, replace both programs together, then run `doctor`. If it
fails, reinstall the previous programs and restore the backup into a new directory.
The formats are still marked `0.1.0-pre`: no compatibility between pre-releases is
promised.

**Uninstall.** Remove both programs, the client entry, the home and its backups.

## Container

```bash
docker build -t ccos-enterprise .
docker volume create ccos-data

ccos() { docker run --rm -i --init --network none -v ccos-data:/data \
  -v "$PWD/handbook:/import:ro" ccos-enterprise "$@"; }
ccos init --org acme --tenant support --actor assistant
ccos documents import /import --verify --reason "Approved handbook"
ccos doctor
```

The image runs as user 10001 and keeps the home in `/data/home`. A bind mount used
instead of the volume must belong to that user. Files under `/import` must be
readable by it.

`client-config` prints paths that only exist inside the container. Configure the
client by hand instead:

```json
{ "mcpServers": { "ccos-support": {
  "command": "docker",
  "args": ["run", "--rm", "-i", "--init", "--network", "none",
           "-v", "ccos-data:/data", "ccos-enterprise", "serve"]
} } }
```

Write backups to a separate mount that belongs to user 10001, for example
`-v /srv/ccos-backup:/backup` with `backup --to /backup`.

## Security

- **Access to the home is full authority.** Whoever can read it can sign tokens and
  read every document; whoever can write to it can verify and purge. The home is
  created with mode 0700. Give it a dedicated account where several people share
  the host.
- **CCOS does not encrypt this home.** Use an encrypted disk or volume. The Vault
  envelope and the
  [production data-at-rest profile](DATA_AT_REST_PRODUCTION.md) exist in the server
  but are not provisioned by this command.
- The text of verified documents reaches the model as data. Verification is a human
  decision, not an automatic filter against hostile instructions in a document.
- The operator journal is a plain file written by the operator's own account. It is
  a record, not tamper-proof evidence.

See the [security model](ENTERPRISE_SECURITY_MODEL.md) and the open findings of the
[security audit](SECURITY_AUDIT_2026-09-06.md).

## Limits

| Limit | Value |
|---|---|
| Stored document text per home | 16 MiB |
| Passages per home, purged ones included | 131,072 |
| Clients connected to one home | 1 |
| Tenants and principals per home | 1 |
| Calls over the life of a home | `--token-budget`, 1,000,000,000 by default; fixed at `init` |

The store writes a complete new generation for each import batch, verification and
proposed note. Superseded generations are only removed by a purge, so watch the
disk size reported by `doctor`.

There is no supported network service yet. The
[HTTP gateway](HTTP_GATEWAY.md) is an optional, minimal read-only build without TLS.

## Troubleshooting

| Message | Cause and action |
|---|---|
| `already in use` | A client or another command owns the home. Close it. |
| `… is missing; install both programs` | Install the two programs in the same directory. |
| `readable by other users` | The key was exposed: `chmod 600` it, then `rotate-key`. |
| `outcome is unknown and automatic replay is unsafe` | The machine or the server was stopped in the middle of a call. The server refuses to guess whether the call took effect. Restore the latest backup into a new directory, and keep the old one for analysis. |
| The client shows no tool | Run `doctor`, then read the client's log of the server's standard error. |

## Building an archive

`scripts/package-release.sh` builds the archive, its checksum, `BUILD-INFO.txt` and
the third-party licence texts into `dist/`. `scripts/smoke-installed.sh` runs the
whole operator path against an installed copy. Neither publishes anything:
publication requires the explicit approval of the project owner.
