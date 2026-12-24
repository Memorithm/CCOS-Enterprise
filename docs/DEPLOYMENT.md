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

| Path in the home | Content | Encrypted |
|---|---|---|
| `config.json` | Identity, budget, place of the key file, options. No secret. | no |
| `keys.sealed` | Key that signs the identity tokens, key of the operator journal. | yes |
| `corpus/` | Documents and their search index. | yes |
| `provider/` | Notes proposed by the model, their provenance and trust state. | yes |
| `answers/` | Partial results of an `ask --read-all` in progress. | yes |
| `state/` | Decisions, audit and execution journals: names of tools and actors, dates, digests. No document text. | no |
| `operator-journal.jsonl` | Imports, verifications, purges, rotations, restores. | no, but any change is detected |

The **key file** is outside the home, by default `HOME.key.json` beside it, or
where `init --key-file` or `CCOS_ENTERPRISE_KEY_FILE` says. Everything encrypted
depends on it.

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

## More text than a model can read

A model reads what fits in its context window, and nothing here changes that
window. What the deployment adds is access to a corpus far larger than it: the
model works on the parts it needs, or on all of them one after the other.

| Tool offered to the MCP client | Use |
|---|---|
| `memory_corpus_search` | the passages closest to a question |
| `memory_corpus_read` | any document, at any offset |
| `memory_corpus_find` | every exact occurrence of a text, and how many there are |
| `memory_corpus_sweep` | everything, in order, page after page |
| `memory_corpus_documents` | the list of documents |

`ask` does the same for a model that has no tools: it fills the window with the
closest passages and prints their sources. `ask --read-all` gives the model every
document in turn and asks it to quote what matters; quotations that are not in the
documents are dropped, and the answer is written from the others. It announces the number
of tokens first, asks for `--yes` before sending them to another machine, and
resumes where it stopped after an interruption. A model can still overlook a
sentence: prefer a capable one, or smaller parts with `--max-input-tokens`.

Measured on 4 CPU cores, with 4,666 Wikipedia documents in English and French,
106 MB, **26.5 million tokens** counted with the Qwen2.5 tokenizer:

| Operation | Result |
|---|---|
| Import | 4.4 s, 165 MB of memory at most |
| Disk | 1.27 bytes per byte of text |
| Search through the server | 18 ms (median), 88 MB of memory |
| Right document in the first 10 results, 10,570 questions in English | 91.1 % (87.2 % in the first 5) |
| Same, 1,913 questions in French | 77.6 % |

The questions come from SQuAD and PIAF; they were not used to tune the search.
The two languages were measured separately, each on its own documents.

## Documents and trust

1. **Import** stores text as *unverified*. Files are read as they come: there is no
   limit on the size of one file, and `--max-corpus-gb` of `init` (100 by default)
   bounds the total. UTF-8, UTF-16 and Windows-1252 text is recognized; other files
   are reported and make the command end with an error. `--jsonl` reads one document
   per line, `{"name": …, "text": …}`.
2. **Verify** is the operator's decision that a document may be used. It needs a
   reason, which is stored with the documents and in the operator journal.
3. The tools and `ask` only ever return verified documents.

Importing a changed file replaces its earlier version once the new one is verified.
These commands work while a client is connected; the client sees the change at its
next call.

```bash
ccos-enterprise documents list --json
ccos-enterprise documents search "refund period"
ccos-enterprise documents purge --name refunds.md --yes
```

A purge erases the document from the files of the home. Backups made before it
still contain it.

**Notes.** A connected model can call `memory_evidence_write` to *propose* a note.
It stays invisible to `memory_document_recall` until an operator runs
`notes verify`. Read it first with `notes show ID`: it is model output, not evidence
of truth. Notes are for conclusions: they are limited to 16 MiB in all.

### Better ranking of notes (optional)

This setting concerns notes only. Ranking is lexical (BM25) by default: a query must share words with a note. To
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

`notes`, `rotate-key` and a second `serve` need the client to be closed; otherwise
they answer "already in use". Everything else can run beside it.

| Task | Command |
|---|---|
| Health check, including a real server start | `ccos-enterprise doctor` |
| Back up | `ccos-enterprise backup --to DIR [--keep N]` |
| Check a backup, without any key | `ccos-enterprise backup-verify --from DIR` |
| Restore into a new directory | `ccos-enterprise restore --home NEW --from DIR --key-file FILE` |
| Replace every key | `ccos-enterprise rotate-key [--forget-old-keys]` |

**Backups** are encrypted with the key of the deployment and incremental: a file
already in the backup directory is not copied again. Each one is read back before
it is announced. `--keep N` removes the oldest. They never contain the key file.
`restore` only writes to a new or empty directory, gives the new home another
signing key, and brings back everything purged after the backup.

**Keys.** `rotate-key` creates a new encryption key, signing key and note key, and
keeps the old encryption key in the key file so that earlier backups stay readable.
With `--forget-old-keys` they no longer are. Copy the key file again after each
rotation. Rotation protects what is written next: whoever copied both the home and
the old key file can still read that copy.

**After a crash or a power cut** there is nothing to do: start again. What a
command or the server confirmed is on disk. A call that was cut is recorded as
interrupted, never replayed. An interrupted import, backup, purge or rotation is
completed by running it again; so is an interrupted `init` or `restore`, which is
not usable before that. `scripts/test-interruptions.py` checks all this by killing
the programs, cutting the power and filling the disk at each of their writes. A
disk that loses data it confirmed is beyond what software can repair: keep backups
on another one.

**Upgrade.** Back up, replace both programs together, then run `doctor`. If it
fails, reinstall the previous programs and restore the backup into a new directory.
The formats are still marked `0.1.0-pre`: no compatibility between pre-releases is
promised. A home created before encryption was added is refused: create a new one
and import the documents again.

**Uninstall.** Remove both programs, the client entry, the home and its backups.

## Container

```bash
docker build -t ccos-enterprise .
docker volume create ccos-data
docker volume create ccos-keys

ccos() { docker run --rm -i --init --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges -v ccos-data:/data -v ccos-keys:/keys \
  -v "$PWD/handbook:/import:ro" ccos-enterprise "$@"; }
ccos init --org acme --tenant support --actor assistant
ccos documents import /import --verify --reason "Approved handbook"
ccos doctor
```

The image runs as user 10001, keeps the home in `/data/home` and the key file in
`/keys/ccos.key.json`, on another volume so that a copy of the data does not carry
its key. Copy that file to a safe place. A bind mount used instead of a volume must
belong to that user. Files under `/import` must be readable by it.

`client-config` prints paths that only exist inside the container. Configure the
client by hand instead:

```json
{ "mcpServers": { "ccos-support": {
  "command": "docker",
  "args": ["run", "--rm", "-i", "--init", "--network", "none", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-v", "ccos-data:/data", "-v", "ccos-keys:/keys", "ccos-enterprise", "serve"]
} } }
```

Write backups to a separate mount that belongs to user 10001, for example
`-v /srv/ccos-backup:/backup` with `backup --to /backup`. `ask` needs a network
that reaches the model instead of `--network none`.

## Security

- **The home and its key file together are full authority.** Whoever can read both
  can read every document and sign tokens. The home alone, a stolen disk image of it
  or a backup do not reveal the documents. Both are created for their owner only
  (modes 0700 and 0600). Keep the key file on another volume, or on a removable or
  managed secret mount, when you can. Give the deployment a dedicated account where
  several people share the host.
- **Not hidden from who can read the home**: names of tools and actors, dates, sizes,
  the number and rhythm of calls, digests of requests, and the names of files given
  to an import that failed. Whoever can write to it can delete it or put an older
  copy back.
- **Encryption** is XChaCha20-Poly1305 with a random key per file, bound to the
  tenant and to the place of the file. Plaintext stays in the memory of a running
  program; encrypt the swap space.
- **Documents reach the model as data**, enclosed in marks that a document cannot
  predict, with a notice not to follow instructions found in them. This lowers the
  risk of hostile instructions; it does not remove it. Verification remains a human
  decision: review documents of uncertain origin.
- **Code memory** of the Core tools is not encrypted and is off by default
  (`init --code-memory`).
- `ask` sends passages to the endpoint you chose, over HTTPS unless it is on this
  machine; `--show` prints them without sending. `--converter` runs the program you
  name with your rights, without a shell.
- The operator journal is chained with a secret key: a changed, removed or reordered
  entry is detected by `doctor`. The loss of the last entries is not, unless you
  compare the last code that `doctor` prints with one you noted.

See the [security model](ENTERPRISE_SECURITY_MODEL.md) and the
[security audit](SECURITY_AUDIT_2026-09-06.md), with the state of each finding.

## Limits

| Limit | Value |
|---|---|
| Documents per home | `--max-corpus-gb`, 100 GB of text by default |
| Notes per home | 16 MiB of text, 131,072 notes, purged ones included |
| Clients connected to one home | 1 |
| Tenants and principals per home | 1 |
| Calls over the life of a home | `--token-budget`, 1,000,000,000 by default; fixed at `init` |

Journals are never trimmed: each call adds about 2 KB on disk and 4 KB to the memory
of the server, and 1,000 calls add about 15 ms to its start. The time of a call
does not grow with them.

There is no supported network service yet. The
[HTTP gateway](HTTP_GATEWAY.md) is an optional, minimal read-only build without TLS.

## Troubleshooting

| Message | Cause and action |
|---|---|
| `already in use` | A client or another command owns the home. Close it. |
| `… is missing; install both programs` | Install the two programs in the same directory. |
| `accessible to other users` | The key was exposed: `chmod 600` it, then `rotate-key --forget-old-keys` and a new backup. |
| `cannot read the key file` | It was moved or its volume is not mounted. Set `CCOS_ENTERPRISE_KEY_FILE`, or put your copy back. |
| `its init or restore was interrupted` | Run the same command again. |
| The client shows no tool | Run `doctor`, then read the client's log of the server's standard error. |

## Building an archive

`scripts/package-release.sh` builds the archive, its checksum, `BUILD-INFO.txt` and
the third-party licence texts into `dist/`. `scripts/smoke-installed.sh` runs the
whole operator path against an installed copy. Neither publishes anything:
publication requires the explicit approval of the project owner.
