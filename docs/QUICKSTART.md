# Quickstart

From a downloaded archive to an assistant that answers from your reviewed
documents, on one Linux machine. Operations, backup, containers and limits are in
[DEPLOYMENT.md](DEPLOYMENT.md).

CCOS Enterprise is free for noncommercial use. Commercial use needs a separate
licence: see `LICENSING.md`.

## 1. Install the programs

From an archive:

```bash
sha256sum -c ccos-enterprise-*.tar.gz.sha256
tar -xzf ccos-enterprise-*.tar.gz
sudo install -m 0755 ccos-enterprise-*/bin/* /usr/local/bin/
```

Or from source, with Rust 1.89.0:

```bash
cargo build --release --locked -p ccos-enterprise-mcp \
  --bin ccos-enterprise --bin ccos-enterprise-mcp-server
sudo install -m 0755 target/release/ccos-enterprise \
  target/release/ccos-enterprise-mcp-server /usr/local/bin/
```

Both programs must stay in the same directory.

## 2. Create a deployment

```bash
export CCOS_ENTERPRISE_HOME="$HOME/ccos-support"
ccos-enterprise init --org acme --tenant support --actor assistant
ccos-enterprise doctor
```

The three names use lowercase letters, digits, `-` and `_`. They are recorded in
every audit entry and cannot be changed later.

`init` also writes a **key file** beside the deployment, here
`$HOME/ccos-support.key.json`. Documents, notes and backups are encrypted with it.
Copy it now to a safe place, away from the backups: without it nothing can be
read again, by anyone.

## 3. Add documents

```bash
ccos-enterprise documents import ./handbook
ccos-enterprise documents list --pending
ccos-enterprise documents verify --all-pending --reason "Reviewed by the support lead"
```

Text files are read (`.txt`, `.md`, `.markdown`, `.rst`, `.adoc`, `.csv` inside
directories; `--ext` changes the list). For other formats, name a program that
prints their text: `--converter 'pdf=pdftotext {} -'`.

An imported document is **not** used until you verify it. If the files are already
approved, do both at once:

```bash
ccos-enterprise documents import ./handbook --verify --reason "Approved handbook v3"
```

An interrupted import resumes when you run it again.

## 4. Connect a model

**An assistant that supports MCP** (it searches, reads and counts by itself):

```bash
ccos-enterprise client-config
```

Copy the printed `mcpServers` entry into the configuration file of your MCP client
and restart it. The client starts and stops the server by itself. Then ask it, for
example: "Search the documents for the refund period."

**Any model with an OpenAI-compatible interface**, local or remote:

```bash
ccos-enterprise ask-model --endpoint http://127.0.0.1:8080/v1 --model my-model \
  --context-tokens 32768
ccos-enterprise ask "What is the refund period?"
ccos-enterprise ask --read-all "List every exception to the refund period."
```

`ask` sends the closest passages and cites them. `--read-all` makes the model read
every document in turn, however many there are.

## 5. Back up

```bash
ccos-enterprise backup --to /mnt/backup/ccos
```

It can run while a client is connected. Run it again whenever you like: only what
changed is added.
