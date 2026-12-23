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

## 3. Add documents

```bash
ccos-enterprise documents import ./handbook
ccos-enterprise documents list --pending
ccos-enterprise documents verify --all-pending --reason "Reviewed by the support lead"
```

Only UTF-8 text is read (`.txt`, `.md`, `.markdown`, `.rst`, `.adoc`, `.csv` inside
directories). Convert PDF and office files to text first.

An imported document is **not** recalled until you verify it. If the files are
already approved, do both at once:

```bash
ccos-enterprise documents import ./handbook --verify --reason "Approved handbook v3"
```

## 4. Connect an MCP client

```bash
ccos-enterprise client-config
```

Copy the printed `mcpServers` entry into the configuration file of your MCP client
and restart it. The client starts and stops the server by itself. Then ask it, for
example: "Search the document memory for the refund period."

## 5. Back up

Close the client, then:

```bash
ccos-enterprise backup --to /mnt/backup/ccos
ccos-enterprise backup-verify --from /mnt/backup/ccos --tenant support
```
