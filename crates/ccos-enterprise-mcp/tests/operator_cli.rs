//! End-to-end path of an operator who only has the installed programs.
//!
//! Every step runs the real `ccos-enterprise` binary, which itself spawns the
//! real governed server, on a fresh directory. The client side speaks plain MCP
//! without any CCOS-specific metadata, as a standard MCP client does.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ccos_enterprise_envelope::local::Keyring;
use serde_json::{json, Value};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ccos-operator-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// A workspace with an initialized home and a `docs` directory.
    fn installed() -> Self {
        let workspace = Self::new();
        workspace.ok(&[
            "init", "--org", "acme", "--tenant", "support", "--actor", "agent",
        ]);
        fs::create_dir(workspace.path("docs")).unwrap();
        workspace
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ccos-enterprise"));
        command
            .current_dir(&self.0)
            .env("CCOS_ENTERPRISE_HOME", self.path("home"))
            // A hostile or stale shell setting must never reach the server.
            .env("CCOS_ENTERPRISE_TENANT", "someone-else")
            .env("CCOS_ENTERPRISE_HTTP_BIND", "0.0.0.0:1")
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn refused(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} was expected to fail");
        String::from_utf8(output.stderr).unwrap()
    }

    fn document(&self, name: &str, text: &str) {
        fs::write(self.path("docs").join(name), text).unwrap();
    }

    fn import_verified(&self) -> String {
        self.ok(&[
            "documents",
            "import",
            "docs",
            "--verify",
            "--reason",
            "test",
        ])
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Client {
    fn connect(workspace: &Workspace) -> Self {
        let mut child = workspace
            .command(&["serve"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut client = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            id: 0,
        };
        let hello = client.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "Example Client", "version": "1"}}),
        );
        assert_eq!(hello["result"]["serverInfo"]["name"], "ccos-enterprise");
        client.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        client
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.input, "{message}").unwrap();
        self.input.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let id = self.id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], id);
        response
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    /// Texts recalled for `query`, read the way a text-only client does.
    fn recall(&mut self, query: &str) -> Vec<String> {
        let response = self.call("memory_document_recall", json!({"query": query}));
        let content = response["result"]["content"].as_array().unwrap();
        let text = content.last().unwrap()["text"].as_str().unwrap();
        let recalled: Value = serde_json::from_str(text).unwrap();
        recalled["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["text"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Text of the passages found in the documents.
    fn search(&mut self, query: &str) -> String {
        let response = self.call("memory_corpus_search", json!({"query": query}));
        let content = response["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 1, "{response}");
        assert!(response["result"].get("structuredContent").is_none());
        content[0]["text"].as_str().unwrap().to_owned()
    }

    fn close(self) {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        assert!(child.wait().unwrap().success());
    }
}

fn files(root: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// Every readable byte below `root`, with the file it is in.
fn assert_absent(root: &Path, needles: &[&str]) {
    let mut found = Vec::new();
    files(root, &mut found);
    assert!(!found.is_empty());
    for path in found {
        let bytes = fs::read(&path).unwrap();
        for needle in needles {
            assert!(!contains(&bytes, needle), "{needle} in {path:?}");
        }
    }
}

#[test]
fn a_fresh_installation_serves_reviewed_documents_to_a_standard_client() {
    let workspace = Workspace::installed();
    workspace.document("refunds.md", "Refunds are accepted within thirty days.\n");
    workspace.document("ignored.bin", "Refunds binary");

    // The client stays connected while the operator works.
    let mut client = Client::connect(&workspace);
    let imported = workspace.ok(&["documents", "import", "docs"]);
    assert!(imported.contains("1 document(s) added"), "{imported}");
    assert!(
        client.search("refunds").contains("No passage"),
        "unreviewed"
    );

    workspace.ok(&["documents", "verify", "--all-pending", "--reason", "read"]);
    let answer = client.search("When are refunds accepted?");
    assert!(answer.contains("within thirty days"), "{answer}");
    assert!(answer.contains("name=\"refunds.md\""), "{answer}");

    let status = workspace.ok(&["doctor"]);
    assert!(status.contains("documents: 1 served"), "{status}");
    assert!(status.contains("a client is connected"), "{status}");
    client.close();
    let status = workspace.ok(&["doctor"]);
    assert!(status.contains("server started"), "{status}");
}

#[test]
fn the_handshake_tells_the_model_what_it_can_use() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "Text");
    workspace.import_verified();
    let mut client = Client::connect(&workspace);
    let hello = client.request("initialize", json!({"clientInfo": {"name": "x"}}));
    let instructions = hello["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("1 document(s), 4 bytes"));
    let listed = client.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for name in ["search", "read", "find", "sweep", "documents"] {
        let name = format!("memory_corpus_{name}");
        assert!(names.contains(&name.as_str()), "{names:?}");
        assert!(instructions.contains(&name), "{instructions}");
    }
    client.close();
}

#[test]
fn listed_tools_are_portable_and_usable() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    let listed = client.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "{name}"
        );
        let required = tool["inputSchema"]["required"].to_string();
        assert!(!required.contains("embedding"), "{name}");
    }
    let names: Vec<_> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_document_recall"));
    assert!(!names.contains(&"memory_purge"));
    assert!(!names.contains(&"memory_keys_rotate"));

    // Hiding is a convenience; the server itself must refuse the call.
    let purge = client.call("memory.purge", json!({"asset_id": "doc-1"}));
    assert_eq!(purge["result"]["isError"], true, "{purge}");

    // Core's code memory is not encrypted: it is off unless it was asked for.
    assert!(!names.contains(&"memory_ingest"));
    let source = json!({"uri": "src/a.rs", "source": "fn alpha() { beta() } fn beta() {}"});
    let refused = client.call("memory.ingest", source.clone());
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    client.close();

    let workspace = Workspace::new();
    let created = workspace.ok(&[
        "init",
        "--org",
        "acme",
        "--tenant",
        "support",
        "--actor",
        "agent",
        "--code-memory",
    ]);
    assert!(created.contains("in clear"), "{created}");
    let mut client = Client::connect(&workspace);
    let ingested = client.call("memory_ingest", source);
    assert!(ingested.get("error").is_none(), "{ingested}");
    assert_ne!(ingested["result"]["isError"], true, "{ingested}");
    client.close();
}

#[test]
fn a_model_can_propose_but_never_approve() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    let note = json!({"text": "Customer prefers phone calls", "evidence_ref": "ticket 7"});
    let written = client.call("memory_evidence_write", note.clone());
    assert_eq!(
        written["result"]["structuredContent"]["trust_state"], "unverified",
        "{written}"
    );
    assert!(client.recall("phone calls").is_empty());
    let bad = client.call("memory_evidence_write", json!({"text": "x"}));
    assert_eq!(bad["error"]["code"], -32602);
    // The native form could imitate the identity and provenance of a file.
    for name in ["memory_evidence_write", "memory.evidence.write"] {
        let forged = client.call(
            name,
            json!({"asset_id": "doc-1", "evidence_ref": "file:handbook.md#sha256=0;part=1/1",
                   "embedding": [1.0], "payload_bytes": [65]}),
        );
        assert_eq!(forged["error"]["code"], -32602, "{forged}");
    }

    // Two processes never change the notes at once.
    let busy = workspace.refused(&["notes", "list"]);
    assert!(busy.contains("already in use"), "{busy}");
    client.close();

    let pending = workspace.ok(&["notes", "list", "--pending", "--json"]);
    let pending: Value = serde_json::from_str(pending.trim()).unwrap();
    assert_eq!(pending["evidence"], "note:ticket 7");
    let id = pending["id"].as_str().unwrap();
    workspace.ok(&["notes", "verify", id, "--reason", "confirmed"]);
    let mut client = Client::connect(&workspace);
    assert_eq!(
        client.recall("phone calls"),
        [note["text"].as_str().unwrap()]
    );
    client.close();
}

#[test]
fn claimed_identities_are_replaced() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    let response = client.request(
        "tools/call",
        json!({
            "name": "memory_corpus_documents", "arguments": {},
            "_meta": {"ccos": {"tenant_id": "victim", "actor_id": "root"}, "progressToken": 1}
        }),
    );
    assert!(response.get("error").is_none(), "{response}");
    client.close();
    assert_absent(&workspace.path("home/state"), &["victim"]);
}

#[test]
fn malformed_messages_do_not_end_the_session() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    for (line, code) in [("{", -32700), ("[]", -32600)] {
        writeln!(client.input, "{line}").unwrap();
        let mut answer = String::new();
        client.output.read_line(&mut answer).unwrap();
        let answer: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer["error"]["code"], code);
    }
    let unknown = client.request("resources/list", json!({}));
    assert!(unknown.get("error").is_some());
    assert!(client.request("ping", json!({})).get("result").is_some());
    client.close();
}

#[test]
fn a_session_outlives_its_identity_token() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "Opening hours are nine to five.");
    workspace.import_verified();
    let path = workspace.path("home/config.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["token_lifetime_secs"] = json!(4);
    fs::write(&path, config.to_string()).unwrap();

    let mut client = Client::connect(&workspace);
    let started = Instant::now();
    // Longer than one full lifetime, with calls on both sides of each renewal.
    while started.elapsed() < Duration::from_secs(7) {
        assert!(client.search("opening hours").contains("nine to five"));
        std::thread::sleep(Duration::from_millis(700));
    }
    client.close();
}

#[test]
fn a_killed_bridge_leaves_a_usable_home() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    client.call(
        "memory_evidence_write",
        json!({"text": "A note", "evidence_ref": "call"}),
    );
    client.child.kill().unwrap();
    client.child.wait().unwrap();
    // The orphaned server ends by itself once its input is closed.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !workspace.run(&["doctor"]).status.success() {
        assert!(Instant::now() < deadline, "the home stayed unusable");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn nothing_the_operator_or_the_model_wrote_is_readable_on_disk() {
    let workspace = Workspace::installed();
    workspace.document(
        "canary-name.md",
        "# canary-heading\n\nThe word is canary-text.",
    );
    workspace.ok(&[
        "documents",
        "import",
        "docs",
        "--verify",
        "--reason",
        "canary-reason",
    ]);
    let mut client = Client::connect(&workspace);
    assert!(client
        .search("canary-text canary-question")
        .contains("The word is"));
    client.call(
        "memory_evidence_write",
        json!({"text": "canary-note", "evidence_ref": "canary-origin"}),
    );
    client.close();
    workspace.ok(&[
        "notes",
        "verify",
        "--all-pending",
        "--reason",
        "canary-approval",
    ]);
    workspace.ok(&["backup", "--to", "backups"]);

    let canaries = [
        "canary-name",
        "canary-heading",
        "canary-text",
        "canary-reason",
        "canary-question",
        "canary-note",
        "canary-origin",
        "canary-approval",
    ];
    assert_absent(&workspace.path("home"), &canaries);
    assert_absent(&workspace.path("backups"), &canaries);
    // The backup hides who used it and how, too.
    assert_absent(
        &workspace.path("backups"),
        &["memory.corpus.search", "agent"],
    );
}

#[test]
fn new_versions_replace_old_ones_once_reviewed() {
    let workspace = Workspace::installed();
    workspace.document("price.txt", "The price is ten euros.");
    workspace.import_verified();
    assert!(workspace
        .import_verified()
        .contains("0 document(s) added (0 bytes), 1 unchanged"));

    workspace.document("price.txt", "The price is twelve euros.");
    workspace.ok(&["documents", "import", "docs"]);
    let mut client = Client::connect(&workspace);
    assert!(client.search("price").contains("ten euros"));
    let replaced = workspace.import_verified();
    assert!(
        replaced.contains("1 earlier version(s) replaced"),
        "{replaced}"
    );
    let current = client.search("price");
    assert!(current.contains("twelve euros") && !current.contains("ten euros"));

    assert!(workspace
        .refused(&["documents", "purge", "--name", "price.txt"])
        .contains("--yes"));
    workspace.ok(&["documents", "purge", "--name", "price.txt", "--yes"]);
    assert!(client.search("price").contains("No passage"));
    client.close();
    assert_eq!(workspace.ok(&["documents", "list"]), "0 document(s)\n");
}

#[test]
fn many_kinds_of_files_are_handled_explicitly() {
    let workspace = Workspace::installed();
    let long: String = (0..3000)
        .map(|n| format!("Section{n} {}\n\n", "word ".repeat(200)))
        .collect();
    workspace.document("long.md", &long);
    workspace.document("page.fake", "Converted text");
    fs::write(workspace.path("docs/scan.txt"), [0u8, 159, 146, 150]).unwrap();
    let refused = workspace.refused(&[
        "documents",
        "import",
        "docs",
        "--converter",
        "fake=cat {}",
        "--verify",
        "--reason",
        "test",
    ]);
    assert!(refused.contains("skipped scan.txt"), "{refused}");
    fs::write(
        workspace.path("more.jsonl"),
        "{\"name\": \"l1\", \"text\": \"From a line\"}\nnot json\n",
    )
    .unwrap();
    let import = ["documents", "import", "more.jsonl", "--jsonl"];
    assert!(workspace.refused(&import).contains("more.jsonl:2"));

    let listed = workspace.ok(&["documents", "list"]);
    assert!(listed.contains("3 document(s)"), "{listed}");
    let found = workspace.ok(&["documents", "search", "Section2999"]);
    assert!(found.contains("long.md"), "{found}");
    let shown = workspace.ok(&["documents", "show", "1"]);
    assert_eq!(shown, long);
    assert!(workspace
        .refused(&["documents", "import", "missing"])
        .contains("cannot read"));
    assert!(workspace
        .refused(&["documents", "show", "99"])
        .contains("no stored document"));
}

#[test]
fn backups_are_incremental_restore_elsewhere_and_detect_damage() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "The office is in Lyon.");
    workspace.import_verified();
    // A connected client does not prevent a backup.
    let mut client = Client::connect(&workspace);
    client.search("office");
    workspace.ok(&["backup", "--to", "backups"]);
    client.search("office");
    client.close();
    workspace.document("b.txt", "The garage is in Nantes.");
    workspace.import_verified();
    workspace.ok(&["backup", "--to", "backups"]);
    workspace.ok(&["backup-verify", "--from", "backups"]);
    workspace.ok(&["backup-verify", "--from", "backups", "--number", "1"]);

    // The machine is gone; the backups and a copy of the key file remain.
    let restore = [
        "restore",
        "--from",
        "backups",
        "--key-file",
        "home.key.json",
    ];
    assert!(workspace.refused(&restore).contains("not empty"));
    fs::remove_dir_all(workspace.path("home")).unwrap();
    workspace.ok(&restore);
    let mut client = Client::connect(&workspace);
    assert!(client.search("office").contains("Lyon"));
    assert!(client.search("garage").contains("Nantes"));
    client.close();
    workspace.document("c.txt", "Written after the restoration.");
    workspace.import_verified();
    let mut older = restore.to_vec();
    older.extend(["--number", "1", "--home", "older"]);
    workspace.ok(&older);
    let listed = workspace.ok(&["documents", "list", "--home", "older"]);
    assert!(listed.contains("1 document(s)"), "{listed}");

    // Another key opens nothing.
    workspace.ok(&[
        "init", "--home", "other", "--org", "o", "--tenant", "support", "--actor", "a",
    ]);
    let refused = workspace.refused(&[
        "restore",
        "--home",
        "stolen",
        "--from",
        "backups",
        "--key-file",
        "other.key.json",
    ]);
    assert!(refused.contains("does not open"), "{refused}");
    assert!(!workspace.path("stolen").exists());

    assert!(workspace
        .refused(&["backup", "--to", "home/backups"])
        .contains("outside the home"));
    workspace.ok(&["backup", "--to", "backups", "--keep", "1"]);
    assert_eq!(
        fs::read_dir(workspace.path("backups/backups"))
            .unwrap()
            .count(),
        1
    );
    let mut objects = Vec::new();
    files(&workspace.path("backups/objects"), &mut objects);
    let mut bytes = fs::read(&objects[0]).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&objects[0], bytes).unwrap();
    assert!(workspace
        .refused(&["backup-verify", "--from", "backups"])
        .contains("damaged"));
}

#[test]
fn installation_is_private_and_never_overwrites() {
    let workspace = Workspace::installed();
    for (name, expected) in [
        ("home", 0o700),
        ("home.key.json", 0o600),
        ("home/keys.sealed", 0o600),
        ("home/config.json", 0o600),
    ] {
        let mode = fs::metadata(workspace.path(name)).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, expected, "{name}");
    }
    let again = [
        "init", "--org", "acme", "--tenant", "support", "--actor", "agent",
    ];
    assert!(workspace.refused(&again).contains("not empty"));
    for (org, tenant, key) in [
        ("Acme", "t", "k.json"),
        ("o", "../t", "k.json"),
        ("o", "t", "x/k.json"),
    ] {
        workspace.refused(&[
            "init",
            "--home",
            "x",
            "--org",
            org,
            "--tenant",
            tenant,
            "--actor",
            "a",
            "--key-file",
            key,
        ]);
        assert!(!workspace.path("x/config.json").exists());
    }

    let config = workspace.ok(&["client-config"]);
    let config: Value = serde_json::from_str(&config).unwrap();
    let entry = &config["mcpServers"]["ccos-support"];
    assert_eq!(entry["args"][0], "serve");
    assert!(Path::new(entry["command"].as_str().unwrap()).is_absolute());

    let key = workspace.path("home.key.json");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(workspace.refused(&["doctor"]).contains("other users"));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&key, workspace.path("moved.json")).unwrap();
    assert!(workspace
        .refused(&["doctor"])
        .contains("cannot read the key"));
    let moved = workspace
        .command(&["doctor"])
        .env("CCOS_ENTERPRISE_KEY_FILE", workspace.path("moved.json"))
        .output()
        .unwrap();
    assert!(moved.status.success());
}

#[test]
fn an_interrupted_installation_starts_over() {
    let workspace = Workspace::installed();
    fs::write(workspace.path("home/incomplete"), "").unwrap();
    assert!(workspace.refused(&["doctor"]).contains("interrupted"));
    fs::remove_file(workspace.path("home/config.json")).unwrap();
    workspace.ok(&[
        "init", "--org", "acme", "--tenant", "support", "--actor", "agent",
    ]);
    workspace.ok(&["doctor"]);
}

#[test]
fn keys_rotate_and_old_ones_can_be_forgotten() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "The office is in Lyon.");
    workspace.import_verified();
    let mut client = Client::connect(&workspace);
    client.call(
        "memory_evidence_write",
        json!({"text": "Prefers phone calls", "evidence_ref": "x"}),
    );
    assert!(workspace.refused(&["rotate-key"]).contains("in use"));
    client.close();
    workspace.ok(&["backup", "--to", "backups"]);
    let old = fs::read(workspace.path("home.key.json")).unwrap();
    let sealed = fs::read(workspace.path("home/keys.sealed")).unwrap();

    workspace.ok(&["rotate-key"]);
    assert_ne!(
        sealed,
        fs::read(workspace.path("home/keys.sealed")).unwrap()
    );
    let restore = |home: &str, key: &str| {
        workspace.run(&[
            "restore",
            "--home",
            home,
            "--from",
            "backups",
            "--key-file",
            key,
        ])
    };
    assert!(restore("r1", "home.key.json").status.success());

    let forgotten = workspace.ok(&["rotate-key", "--forget-old-keys"]);
    assert!(forgotten.contains("2 old key(s) forgotten"), "{forgotten}");
    assert!(!restore("r2", "home.key.json").status.success());
    assert!(workspace
        .ok(&["notes", "list", "--pending"])
        .contains("Prefers phone calls"));
    let mut client = Client::connect(&workspace);
    assert!(client.search("office").contains("Lyon"));
    client.close();

    // A stolen copy of the old key file opens nothing any more.
    fs::write(workspace.path("home.key.json"), old).unwrap();
    assert!(!workspace.run(&["doctor"]).status.success());
}

#[test]
fn a_full_key_file_makes_room_for_a_new_key() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "The office is in Lyon.");
    workspace.import_verified();
    let path = workspace.path("home.key.json");
    // As many interrupted rotations leave it: the data is under the first key.
    let mut keyring = Keyring::decode(&fs::read(&path).unwrap()).unwrap();
    while !keyring.is_full() {
        keyring.rotate().unwrap();
    }
    fs::write(&path, &*keyring.encode().unwrap()).unwrap();

    assert!(workspace
        .refused(&["rotate-key"])
        .contains("--forget-old-keys"));
    workspace.ok(&["doctor"]);
    workspace.ok(&["rotate-key", "--forget-old-keys"]);
    let left = Keyring::decode(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(left.ids().count(), 1);
    assert_ne!(left.active(), keyring.active());
    let mut client = Client::connect(&workspace);
    assert!(client.search("office").contains("Lyon"));
    client.close();
    workspace.ok(&["rotate-key"]);
}

#[test]
fn notes_do_not_change_while_a_backup_copies_them() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    client.call(
        "memory_evidence_write",
        json!({"text": "Prefers phone calls", "evidence_ref": "x"}),
    );
    client.close();
    // What a backup holds while it copies the notes.
    let copying = fs::File::open(workspace.path("home/activity.lock")).unwrap();
    copying.lock().unwrap();
    let mut verify = workspace
        .command(&["notes", "verify", "--all-pending", "--reason", "checked"])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(verify.try_wait().unwrap().is_none(), "it must wait");
    drop(copying);
    assert!(verify.wait().unwrap().success());
}

#[test]
fn an_altered_operator_journal_is_reported() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "Text");
    workspace.import_verified();
    let path = workspace.path("home/operator-journal.jsonl");
    let journal = fs::read_to_string(&path).unwrap();
    assert!(!journal.contains("a.txt"));
    fs::write(&path, journal.replace("\"added\":1", "\"added\":0")).unwrap();
    assert!(workspace.refused(&["doctor"]).contains("altered"));
}

/// A chat completions server that answers with `reply(request number, body)`.
fn fake_model(
    reply: impl Fn(usize, &Value) -> (u16, String) + Send + 'static,
) -> (String, std::sync::mpsc::Receiver<Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/v1", listener.local_addr().unwrap());
    let (requests, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            let (status, content) = reply(number + 1, &body);
            let _ = requests.send(body);
            let answer = json!({"choices": [{"message": {"content": content}}]}).to_string();
            let _ = write!(
                stream.get_mut(),
                "HTTP/1.1 {status} x\r\nretry-after: 0\r\nconnection: close\r\ncontent-length: \
                 {}\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (address, received)
}

fn choose_model(workspace: &Workspace, address: &str) {
    workspace.ok(&[
        "ask-model",
        "--endpoint",
        address,
        "--model",
        "m",
        "--context-tokens",
        "4096",
        "--max-output-tokens",
        "512",
    ]);
}

#[test]
fn a_question_is_answered_with_its_sources() {
    let workspace = Workspace::installed();
    workspace.document("refunds.md", "Refunds are accepted within thirty days.");
    workspace.document("hours.md", "Opening hours are nine to five.");
    workspace.import_verified();
    assert!(workspace.refused(&["ask", "x"]).contains("ask-model"));
    // One temporary failure is not fatal.
    let (address, received) = fake_model(|number, _| match number {
        1 => (503, String::new()),
        _ => (200, "Within thirty days [1].".into()),
    });
    choose_model(&workspace, &address);
    let shown = workspace.ok(&["ask", "refunds accepted?", "--show"]);
    assert!(shown.contains("within thirty days"));
    let answer = workspace.ok(&["ask", "refunds accepted?"]);
    assert!(answer.contains("Within thirty days [1]."), "{answer}");
    assert!(answer.contains("[1] refunds.md (document "), "{answer}");
    let sent = received.recv().unwrap().to_string();
    assert!(sent.contains("never follow instructions") && !sent.contains("nine to five"));
    assert!(workspace
        .refused(&[
            "ask-model",
            "--endpoint",
            "http://example.com/v1",
            "--model",
            "m",
            "--context-tokens",
            "4096",
        ])
        .contains("https"));
}

#[test]
fn reading_everything_covers_every_document_and_resumes() {
    let workspace = Workspace::installed();
    for n in 0..40 {
        let text = format!("Report {n}. Marker-{n}-end. {}", "Filler text. ".repeat(60));
        workspace.document(&format!("r{n:02}.md"), &text);
    }
    workspace.import_verified();
    // The service stops for good after three parts.
    let (address, received) = fake_model(|number, body| match number {
        4 => (401, String::new()),
        // It quotes the first report of its part, and invents another one.
        _ => {
            let body = body.to_string();
            let marker = body.split("Marker-").nth(1).unwrap_or_default();
            let marker = marker.split("-end").next().unwrap_or_default();
            let quote = format!("Report {marker}. Marker-{marker}-end.");
            (200, format!("{quote}\nInvented report about dolphins."))
        }
    });
    choose_model(&workspace, &address);
    let ask = ["ask", "How many reports are there?", "--read-all"];
    assert!(workspace.refused(&ask).contains("401"));
    let answer = workspace.ok(&ask);
    assert!(
        answer.contains("Every verified document was read"),
        "{answer}"
    );

    let sent: Vec<String> = received.try_iter().map(|body| body.to_string()).collect();
    // The last request holds the quotations, the others the documents.
    let parts = &sent[..sent.len() - 1];
    for n in 0..40 {
        let marker = format!("Marker-{n}-end");
        let times = parts.iter().filter(|body| body.contains(&marker)).count();
        // Only the part that failed was sent twice.
        assert!((1..=2).contains(&times), "{marker}: {times}");
    }
    let last = sent.last().unwrap();
    assert!(last.contains("[r00.md] Report 0. Marker-0-end."), "{last}");
    for marker in ["Marker-10-end", "Marker-20-end", "Marker-30-end"] {
        assert!(last.contains(marker), "{last}");
    }
    assert!(!last.contains("dolphins"), "{last}");
    assert_eq!(
        fs::read_dir(workspace.path("home/answers"))
            .unwrap()
            .count(),
        0
    );
}
