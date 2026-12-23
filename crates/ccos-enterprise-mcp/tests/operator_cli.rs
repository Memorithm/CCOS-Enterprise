//! End-to-end path of an operator who only has the installed programs.
//!
//! Every step runs the real `ccos-enterprise` binary, which itself spawns the
//! real governed server, on a fresh directory. The client side speaks plain MCP
//! without any CCOS-specific metadata, as a standard MCP client does.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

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

#[test]
fn a_fresh_installation_serves_reviewed_documents_to_a_standard_client() {
    let workspace = Workspace::installed();
    workspace.document("refunds.md", "Refunds are accepted within thirty days.\n");
    workspace.document("ignored.bin", "Refunds binary");

    let imported = workspace.ok(&["documents", "import", "docs"]);
    assert!(imported.contains("1 new passage(s)"), "{imported}");
    let mut client = Client::connect(&workspace);
    assert!(client.recall("refunds").is_empty(), "unreviewed content");
    client.close();

    workspace.ok(&["documents", "verify", "--all-pending", "--reason", "read"]);
    let mut client = Client::connect(&workspace);
    assert_eq!(
        client.recall("refunds"),
        ["Refunds are accepted within thirty days.\n"]
    );
    client.close();
    assert!(workspace.ok(&["doctor"]).contains("1 verified"));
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

    let source = json!({"uri": "src/a.rs", "source": "fn alpha() { beta() } fn beta() {}"});
    let ingested = client.call("memory_ingest", source);
    assert!(ingested.get("error").is_none(), "{ingested}");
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

    // Offline commands cannot run behind the back of a connected client.
    let busy = workspace.refused(&["documents", "list"]);
    assert!(busy.contains("already in use"), "{busy}");
    client.close();

    let pending = workspace.ok(&["documents", "list", "--pending", "--json"]);
    let pending: Value = serde_json::from_str(pending.trim()).unwrap();
    assert_eq!(pending["evidence"], "note:ticket 7");
    let id = pending["id"].as_str().unwrap();
    workspace.ok(&["documents", "verify", id, "--reason", "confirmed"]);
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
            "name": "memory_stats", "arguments": {},
            "_meta": {"ccos": {"tenant_id": "victim", "actor_id": "root"}, "progressToken": 1}
        }),
    );
    assert!(response.get("error").is_none(), "{response}");
    client.close();
    let mut found = Vec::new();
    files(&workspace.path("home/state"), &mut found);
    assert!(!found.is_empty());
    for path in found {
        assert!(!contains(&fs::read(&path).unwrap(), "victim"), "{path:?}");
    }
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
        assert_eq!(client.recall("opening hours").len(), 1);
        std::thread::sleep(Duration::from_millis(700));
    }
    client.close();
}

#[test]
fn a_killed_bridge_leaves_a_usable_home() {
    let workspace = Workspace::installed();
    let mut client = Client::connect(&workspace);
    client.call(
        "memory_ingest",
        json!({"uri": "a.rs", "source": "fn a() {}"}),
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
fn new_versions_replace_old_ones_only_on_request() {
    let workspace = Workspace::installed();
    workspace.document("price.txt", "The price is ten euros.");
    workspace.import_verified();
    assert!(workspace.import_verified().contains("0 new passage(s)"));

    workspace.document("price.txt", "The price is twelve euros.");
    assert!(workspace
        .import_verified()
        .contains("Warning: 1 passage(s)"));
    let replaced = workspace.ok(&[
        "documents",
        "import",
        "docs",
        "--verify",
        "--reason",
        "new price",
        "--replace",
    ]);
    assert!(replaced.contains("1 passage(s) purged"), "{replaced}");
    assert!(workspace
        .refused(&["documents", "import", "docs", "--replace"])
        .contains("requires --verify"));
    let mut client = Client::connect(&workspace);
    assert_eq!(client.recall("price"), ["The price is twelve euros."]);
    client.close();

    let mut stored = Vec::new();
    files(&workspace.path("home/provider"), &mut stored);
    for path in stored {
        assert!(!contains(&fs::read(&path).unwrap(), "ten euros"));
    }
    workspace.document("price.txt", "The price is ten euros.");
    let reused = workspace.refused(&["documents", "import", "docs"]);
    assert!(reused.contains("was purged"), "{reused}");
}

#[test]
fn long_and_unsuitable_files_are_handled_explicitly() {
    let workspace = Workspace::installed();
    // More passages than one atomic batch may hold.
    let long: String = (0..300)
        .map(|n| format!("Section{n} {}\n\n", "word ".repeat(790)))
        .collect();
    workspace.document("long.md", &long);
    let imported = workspace.import_verified();
    assert!(imported.contains("300 passage(s) verified"), "{imported}");
    let mut client = Client::connect(&workspace);
    assert!(client.recall("Section299")[0].starts_with("Section299 "));
    client.close();

    fs::write(workspace.path("scan.pdf"), [0xff, 0xfe, 0x00]).unwrap();
    let refused = workspace.refused(&["documents", "import", "scan.pdf"]);
    assert!(refused.contains("not UTF-8 text"), "{refused}");
    assert!(workspace
        .refused(&["documents", "import", "missing"])
        .contains("cannot read"));
}

#[test]
fn backups_restore_elsewhere_and_detect_damage() {
    let workspace = Workspace::installed();
    workspace.document("a.txt", "The office is in Lyon.");
    workspace.import_verified();
    let seed = fs::read_to_string(workspace.path("home/keys/issuer.seed")).unwrap();
    workspace.ok(&["backup", "--to", "backups"]);
    let verify = ["backup-verify", "--from", "backups", "--tenant", "support"];
    workspace.ok(&verify);

    let mut stored = Vec::new();
    files(&workspace.path("backups"), &mut stored);
    for path in &stored {
        assert!(!contains(&fs::read(path).unwrap(), seed.trim()));
    }

    // The original machine is gone; only the backup directory remains.
    fs::remove_dir_all(workspace.path("home")).unwrap();
    workspace.ok(&["restore", "--from", "backups", "--tenant", "support"]);
    let mut client = Client::connect(&workspace);
    assert_eq!(client.recall("office"), ["The office is in Lyon."]);
    client.close();
    let restored_seed = fs::read_to_string(workspace.path("home/keys/issuer.seed")).unwrap();
    assert_ne!(seed, restored_seed);

    let over = workspace.refused(&["restore", "--from", "backups", "--tenant", "support"]);
    assert!(over.contains("not empty"), "{over}");
    assert!(workspace
        .refused(&["backup", "--to", "home/backups"])
        .contains("outside the home"));

    let target = stored
        .iter()
        .find(|path| contains(&fs::read(path).unwrap(), "Lyon") || path.ends_with("index"))
        .unwrap();
    let mut bytes = fs::read(target).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(target, bytes).unwrap();
    workspace.refused(&verify);
    workspace.refused(&[
        "restore", "--home", "other", "--from", "backups", "--tenant", "support",
    ]);
    assert!(!workspace.path("other").exists());
}

#[test]
fn installation_is_private_and_never_overwrites() {
    let workspace = Workspace::installed();
    for (name, expected) in [
        ("home", 0o700),
        ("home/keys/issuer.seed", 0o600),
        ("home/config.json", 0o600),
    ] {
        let mode = fs::metadata(workspace.path(name)).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, expected, "{name}");
    }
    let again = [
        "init", "--org", "acme", "--tenant", "support", "--actor", "agent",
    ];
    assert!(workspace.refused(&again).contains("not empty"));
    for invalid in [
        [
            "init", "--home", "x", "--org", "Acme", "--tenant", "t", "--actor", "a",
        ],
        [
            "init", "--home", "x", "--org", "o", "--tenant", "../t", "--actor", "a",
        ],
    ] {
        workspace.refused(&invalid);
        assert!(!workspace.path("x").exists());
    }

    let config = workspace.ok(&["client-config"]);
    let config: Value = serde_json::from_str(&config).unwrap();
    let entry = &config["mcpServers"]["ccos-support"];
    assert_eq!(entry["args"][0], "serve");
    assert!(Path::new(entry["command"].as_str().unwrap()).is_absolute());

    let seed = workspace.path("home/keys/issuer.seed");
    let before = fs::read(&seed).unwrap();
    workspace.ok(&["rotate-key"]);
    assert_ne!(before, fs::read(&seed).unwrap());
    workspace.ok(&["doctor"]);
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(workspace.refused(&["doctor"]).contains("readable by other"));
}

#[test]
fn imports_are_charged_to_the_durable_budget() {
    let workspace = Workspace::new();
    workspace.ok(&[
        "init",
        "--org",
        "acme",
        "--tenant",
        "support",
        "--actor",
        "agent",
        "--token-budget",
        "2",
    ]);
    fs::create_dir(workspace.path("docs")).unwrap();
    for name in ["a.txt", "b.txt", "c.txt"] {
        workspace.document(name, name);
    }
    let refused = workspace.refused(&["documents", "import", "docs"]);
    assert!(refused.contains("refused"), "{refused}");
    assert_eq!(workspace.ok(&["documents", "list"]), "0 passage(s)\n");
    workspace.ok(&["documents", "import", "docs/a.txt", "docs/b.txt"]);
    workspace.refused(&["documents", "import", "docs/c.txt"]);
}
