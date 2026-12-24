//! Bridge between a standard MCP client and the governed server.
//!
//! The server is spawned unmodified and keeps every admission decision. The
//! bridge only supplies what a standard client cannot:
//!
//! * the signed identity and the `_meta.ccos` host metadata of the configured
//!   principal, with a fresh request identifier per call;
//! * token renewal: the server is restarted *between* two requests before its
//!   token expires, so a session may outlive the twelve-hour token limit;
//! * portable tool names (`memory_recall` for `memory.recall`), because many
//!   clients refuse dots;
//! * results a text-only client can read, by repeating structured content as text;
//! * a text form of `memory.evidence.write`, whose native form needs a vector.
//!
//! Requests are forwarded strictly one at a time, which is also how the server
//! processes them, so no response can be lost across a restart.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use ccos_enterprise_mcp::corpus_tools::is_corpus_tool;
use ccos_enterprise_mcp::{
    GOVERNED_DOCUMENT_RECALL_TOOL, GOVERNED_EVIDENCE_WRITE_TOOL, GOVERNED_KEY_ROTATE_TOOL,
    GOVERNED_PURGE_TOOL,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::home::{hex, now, Home};
use crate::identity::random_hex;
use crate::notes::{embed, MAX_NOTE_BYTES};

const SERVER_BINARY: &str = "ccos-enterprise-mcp-server";
/// Only host kind the server admits for ordinary calls. The audit trail tells
/// this bridge apart by [`HOST_PROFILE`] and by the agent identifier.
const HOST_KIND: &str = "deepseek-harness";
const HOST_PROFILE: &str = "ccos-enterprise-bridge";
const MAX_MESSAGE_BYTES: u64 = 16 * 1024 * 1024;

/// Location of the server binary, installed next to this one.
pub fn server_binary() -> Result<PathBuf, String> {
    let path = std::env::current_exe()
        .map_err(|error| format!("cannot locate this program: {error}"))?
        .with_file_name(SERVER_BINARY);
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{} is missing; install both programs in the same directory",
            path.display()
        ))
    }
}

/// One running server bound to one token.
struct ServerProcess {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    renew_at: u64,
}

impl ServerProcess {
    fn spawn(home: &Home) -> Result<Self, String> {
        let config = &home.config;
        let mut command = Command::new(server_binary()?);
        // Settings come from the home alone, never from the client's shell.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("CCOS_ENTERPRISE_") {
                command.env_remove(name);
            }
        }
        command
            .env_remove("CCOS_ISSUER_SEED_HEX")
            .envs(&config.server_options)
            .env("CCOS_ENTERPRISE_TENANT", &config.tenant)
            .env("CCOS_ENTERPRISE_AUDIENCE", &config.audience)
            .env("CCOS_ENTERPRISE_ISSUER_KID", &home.secrets.issuer_kid)
            .env(
                "CCOS_ENTERPRISE_ISSUER_PUBLIC_KEY_HEX",
                home.secrets.public_key_hex(),
            )
            .env("CCOS_ENTERPRISE_IDENTITY_TOKEN", home.secrets.mint(config)?)
            .env("CCOS_ENTERPRISE_MODEL", &config.model)
            .env(
                "CCOS_ENTERPRISE_TOKEN_BUDGET",
                config.token_budget.to_string(),
            )
            .env(
                "CCOS_ENTERPRISE_CALL_COST_TOKENS",
                config.call_cost_tokens.to_string(),
            )
            .env("CCOS_ENTERPRISE_STATE_DIR", home.state_dir())
            .env("CCOS_ENTERPRISE_GOVERNED_MEMORY_ROOT", home.provider_dir())
            .env("CCOS_ENTERPRISE_ENVELOPE_CONFIG", home.key_file())
            .env("CCOS_ENTERPRISE_CORPUS_ROOT", home.corpus_dir())
            .env("CCOS_ENTERPRISE_CRASH_RECOVERY", "1")
            .env(
                "CCOS_ENTERPRISE_CORE_TOOLS",
                if config.code_memory { "1" } else { "0" },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let started = now()?;
        let mut child = command
            .spawn()
            .map_err(|error| format!("cannot start {SERVER_BINARY}: {error}"))?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("the server was started without its pipes".into());
        };
        Ok(Self {
            child,
            input,
            output: BufReader::new(output),
            // Leave a quarter of the lifetime for the request in progress.
            renew_at: started + config.token_lifetime_secs - config.token_lifetime_secs / 4,
        })
    }

    fn request(&mut self, message: &Value) -> Result<Value, String> {
        let sent = writeln!(self.input, "{message}").and_then(|()| self.input.flush());
        let mut line = String::new();
        let received = sent.and_then(|()| self.output.read_line(&mut line));
        match received {
            Ok(count) if count > 0 => serde_json::from_str(&line)
                .map_err(|error| format!("the server sent an invalid response: {error}")),
            Ok(_) | Err(_) => {
                Err("the governed server stopped; its message is on standard error".into())
            }
        }
    }

    /// Close the input and wait, so that the server settles and releases its locks.
    fn stop(self) -> Result<(), String> {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        let status = child
            .wait()
            .map_err(|error| format!("cannot wait for the server: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("the governed server ended with {status}"))
        }
    }
}

/// Start the server, exchange the handshake, and return its tools and state.
/// The first start also creates the durable governance state of a new home.
pub fn probe(home: &Home) -> Result<usize, String> {
    let mut bridge = Bridge::start(home)?;
    let listed = bridge.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    bridge.stop()?;
    listed
        .ok()
        .flatten()
        .and_then(|response| response["result"]["tools"].as_array().map(Vec::len))
        .filter(|count| *count > 0)
        .ok_or_else(|| "the server did not list any tool".into())
}

struct Bridge<'a> {
    home: &'a Home,
    _session: File,
    /// Absent only while a renewal is in progress or after it failed.
    server: Option<ServerProcess>,
    initialize: Value,
    agent: String,
    session: String,
    calls: u64,
    /// Exposed tool name to server tool name.
    names: BTreeMap<String, String>,
}

impl<'a> Bridge<'a> {
    fn start(home: &'a Home) -> Result<Self, String> {
        let initialize = json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": HOST_PROFILE, "version": env!("CARGO_PKG_VERSION")}
            }
        });
        let session = home.session()?;
        let _busy = home.activity()?;
        let mut server = ServerProcess::spawn(home)?;
        server.request(&initialize)?;
        let listed = server.request(&json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}))?;
        let tools = listed["result"]["tools"]
            .as_array()
            .ok_or("the server did not list its tools")?;
        let names = portable_names(tools.iter().filter_map(|tool| tool["name"].as_str()));
        Ok(Self {
            home,
            _session: session,
            server: Some(server),
            initialize,
            agent: "mcp-client".into(),
            session: random_hex(8),
            calls: 0,
            names,
        })
    }

    fn renew_if_due(&mut self) -> Result<(), String> {
        if now()? < self.server()?.renew_at {
            return Ok(());
        }
        // The old server must release its locks before the new one starts.
        if let Some(server) = self.server.take() {
            server.stop()?;
        }
        let mut server = ServerProcess::spawn(self.home)?;
        server.request(&self.initialize)?;
        self.server = Some(server);
        Ok(())
    }

    fn server(&mut self) -> Result<&mut ServerProcess, String> {
        self.server
            .as_mut()
            .ok_or_else(|| "the governed server is not running".into())
    }

    fn stop(mut self) -> Result<(), String> {
        self.server.take().map_or(Ok(()), ServerProcess::stop)
    }

    /// Process one client message; `None` for notifications.
    fn handle(&mut self, message: &Value) -> Result<Option<Value>, String> {
        let Some(id) = message.get("id").cloned() else {
            return Ok(None);
        };
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return Ok(message
                .get("result")
                .or_else(|| message.get("error"))
                .is_none()
                .then(|| failure(&id, -32600, "invalid request")));
        };
        let mut forwarded = message.clone();
        match method {
            "initialize" => {
                if let Some(name) = message["params"]["clientInfo"]["name"].as_str() {
                    self.agent = agent_id(name);
                }
                self.initialize = message.clone();
            }
            "tools/call" => {
                if let Err(reason) = self.prepare_call(&mut forwarded) {
                    return Ok(Some(failure(&id, -32602, &reason)));
                }
            }
            _ => {}
        }
        let _busy = self.home.activity()?;
        self.renew_if_due()?;
        let mut response = self.server()?.request(&forwarded)?;
        match method {
            "initialize" => {
                if let Some(text) = response["result"]["instructions"].as_str() {
                    let text = self.portable_text(text);
                    response["result"]["instructions"] = text.into();
                }
            }
            "tools/list" => self.rewrite_tools(&mut response),
            "tools/call" if is_corpus_tool(forwarded["params"]["name"].as_str().unwrap_or("")) => {
                // Its text says everything. Some clients would show both.
                if let Some(result) = response["result"].as_object_mut() {
                    result.remove("structuredContent");
                }
            }
            "tools/call" => expose_structured_content(&mut response),
            _ => {}
        }
        Ok(Some(response))
    }

    fn prepare_call(&mut self, message: &mut Value) -> Result<(), String> {
        let params = message
            .get_mut("params")
            .and_then(Value::as_object_mut)
            .ok_or("params must be an object")?;
        let requested = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or("the tool name is missing")?;
        let name = self
            .names
            .get(requested)
            .cloned()
            .unwrap_or_else(|| requested.to_string());
        if name == GOVERNED_EVIDENCE_WRITE_TOOL {
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            let native = native_evidence(arguments, self.home)?;
            params.insert("arguments".into(), native);
        }
        params.insert("name".into(), Value::String(name));
        params
            .entry("arguments")
            .or_insert_with(|| Value::Object(Map::new()));

        self.calls += 1;
        let request = format!("mcp-{}-{}", self.session, self.calls);
        let config = &self.home.config;
        let host = json!({
            "tenant_id": config.tenant,
            "actor_id": config.actor,
            "agent_id": self.agent,
            "host": HOST_KIND,
            "dsh_profile": HOST_PROFILE,
            "dsh_session_id": self.session,
            "request_id": request,
            "trace_id": random_hex(16),
            "model": config.model,
            "turn_id": format!("{request}-turn"),
            "step_id": format!("{request}-step"),
            "execution_attempt_id": format!("{request}-attempt"),
        });
        // Whatever identity the client claims is replaced, never merged.
        match params.entry("_meta").or_insert_with(|| json!({})) {
            Value::Object(meta) => {
                meta.insert("ccos".into(), host);
            }
            other => *other = json!({ "ccos": host }),
        }
        Ok(())
    }

    /// The same text with the tool names this client sees.
    fn portable_text(&self, text: &str) -> String {
        self.names
            .iter()
            .fold(text.to_owned(), |text, (exposed, original)| {
                text.replace(original, exposed)
            })
    }

    fn rewrite_tools(&self, response: &mut Value) {
        let Some(tools) = response["result"]["tools"].as_array_mut() else {
            return;
        };
        tools.retain(|tool| match tool["name"].as_str() {
            Some(GOVERNED_EVIDENCE_WRITE_TOOL) => true,
            // The provisioned role never holds these permissions.
            Some(GOVERNED_PURGE_TOOL | GOVERNED_KEY_ROTATE_TOOL) => false,
            // A language model cannot produce the vector these tools require.
            _ => !tool["inputSchema"]["required"]
                .as_array()
                .is_some_and(|required| required.iter().any(|field| field == "embedding")),
        });
        for tool in tools {
            let Some(name) = tool["name"].as_str().map(str::to_owned) else {
                continue;
            };
            if name == GOVERNED_EVIDENCE_WRITE_TOOL {
                tool["description"] = json!(
                    "Propose one short note to remember. It is stored as \
                     unverified and is not recalled until an operator reviews and verifies it."
                );
                tool["inputSchema"] = json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["text", "evidence_ref"],
                    "properties": {
                        "text": {
                            "type": "string", "minLength": 1, "maxLength": MAX_NOTE_BYTES,
                            "description": "Exact text to store."
                        },
                        "evidence_ref": {
                            "type": "string", "minLength": 1, "maxLength": 1024,
                            "description": "Where the text comes from, for the reviewer."
                        }
                    }
                });
            }
            if name == GOVERNED_DOCUMENT_RECALL_TOOL {
                tool["description"] = json!(
                    "Recall the short notes that an operator verified. Documents are in the \
                     corpus: use the corpus tools for them."
                );
            }
            if let Some((exposed, _)) = self.names.iter().find(|(_, original)| **original == name) {
                tool["name"] = json!(exposed);
            }
        }
    }
}

/// Portable names for server tools. A name whose portable form is ambiguous is
/// kept as it is, so that two tools can never be confused.
fn portable_names<'n>(originals: impl Iterator<Item = &'n str>) -> BTreeMap<String, String> {
    let mut grouped: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for original in originals {
        let portable = original.replace('.', "_");
        grouped.entry(portable).or_default().push(original);
    }
    grouped
        .into_iter()
        .flat_map(|(portable, originals)| {
            let unique = originals.len() == 1;
            originals.into_iter().map(move |original| {
                let exposed = if unique { &portable } else { original };
                (exposed.to_string(), original.to_string())
            })
        })
        .collect()
}

/// Translate the text form of an evidence write into the server's native form.
///
/// The native form is refused: it lets the caller choose the asset identifier
/// and the exact provenance, and so pass a note off as an imported file.
fn native_evidence(arguments: &Value, home: &Home) -> Result<Value, String> {
    let object = arguments
        .as_object()
        .filter(|object| {
            object
                .keys()
                .all(|key| key == "text" || key == "evidence_ref")
        })
        .ok_or("this tool takes exactly text and evidence_ref")?;
    let text = object.get("text").unwrap_or(&Value::Null);
    let text = text
        .as_str()
        .filter(|text| !text.trim().is_empty() && text.len() <= MAX_NOTE_BYTES)
        .ok_or_else(|| format!("text must hold 1 to {MAX_NOTE_BYTES} bytes"))?;
    let evidence = arguments["evidence_ref"]
        .as_str()
        .filter(|value| {
            !value.trim().is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
        })
        .ok_or("evidence_ref must be one line of 1 to 1024 bytes")?;
    let digest = Sha256::digest(
        json!([home.config.tenant, evidence, text])
            .to_string()
            .as_bytes(),
    );
    Ok(json!({
        "asset_id": format!("note-{}", hex(&digest[..12])),
        "evidence_ref": format!("note:{evidence}"),
        "embedding": embed(text),
        "payload_bytes": text.as_bytes(),
    }))
}

/// Repeat structured content as text for clients that only pass text to the model.
fn expose_structured_content(response: &mut Value) {
    let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(text) = result.get("structuredContent").map(Value::to_string) else {
        return;
    };
    if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
        content.push(json!({"type": "text", "text": text}));
    }
}

fn agent_id(client_name: &str) -> String {
    let safe: String = client_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        .take(64)
        .collect();
    match safe.trim() {
        "" => "mcp-client".into(),
        name => name.into(),
    }
}

fn failure(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Read one line of at most `MAX_MESSAGE_BYTES`; `None` at end of input.
fn read_message(input: &mut impl BufRead) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    input
        .take(MAX_MESSAGE_BYTES + 1)
        .read_until(b'\n', &mut line)
        .map_err(|error| format!("cannot read from the client: {error}"))?;
    if line.len() as u64 > MAX_MESSAGE_BYTES {
        return Err("the client sent a message above 16 MiB".into());
    }
    Ok((!line.is_empty()).then_some(line))
}

fn reply(response: &Value) -> Result<(), String> {
    let mut output = io::stdout().lock();
    writeln!(output, "{response}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("cannot answer the client: {error}"))
}

pub fn serve(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let home = Home::open(&args.home()?)?;
    let mut bridge = Bridge::start(&home)?;
    let mut input = io::stdin().lock();
    while let Some(line) = read_message(&mut input)? {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            reply(&failure(&Value::Null, -32700, "parse error"))?;
            continue;
        };
        if !message.is_object() {
            reply(&failure(&Value::Null, -32600, "invalid request"))?;
            continue;
        }
        match bridge.handle(&message) {
            Ok(None) => {}
            Ok(Some(response)) => reply(&response)?,
            Err(error) => {
                // Without its server the bridge can only report and stop. The
                // client restarts it, and the server then recovers its state.
                let id = message.get("id").cloned().unwrap_or(Value::Null);
                reply(&failure(&id, -32000, &error))?;
                return Err(error);
            }
        }
    }
    bridge.stop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_names_are_reversible_and_never_ambiguous() {
        let names = portable_names(["memory.recall", "a.b_c", "a_b.c"].into_iter());
        assert_eq!(names["memory_recall"], "memory.recall");
        assert_eq!(names["a.b_c"], "a.b_c");
        assert_eq!(names["a_b.c"], "a_b.c");
        assert_eq!(names.len(), 3);
    }

    #[test]
    fn structured_content_is_repeated_as_text_once() {
        let mut response = json!({"result": {
            "content": [{"type": "text", "text": "1 document"}],
            "structuredContent": {"items": ["x"]}
        }});
        expose_structured_content(&mut response);
        let content = response["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[1]["text"], r#"{"items":["x"]}"#);

        let mut error = failure(&json!(1), -1, "no");
        let before = error.clone();
        expose_structured_content(&mut error);
        assert_eq!(error, before);
    }

    #[test]
    fn client_names_cannot_inject_control_characters() {
        assert_eq!(agent_id("Claude Desktop\n"), "Claude Desktop");
        assert_eq!(agent_id("\u{0}"), "mcp-client");
        assert_eq!(agent_id(&"x".repeat(500)).len(), 64);
    }

    #[test]
    fn messages_are_bounded_lines() {
        let mut input = io::Cursor::new(b"a\nb".to_vec());
        assert_eq!(read_message(&mut input).unwrap().unwrap(), b"a\n");
        assert_eq!(read_message(&mut input).unwrap().unwrap(), b"b");
        assert!(read_message(&mut input).unwrap().is_none());
        let mut huge = io::BufReader::new(io::repeat(b'x'));
        assert!(read_message(&mut huge).is_err());
    }
}
