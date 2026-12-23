//! Optional fixed-roster SML A8 Worker entry point. Local authenticated MCP
//! stdio only, fixed sibling server executable and exact owner-supplied pins.
//! No tool discovery, arbitrary shell, network, weight writes or promotion.
#![forbid(unsafe_code)]
use ccos_enterprise_mcp::sml_a8_worker::{
    bounded_line, BoundWorker, MAX_MANIFEST_BYTES, MAX_RESPONSE_BYTES,
};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Duration;

fn pin(name: &str) -> Result<[u8; 32], String> {
    let s = std::env::var(name).map_err(|_| format!("missing {name}"))?;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid {name}"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| format!("invalid {name}"))?;
    }
    Ok(out)
}
fn regular(path: &Path, limit: usize) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "worker input unavailable")?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit as u64 {
        return Err("worker input is not a bounded regular file".into());
    }
    std::fs::File::open(path).map_err(|_| "worker input open failed".into())
}
fn server_path() -> Result<PathBuf, String> {
    let path = std::env::current_exe()
        .map_err(|_| "unknown worker executable")?
        .with_file_name(format!(
            "ccos-enterprise-mcp-server{}",
            std::env::consts::EXE_SUFFIX
        ));
    let limit = 256 * 1024 * 1024;
    let mut f = regular(&path, limit)?.take(limit as u64 + 1);
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut bytes = 0usize;
    loop {
        let n = f.read(&mut buf).map_err(|_| "server digest read")?;
        if n == 0 {
            break;
        }
        bytes += n;
        hash.update(&buf[..n]);
    }
    let actual: [u8; 32] = hash.finalize().into();
    if bytes > limit || actual != pin("CCOS_SML_A8_SERVER_SHA256")? {
        return Err("server executable digest mismatch".into());
    }
    Ok(path)
}

struct McpChild {
    child: Child,
    requests: SyncSender<Vec<u8>>,
    replies: Receiver<Result<String, String>>,
}
impl McpChild {
    fn start(path: &Path) -> Result<Self, String> {
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "governed MCP server start failed")?;
        let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("governed stdio unavailable".into());
        };
        let (requests, receive) = mpsc::sync_channel::<Vec<u8>>(1);
        let (send, replies) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(bytes) = receive.recv() {
                let reply = input
                    .write_all(&bytes)
                    .and_then(|()| input.write_all(b"\n"))
                    .and_then(|()| input.flush())
                    .map_err(|_| "governed MCP request failed".to_string())
                    .and_then(|()| {
                        bounded_line(&mut output, MAX_RESPONSE_BYTES)
                            .and_then(|v| v.ok_or("governed MCP closed".into()))
                    });
                let terminal = reply.is_err();
                if send.send(reply).is_err() || terminal {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            requests,
            replies,
        })
    }
    fn roundtrip(&mut self, bytes: Vec<u8>) -> Result<String, String> {
        self.requests
            .send(bytes)
            .map_err(|_| "governed MCP unavailable")?;
        match self.replies.recv_timeout(Duration::from_secs(10)) {
            Ok(result) => result,
            Err(_) => {
                let _ = self.child.kill();
                Err("governed MCP deadline exceeded".into())
            }
        }
    }
}
impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn run() -> Result<(), String> {
    let path =
        PathBuf::from(std::env::var_os("CCOS_SML_A8_MANIFEST").ok_or("missing worker manifest")?);
    let mut bytes = Vec::new();
    regular(&path, MAX_MANIFEST_BYTES)?
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "manifest read")?;
    let worker = BoundWorker::from_bytes(&bytes, pin("CCOS_SML_A8_MANIFEST_SHA256")?)?;
    drop(bytes);
    let mut child = McpChild::start(&server_path()?)?;
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut id = 1u64;
    while let Some(request) = worker.read_request(&mut input, id)? {
        let sent = serde_json::to_vec(&request).map_err(|_| "request encoding")?;
        let reply = child.roundtrip(sent)?;
        let result = worker.decode_reply(id, reply.as_bytes())?;
        output
            .write_all(result.as_bytes())
            .and_then(|()| output.flush())
            .map_err(|_| "A8 result write")?;
        id = id.checked_add(1).ok_or("request counter overflow")?;
    }
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("CCOS A8 bridge: {error}");
        std::process::exit(1);
    }
}
