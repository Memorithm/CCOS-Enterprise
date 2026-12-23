//! Fixed-corpus A8 protocol bridge. The operator pins the same immutable
//! local passage roster and governed provider version. A8's posting-only wire
//! cannot itself attest the actual text of a local passage; the independently
//! supplied roster and exact query postings are necessary, not sufficient,
//! to establish that identity. Dynamic journal changes must fail closed.
use crate::sml_a8_result::{LocalDocument, ResultBinding, Route};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read};

pub const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_DOCUMENTS: usize = 131_072;
const MAX_TEXT: usize = 16 * 1024 * 1024;
const MAX_TERMS: usize = 2_097_152;
const MAX_QUERY_TERMS: usize = 128;
const MAX_LINE: usize = 8 * 1024 * 1024;
const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDoc {
    asset_id: String,
    local_id: u64,
    text: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireManifest {
    schema_version: u32,
    tenant: String,
    actor: String,
    agent: String,
    host: String,
    profile: String,
    session: String,
    model: String,
    generation: u64,
    projection: [u8; 32],
    cost_bounded: bool,
    max_result_bytes: usize,
    documents: Vec<WireDoc>,
}
type Posting = BTreeMap<u64, (u32, u32)>;
pub struct BoundWorker {
    wire: WireManifest,
    binding: ResultBinding,
    postings: BTreeMap<String, Posting>,
    total: u64,
    documents: usize,
}
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
}
fn safe_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub fn bounded_line(input: &mut impl BufRead, limit: usize) -> Result<Option<String>, String> {
    let mut bytes = Vec::new();
    let n = input
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    if n > limit || bytes.last() != Some(&b'\n') {
        return Err("unterminated or oversized worker frame".into());
    }
    bytes.pop();
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "worker frame not UTF-8".into())
}
impl BoundWorker {
    pub fn from_bytes(bytes: &[u8], expected: [u8; 32]) -> Result<Self, String> {
        if bytes.is_empty()
            || bytes.len() > MAX_MANIFEST_BYTES
            || <[u8; 32]>::from(Sha256::digest(bytes)) != expected
        {
            return Err("worker manifest digest/size".into());
        }
        let mut wire: WireManifest = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if wire.schema_version != 1
            || wire.documents.len() > MAX_DOCUMENTS
            || [
                &wire.tenant,
                &wire.actor,
                &wire.agent,
                &wire.host,
                &wire.profile,
                &wire.session,
                &wire.model,
            ]
            .iter()
            .any(|s| !safe_label(s))
            || wire.max_result_bytes == 0
            || wire.max_result_bytes > MAX_RESPONSE_BYTES / 2
        {
            return Err("worker manifest bounds".into());
        }
        let mut total = 0usize;
        let mut total_bytes = 0usize;
        let mut postings: BTreeMap<String, Posting> = BTreeMap::new();
        let mut documents = Vec::with_capacity(wire.documents.len());
        let count = wire.documents.len();
        for doc in std::mem::take(&mut wire.documents) {
            total_bytes = total_bytes
                .checked_add(doc.text.len())
                .ok_or("text overflow")?;
            if total_bytes > MAX_TEXT {
                return Err("local roster text cap".into());
            }
            let mut tf = BTreeMap::<String, u32>::new();
            let mut len = 0u32;
            for term in words(&doc.text) {
                len = len.checked_add(1).ok_or("token overflow")?;
                *tf.entry(term).or_default() += 1;
            }
            total = total.checked_add(len as usize).ok_or("token overflow")?;
            if total > MAX_TERMS {
                return Err("local roster token cap".into());
            }
            for (term, freq) in tf {
                postings
                    .entry(term)
                    .or_default()
                    .insert(doc.local_id, (len, freq));
            }
            documents.push(LocalDocument {
                asset_id: doc.asset_id,
                local_id: doc.local_id,
                text_sha256: Sha256::digest(doc.text.as_bytes()).into(),
            });
        }
        let route = if wire.cost_bounded {
            Route::CostBounded
        } else {
            Route::Ordinary
        };
        let binding = ResultBinding::new(
            wire.tenant.clone(),
            wire.projection,
            wire.generation,
            route,
            wire.max_result_bytes,
            documents,
        )
        .map_err(|e| format!("worker manifest: {e:?}"))?;
        Ok(Self {
            wire,
            binding,
            postings,
            total: total as u64,
            documents: count,
        })
    }

    /// The SML reader sends document count, total length, query terms, and
    /// exact per-term (id, length, tf) triples. Reject a changed roster or
    /// incomplete/duplicate postings before the MCP request is emitted.
    pub fn read_request(&self, input: &mut impl BufRead, id: u64) -> Result<Option<Value>, String> {
        let Some(header) = bounded_line(input, 8192)? else {
            return Ok(None);
        };
        let mut cols = header.splitn(3, '\t');
        let n = cols
            .next()
            .ok_or("missing count")?
            .parse::<usize>()
            .map_err(|_| "invalid count")?;
        let total = cols
            .next()
            .ok_or("missing total")?
            .parse::<u64>()
            .map_err(|_| "invalid total")?;
        let text = cols.next().ok_or("missing query terms")?;
        if n != self.documents || total != self.total {
            return Err("local A8 index changed; re-pin required".into());
        }
        let terms: Vec<_> = text.split_ascii_whitespace().collect();
        if terms.is_empty()
            || terms.len() > MAX_QUERY_TERMS
            || terms
                .iter()
                .any(|s| s.len() > 256 || s.chars().any(char::is_control))
        {
            return Err("query terms exceed worker contract".into());
        }
        let expected: BTreeMap<_, _> = terms
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|t| self.postings.get(t).map(|p| (t, p)))
            .collect();
        let mut seen = BTreeSet::new();
        let mut frame_bytes = header.len();
        loop {
            let line = bounded_line(input, MAX_LINE)?.ok_or("partial A8 frame")?;
            frame_bytes = frame_bytes
                .checked_add(line.len())
                .ok_or("frame overflow")?;
            if frame_bytes > MAX_FRAME {
                return Err("posting frame exceeds cap".into());
            }
            if line.is_empty() {
                break;
            }
            let mut row = line.split_ascii_whitespace();
            let term = row.next().ok_or("missing posting term")?;
            let wanted = expected.get(term).ok_or("unexpected posting term")?;
            if !seen.insert(term.to_owned()) {
                return Err("duplicate posting term".into());
            }
            let mut observed = Posting::new();
            while let Some(doc) = row.next() {
                let id = doc.parse::<u64>().map_err(|_| "bad posting id")?;
                let len = row
                    .next()
                    .ok_or("missing length")?
                    .parse::<u32>()
                    .map_err(|_| "bad posting length")?;
                let tf = row
                    .next()
                    .ok_or("missing frequency")?
                    .parse::<u32>()
                    .map_err(|_| "bad posting frequency")?;
                if observed.len() >= wanted.len() || observed.insert(id, (len, tf)).is_some() {
                    return Err("unexpected posting document".into());
                }
            }
            if &observed != *wanted {
                return Err("local A8 postings differ from pinned manifest".into());
            }
        }
        if seen.len() != expected.len() {
            return Err("A8 posting frame incomplete".into());
        }
        let tool = if self.wire.cost_bounded {
            crate::governed_qpage_result::GOVERNED_COST_BOUNDED_RECALL_TOOL
        } else {
            crate::governed_document_recall::GOVERNED_DOCUMENT_RECALL_TOOL
        };
        let mut args = json!({"query":terms.join(" "),"k":16,"context_max_items":16,"context_max_payload_bytes":1048576});
        if self.wire.cost_bounded {
            args["result_max_json_bytes"] = json!(self.wire.max_result_bytes);
        }
        let request_id = format!("a8-{}-{id}", self.wire.session);
        let trace: [u8; 32] = Sha256::digest(request_id.as_bytes()).into();
        let trace: String = trace[..16].iter().map(|b| format!("{b:02x}")).collect();
        Ok(Some(
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args,
            "_meta":{"ccos":{"tenant_id":self.wire.tenant,"actor_id":self.wire.actor,"agent_id":self.wire.agent,"host":self.wire.host,
                "dsh_profile":self.wire.profile,"dsh_session_id":self.wire.session,"request_id":request_id,"trace_id":trace,"model":self.wire.model,
                "turn_id":format!("turn-{id}"),"step_id":format!("step-{id}"),"execution_attempt_id":format!("attempt-{id}")}}}}),
        ))
    }
    pub fn decode_reply(&self, id: u64, bytes: &[u8]) -> Result<String, String> {
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err("worker response ceiling".into());
        }
        let response: Value = serde_json::from_slice(bytes).map_err(|_| "invalid MCP response")?;
        if response.get("id").and_then(Value::as_u64) != Some(id)
            || response.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || response.get("error").is_some()
        {
            return Err("MCP response correlation failed".into());
        }
        let result = response.get("result").ok_or("missing MCP result")?;
        let body = serde_json::to_vec(result).map_err(|_| "result encode")?;
        self.binding
            .a8_lines(&body)
            .map_err(|e| format!("governed rank rejected: {e:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn worker() -> BoundWorker {
        let bytes=serde_json::to_vec(&json!({"schema_version":1,"tenant":"acme","actor":"alice","agent":"agent-1","host":"deepseek-harness","profile":"test","session":"a8-test","model":"deepseek-harness","generation":2,"projection":vec![7u8;32],"cost_bounded":false,"max_result_bytes":8192,"documents":[{"asset_id":"a","local_id":7,"text":"atelier Lille"},{"asset_id":"b","local_id":19,"text":"atelier Rouen"}]})).unwrap();
        BoundWorker::from_bytes(&bytes, Sha256::digest(&bytes).into()).unwrap()
    }
    #[test]
    fn exact_postings_and_correlated_result() {
        let w = worker();
        let input = b"2\t4\tatelier lille\natelier 7 2 1 19 2 1\nlille 7 2 1\n\n";
        let request = w.read_request(&mut input.as_slice(), 9).unwrap().unwrap();
        assert_eq!(request["params"]["arguments"]["query"], "atelier lille");
        assert_eq!(
            request["params"]["name"],
            crate::governed_document_recall::GOVERNED_DOCUMENT_RECALL_TOOL
        );
        let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let p = hex([7; 32]);
        let result = json!({"jsonrpc":"2.0","id":9,"result":{"structuredContent":{
            "tool":crate::governed_document_recall::GOVERNED_DOCUMENT_RECALL_TOOL,"tenant":"acme","generation":2,"projection_version":ccos_enterprise_memory::GOVERNED_MEMORY_PROJECTION_VERSION,"trust_policy":"verified_only","ranking":"lexical_bm25","projection_sha256":p,
            "payload_bytes":13,"items":[{"asset_id":"a","text":"atelier Lille","score":0.8,"projection_sha256":p,"evidence":["audit:a"],"payload_sha256":hex(Sha256::digest(b"atelier Lille").into())}]
        }}});
        let bytes = serde_json::to_vec(&result).unwrap();
        assert_eq!(w.decode_reply(9, &bytes).unwrap(), "7 0.8\n.\n");
        assert!(w.decode_reply(10, &bytes).is_err());
    }
    #[test]
    fn refuses_changed_count_postings_incomplete_and_duplicate() {
        let w = worker();
        for bad in [
            "3\t4\tatelier\n\n",
            "2\t5\tatelier\n\n",
            "2\t4\tatelier\natelier 7 2 1\n\n",
            "2\t4\tatelier\natelier 7 2 1 19 2 1\natelier 7 2 1 19 2 1\n\n",
            "2\t4\tatelier\natelier 7 2 2 19 2 1\n\n",
            "2\t4\tatelier\natelier 7 2 1 19 2 1\n",
        ] {
            assert!(w.read_request(&mut bad.as_bytes(), 1).is_err(), "{bad}");
        }
    }
}
