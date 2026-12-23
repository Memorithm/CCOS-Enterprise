//! Consumer-side validation for a future opt-in SML-Genius A8/A17 memory
//! worker. This is not a network client, authentication, or an active model
//! connection. The host must authenticate the MCP session, match request IDs,
//! and supply the immutable local document-to-asset manifest independently.
//! Only known local document IDs and finite positive BM25 scores are returned.

use crate::governed_document_recall::GOVERNED_DOCUMENT_RECALL_TOOL;
use crate::governed_qpage_result::GOVERNED_COST_BOUNDED_RECALL_TOOL;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const MAX_DOCUMENTS: usize = 131_072;
const MAX_HITS: usize = 16;
const MAX_RESULT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Ordinary,
    CostBounded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDocument {
    pub asset_id: String,
    pub local_id: u64,
    pub text_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hit {
    pub local_id: u64,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidManifest,
    ResultTooLarge,
    InvalidResult,
    ScopeMismatch,
    UnknownDocument,
    ContentMismatch,
    InvalidScore,
    DuplicateHit,
}

pub struct ResultBinding {
    tenant: String,
    projection: [u8; 32],
    generation: u64,
    route: Route,
    max_bytes: usize,
    documents: BTreeMap<String, LocalDocument>,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

impl ResultBinding {
    pub fn new(
        tenant: String,
        projection: [u8; 32],
        generation: u64,
        route: Route,
        max_bytes: usize,
        documents: Vec<LocalDocument>,
    ) -> Result<Self, Error> {
        if tenant.is_empty()
            || tenant.len() > 128
            || projection == [0; 32]
            || max_bytes == 0
            || max_bytes > MAX_RESULT_BYTES
            || documents.len() > MAX_DOCUMENTS
        {
            return Err(Error::InvalidManifest);
        }
        let mut ids = BTreeSet::new();
        let mut map = BTreeMap::new();
        for document in documents {
            if document.asset_id.is_empty()
                || document.asset_id.len() > 256
                || !ids.insert(document.local_id)
                || map.insert(document.asset_id.clone(), document).is_some()
            {
                return Err(Error::InvalidManifest);
            }
        }
        Ok(Self {
            tenant,
            projection,
            generation,
            route,
            max_bytes,
            documents: map,
        })
    }

    /// Input is the authenticated, request-correlated compact MCP result, not
    /// the JSON-RPC envelope. No credentials or arbitrary tool instructions
    /// enter the returned rank protocol. Reject the entire result on mismatch.
    pub fn decode(&self, bytes: &[u8]) -> Result<Vec<Hit>, Error> {
        if bytes.len() > self.max_bytes {
            return Err(Error::ResultTooLarge);
        }
        let result: Value = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResult)?;
        if result
            .get("isError")
            .is_some_and(|v| v.as_bool() != Some(false))
        {
            return Err(Error::InvalidResult);
        }
        let s = result
            .get("structuredContent")
            .and_then(Value::as_object)
            .ok_or(Error::InvalidResult)?;
        let tool = match self.route {
            Route::Ordinary => GOVERNED_DOCUMENT_RECALL_TOOL,
            Route::CostBounded => GOVERNED_COST_BOUNDED_RECALL_TOOL,
        };
        let projection = hex(&self.projection);
        if s.get("tool").and_then(Value::as_str) != Some(tool)
            || s.get("tenant").and_then(Value::as_str) != Some(self.tenant.as_str())
            || s.get("projection_sha256").and_then(Value::as_str) != Some(projection.as_str())
            || s.get("generation").and_then(Value::as_u64) != Some(self.generation)
            || s.get("projection_version").and_then(Value::as_u64)
                != Some(u64::from(
                    ccos_enterprise_memory::GOVERNED_MEMORY_PROJECTION_VERSION,
                ))
            || s.get("trust_policy").and_then(Value::as_str) != Some("verified_only")
            || s.get("ranking").and_then(Value::as_str) != Some("lexical_bm25")
        {
            return Err(Error::ScopeMismatch);
        }
        match self.route {
            Route::Ordinary if s.contains_key("qpage_variant") => return Err(Error::ScopeMismatch),
            Route::CostBounded
                if s.get("qpage_variant").and_then(Value::as_str) != Some("cost_bounded")
                    || s.get("qpage_deferred_items")
                        .and_then(Value::as_u64)
                        .is_none_or(|n| n > 256) =>
            {
                return Err(Error::ScopeMismatch)
            }
            _ => {}
        }
        let items = s
            .get("items")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResult)?;
        if items.len() > MAX_HITS {
            return Err(Error::InvalidResult);
        }
        let mut seen = BTreeSet::new();
        let mut hits = Vec::with_capacity(items.len());
        let mut payload_bytes = 0usize;
        for item in items {
            let id = item
                .get("asset_id")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidResult)?;
            let doc = self.documents.get(id).ok_or(Error::UnknownDocument)?;
            if !seen.insert(doc.local_id) {
                return Err(Error::DuplicateHit);
            }
            if item.get("projection_sha256").and_then(Value::as_str) != Some(projection.as_str()) {
                return Err(Error::ScopeMismatch);
            }
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidResult)?;
            let observed: [u8; 32] = Sha256::digest(text.as_bytes()).into();
            let hash = hex(&observed);
            if observed != doc.text_sha256
                || item.get("payload_sha256").and_then(Value::as_str) != Some(hash.as_str())
            {
                return Err(Error::ContentMismatch);
            }
            let evidence = item
                .get("evidence")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidResult)?;
            if evidence.is_empty()
                || evidence
                    .iter()
                    .any(|e| e.as_str().is_none_or(str::is_empty))
            {
                return Err(Error::InvalidResult);
            }
            payload_bytes = payload_bytes
                .checked_add(text.len())
                .ok_or(Error::InvalidResult)?;
            let score = item
                .get("score")
                .and_then(Value::as_f64)
                .ok_or(Error::InvalidScore)?;
            if !score.is_finite() || score <= 0.0 {
                return Err(Error::InvalidScore);
            }
            hits.push(Hit {
                local_id: doc.local_id,
                score,
            });
        }
        if s.get("payload_bytes").and_then(Value::as_u64) != Some(payload_bytes as u64) {
            return Err(Error::ContentMismatch);
        }
        if self.route == Route::CostBounded
            && (s.get("qpage_result_json_bytes").and_then(Value::as_u64)
                != Some(bytes.len() as u64)
                || s.get("qpage_selected_item_json_bytes")
                    .and_then(Value::as_u64)
                    .is_none_or(|n| n > bytes.len() as u64)
                || s.get("qpage_envelope_reserved_json_bytes")
                    .and_then(Value::as_u64)
                    .is_none())
        {
            return Err(Error::InvalidResult);
        }
        Ok(hits)
    }

    /// Exact shape expected by the existing SML A8 Worker response reader.
    /// No text or path is emitted. This does not claim matching ranking
    /// semantics; the destination still needs a paired OFF/ON experiment.
    pub fn a8_lines(&self, bytes: &[u8]) -> Result<String, Error> {
        let hits = self.decode(bytes)?;
        let mut out = String::new();
        for hit in hits {
            let _ = writeln!(out, "{} {}", hit.local_id, hit.score);
        }
        out.push_str(".\n");
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn manifest(route: Route) -> ResultBinding {
        ResultBinding::new(
            "acme".into(),
            [7; 32],
            2,
            route,
            8192,
            vec![
                LocalDocument {
                    asset_id: "a".into(),
                    local_id: 0,
                    text_sha256: Sha256::digest(b"abc").into(),
                },
                LocalDocument {
                    asset_id: "b".into(),
                    local_id: 19,
                    text_sha256: Sha256::digest("é".as_bytes()).into(),
                },
            ],
        )
        .unwrap()
    }
    fn value(route: Route) -> Value {
        let p = hex(&[7; 32]);
        let mut v = json!({"content":[{"type":"text","text":"ignored"}],"structuredContent":{
            "tool":GOVERNED_DOCUMENT_RECALL_TOOL,"tenant":"acme","generation":2,"projection_version":ccos_enterprise_memory::GOVERNED_MEMORY_PROJECTION_VERSION,"trust_policy":"verified_only",
            "ranking":"lexical_bm25","projection_sha256":p,"payload_bytes":5,
            "items":[{"asset_id":"a","text":"abc","score":0.8,"projection_sha256":p,"evidence":["audit:a"],"payload_sha256":hex(&Sha256::digest(b"abc"))},
                     {"asset_id":"b","text":"é","score":0.2,"projection_sha256":p,"evidence":["audit:b"],"payload_sha256":hex(&Sha256::digest("é".as_bytes()))}]}});
        if route == Route::CostBounded {
            v["structuredContent"]["tool"] = json!(GOVERNED_COST_BOUNDED_RECALL_TOOL);
            v["structuredContent"]["qpage_variant"] = json!("cost_bounded");
            v["structuredContent"]["qpage_deferred_items"] = json!(0);
            let item_bytes: usize = v["structuredContent"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| serde_json::to_vec(item).unwrap().len() + 1)
                .sum();
            v["structuredContent"]["qpage_selected_item_json_bytes"] = json!(item_bytes);
            v["structuredContent"]["qpage_envelope_reserved_json_bytes"] = json!(500);
            v["structuredContent"]["qpage_result_json_bytes"] = json!(0);
            for _ in 0..20 {
                let n = serde_json::to_vec(&v).unwrap().len();
                if v["structuredContent"]["qpage_result_json_bytes"].as_u64() == Some(n as u64) {
                    break;
                }
                v["structuredContent"]["qpage_result_json_bytes"] = json!(n);
            }
        }
        v
    }
    #[test]
    fn exact_rank_protocol_and_scope_for_each_route() {
        for route in [Route::Ordinary, Route::CostBounded] {
            let b = manifest(route);
            assert_eq!(
                b.a8_lines(&serde_json::to_vec(&value(route)).unwrap())
                    .unwrap(),
                "0 0.8\n19 0.2\n.\n"
            );
        }
    }
    #[test]
    fn rejects_tenant_generation_trust_and_unknown_payload_without_partial_hits() {
        let b = manifest(Route::CostBounded);
        for (field, wrong) in [
            ("tenant", json!("other")),
            ("generation", json!(3)),
            ("projection_version", json!(999)),
            ("projection_sha256", json!("forged")),
            ("trust_policy", json!("unverified")),
            ("ranking", json!("dense")),
            ("tool", json!(GOVERNED_DOCUMENT_RECALL_TOOL)),
            ("qpage_variant", json!("other")),
            ("qpage_deferred_items", json!(257)),
        ] {
            let mut v = value(Route::CostBounded);
            v["structuredContent"][field] = wrong;
            assert_eq!(
                b.decode(&serde_json::to_vec(&v).unwrap()),
                Err(Error::ScopeMismatch)
            );
        }
        for (field, wrong, why) in [
            ("asset_id", json!("other"), Error::UnknownDocument),
            ("text", json!("tampered"), Error::ContentMismatch),
            ("payload_sha256", json!("wrong"), Error::ContentMismatch),
            ("evidence", json!([]), Error::InvalidResult),
            ("score", json!(0), Error::InvalidScore),
            ("score", json!(-1), Error::InvalidScore),
            ("projection_sha256", json!("wrong"), Error::ScopeMismatch),
        ] {
            let mut v = value(Route::CostBounded);
            v["structuredContent"]["items"][1][field] = wrong;
            assert_eq!(b.decode(&serde_json::to_vec(&v).unwrap()), Err(why));
        }
        let mut v = value(Route::CostBounded);
        v["structuredContent"]["items"][1] = v["structuredContent"]["items"][0].clone();
        assert_eq!(
            b.decode(&serde_json::to_vec(&v).unwrap()),
            Err(Error::DuplicateHit)
        );
        let mut v = value(Route::CostBounded);
        v["structuredContent"]["qpage_result_json_bytes"] = json!(4);
        assert_eq!(
            b.decode(&serde_json::to_vec(&v).unwrap()),
            Err(Error::InvalidResult)
        );
        let mut v = value(Route::CostBounded);
        v["structuredContent"]["payload_bytes"] = json!(4);
        assert_eq!(
            b.decode(&serde_json::to_vec(&v).unwrap()),
            Err(Error::ContentMismatch)
        );
    }
}
