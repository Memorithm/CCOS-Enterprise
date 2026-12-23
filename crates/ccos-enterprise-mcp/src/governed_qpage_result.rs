//! Cost-bounded postselection on the actual, already admitted governed
//! document response. This is byte budgeting, not tokenizer or model-context
//! qualification. Whole result items (including evidence) are retained or
//! omitted; no payload, hash, citation or ranking score is rewritten.
use ccos_enterprise_qpages::budget::{SerializedPage, SerializedPageBudget, SerializedPagePlan};
use ccos_enterprise_runtime::Deployment;
use ccos_enterprise_tenancy::TenantId;
use serde_json::{json, Value};
use std::collections::BTreeSet;

use crate::governed_context_tool::{count_json_bytes, ResultJsonLimit};
use crate::governed_document_recall::GOVERNED_DOCUMENT_RECALL_TOOL;

pub const GOVERNED_COST_BOUNDED_RECALL_TOOL: &str = "memory.document_recall_cost_bounded";

/// The durable tool identity fixes the variant, including during crash
/// settlement. No client-supplied variant label is accepted.
pub fn governed_cost_bounded_tool_spec() -> Value {
    let mut spec = crate::governed_document_recall::governed_document_recall_tool_spec();
    spec["name"] = json!(GOVERNED_COST_BOUNDED_RECALL_TOOL);
    spec["description"]=json!("Experimental policy-enabled governed document recall with rank-preserving whole-item postselection within a compact JSON byte ceiling. Not a token count; verified-only trust and tenant loadout are unchanged.");
    spec["inputSchema"]["required"] = json!(["query", "result_max_json_bytes"]);
    spec
}

pub fn pack_governed_cost_bounded_result(
    deployment: &Deployment,
    tenant: &TenantId,
    result: Value,
    limit: ResultJsonLimit,
) -> Result<Value, String> {
    pack_with_plan(tenant.as_str(), result, limit, |pages, budget| {
        deployment
            .plan_serialized_qpages(tenant, pages, budget)
            .map_err(|error| error.to_string())
    })
}

fn pack_with_plan(
    tenant: &str,
    mut result: Value,
    limit: ResultJsonLimit,
    plan: impl FnOnce(&[SerializedPage], SerializedPageBudget) -> Result<SerializedPagePlan, String>,
) -> Result<Value, String> {
    let structured = result
        .get_mut("structuredContent")
        .and_then(Value::as_object_mut)
        .ok_or("governed document result has no structured content")?;
    if structured.get("tenant").and_then(Value::as_str) != Some(tenant)
        || structured.get("tool").and_then(Value::as_str) != Some(GOVERNED_DOCUMENT_RECALL_TOOL)
        || structured.get("trust_policy").and_then(Value::as_str) != Some("verified_only")
    {
        return Err("result no longer matches admitted governed document scope".into());
    }
    let raw = structured
        .remove("items")
        .and_then(|v| match v {
            Value::Array(items) => Some(items),
            _ => None,
        })
        .ok_or("governed document result has no items")?;
    if raw.len() > 256 {
        return Err("governed result item cap exceeded".into());
    }
    let original_count = raw.len();
    let mut original_payload = 0usize;
    let mut costs = Vec::with_capacity(raw.len());
    let mut ids = BTreeSet::new();
    for (index, item) in raw.iter().enumerate() {
        let text = item
            .get("text")
            .and_then(Value::as_str)
            .ok_or("governed document text missing")?;
        let asset = item
            .get("asset_id")
            .and_then(Value::as_str)
            .ok_or("governed document asset id missing")?;
        if !ids.insert(asset) {
            return Err("governed document result has duplicate asset".into());
        }
        original_payload = original_payload
            .checked_add(text.len())
            .ok_or("governed payload size overflow")?;
        // Reserve one comma even for the first item, so selected cost gives
        // a conservative exact bound independent of skipped rank positions.
        let bytes = count_json_bytes(item, usize::MAX)?
            .checked_add(1)
            .ok_or("governed item size overflow")?;
        costs.push(SerializedPage {
            id: (index + 1) as u64,
            json_bytes: bytes as u64,
        });
    }
    if structured.get("payload_bytes").and_then(Value::as_u64) != Some(original_payload as u64) {
        return Err("governed document payload bytes differ from UTF-8 result text".into());
    }
    structured.insert("tool".into(), json!(GOVERNED_COST_BOUNDED_RECALL_TOOL));
    structured.insert("qpage_variant".into(), json!("cost_bounded"));
    structured.insert("qpage_deferred_items".into(), json!(original_count));
    // Reserve all metric digit widths before choosing items.
    let max_metric = crate::governed_context_tool::MAX_RESULT_JSON_BYTES;
    structured.insert("qpage_selected_item_json_bytes".into(), json!(max_metric));
    structured.insert(
        "qpage_envelope_reserved_json_bytes".into(),
        json!(max_metric),
    );
    structured.insert("qpage_result_json_bytes".into(), json!(max_metric));
    structured.insert("items".into(), json!([]));
    result["content"] = json!([{"type":"text","text":format!("CCOS Enterprise recalled {original_count} governed document(s)")}]);
    // Envelope reserve includes maximal original count, payload byte digits,
    // deferred digits, and all existing metadata except the item array bodies.
    let reserve = count_json_bytes(&result, usize::MAX)?;
    let budget = SerializedPageBudget {
        max_json_bytes: limit.bytes().saturating_sub(reserve) as u64,
        max_pages: original_count,
        max_candidates: 256,
    };
    let planned = plan(&costs, budget)?;
    let selected: BTreeSet<_> = planned.selected.iter().copied().collect();
    if selected.len() != planned.selected.len()
        || selected
            .iter()
            .any(|id| *id == 0 || *id > original_count as u64)
        || planned.deferred != original_count - selected.len()
    {
        return Err("invalid governed serialized-page plan".into());
    }
    let mut chosen = Vec::with_capacity(selected.len());
    let mut payload = 0usize;
    let mut selected_cost = 0u64;
    for (index, item) in raw.into_iter().enumerate() {
        if selected.contains(&((index + 1) as u64)) {
            selected_cost = selected_cost
                .checked_add(costs[index].json_bytes)
                .ok_or("selected cost overflow")?;
            payload = payload
                .checked_add(
                    item["text"]
                        .as_str()
                        .ok_or("governed document text missing")?
                        .len(),
                )
                .ok_or("governed payload size overflow")?;
            chosen.push(item);
        }
    }
    if selected_cost != planned.json_bytes || selected_cost > budget.max_json_bytes {
        return Err("serialized-page plan cost mismatch".into());
    }
    let count = chosen.len();
    result["structuredContent"]["qpage_selected_item_json_bytes"] = json!(selected_cost);
    result["structuredContent"]["qpage_envelope_reserved_json_bytes"] = json!(reserve);
    result["structuredContent"]["items"] = Value::Array(chosen);
    result["structuredContent"]["payload_bytes"] = json!(payload);
    result["structuredContent"]["qpage_deferred_items"] = json!(original_count - count);
    result["content"] = json!([{"type":"text","text":format!("CCOS Enterprise recalled {count} governed document(s)")}]);
    // Exact final serialization check, including the empty envelope. No
    // partial or oversized result succeeds even if the pure plan miscounts.
    // Self-measure the actual compact result, including the reported byte
    // count itself. Only the decimal length can vary, so this converges in
    // at most the representable digit count plus one.
    result["structuredContent"]["qpage_result_json_bytes"] = json!(0);
    for _ in 0..=20 {
        let n = count_json_bytes(&result, limit.bytes())?;
        if result["structuredContent"]["qpage_result_json_bytes"].as_u64() == Some(n as u64) {
            limit.check(&result)?;
            return Ok(result);
        }
        result["structuredContent"]["qpage_result_json_bytes"] = json!(n);
    }
    Err("result JSON byte receipt did not converge".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccos_enterprise_qpages::budget::plan_serialized;
    use ccos_enterprise_qpages::policy::VariantPolicy;
    use ccos_enterprise_qpages::{AdvancedQPageVariant, QPageRegistry};
    fn v() -> Value {
        let text_a = "é\n\"".repeat(256);
        let text_b = "preuve".to_string();
        json!({"content":[{"type":"text","text":"CCOS Enterprise recalled 2 governed document(s)"}],
            "structuredContent":{"tool":GOVERNED_DOCUMENT_RECALL_TOOL,"trust_policy":"verified_only","tenant":"acme",
              "generation":42,"ranking":"lexical_bm25","projection_sha256":"p","payload_bytes":text_a.len()+text_b.len(),
              "items":[{"asset_id":"a","text":text_a,"score":0.9,"evidence":["proof-a"]},
                       {"asset_id":"b","text":text_b,"score":0.1,"evidence":["proof-b"]}]}})
    }
    fn limit(n: usize) -> ResultJsonLimit {
        ResultJsonLimit::parse(Some(&json!(n))).unwrap().unwrap()
    }
    #[test]
    fn bounded_postselection_preserves_whole_ranked_items_over_mixed_escaped_payloads() {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        r.activate(AdvancedQPageVariant::CostBounded);
        p.permit(AdvancedQPageVariant::CostBounded);
        let mut seed = 0x9e3779b9_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        for scenario in 0..2000 {
            let count = (next() % 16) as usize;
            let items: Vec<_> = (0..count)
                .map(|i| {
                    json!({
                        "asset_id":format!("asset-{i}"),
                        "text":"é\n\"\u{0001}".repeat((next()%128) as usize+1),
                        "evidence":[format!("proof-{i}")],
                        "score":0.5
                    })
                })
                .collect();
            let payload: usize = items
                .iter()
                .map(|x| x["text"].as_str().unwrap().len())
                .sum();
            let result = json!({"content":[{"type":"text","text":format!("CCOS Enterprise recalled {count} governed document(s)")}],
                "structuredContent":{"tool":GOVERNED_DOCUMENT_RECALL_TOOL,"trust_policy":"verified_only","tenant":"acme",
                    "generation":scenario,"ranking":"lexical_bm25","projection_sha256":"p","payload_bytes":payload,"items":items}});
            let cap = (next() % 8192 + 100) as usize;
            let packed = pack_with_plan("acme", result.clone(), limit(cap), |pages, budget| {
                // Independent simple greedy oracle with exact same conservative costs.
                let mut selected = Vec::new();
                let mut used = 0_u128;
                for page in pages {
                    let bytes = u128::from(page.json_bytes);
                    if selected.len() < budget.max_pages
                        && used + bytes <= u128::from(budget.max_json_bytes)
                    {
                        used += bytes;
                        selected.push(page.id);
                    }
                }
                let actual = plan_serialized(&r, &p, pages, budget).unwrap();
                assert_eq!(actual.selected, selected);
                assert_eq!(u128::from(actual.json_bytes), used);
                Ok(actual)
            });
            if let Ok(packed) = packed {
                assert!(serde_json::to_vec(&packed).unwrap().len() <= cap);
                assert_eq!(
                    packed["structuredContent"]["qpage_result_json_bytes"],
                    json!(serde_json::to_vec(&packed).unwrap().len())
                );
                let before = result["structuredContent"]["items"].as_array().unwrap();
                let after = packed["structuredContent"]["items"].as_array().unwrap();
                let mut previous = 0;
                for item in after {
                    let i = before.iter().position(|old| old == item).unwrap();
                    assert!(i >= previous);
                    previous = i + 1;
                }
                assert_eq!(
                    packed["structuredContent"]["qpage_deferred_items"],
                    json!(before.len() - after.len())
                );
                assert_eq!(
                    packed["structuredContent"]["payload_bytes"],
                    json!(after
                        .iter()
                        .map(|i| i["text"].as_str().unwrap().len())
                        .sum::<usize>())
                );
                assert_eq!(
                    packed["structuredContent"]["generation"],
                    result["structuredContent"]["generation"]
                );
            }
        }
    }

    #[test]
    fn exact_result_budget_skips_large_whole_item_preserves_proof_and_scope() {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        r.activate(AdvancedQPageVariant::CostBounded);
        p.permit(AdvancedQPageVariant::CostBounded);
        let packed = |n| {
            pack_with_plan("acme", v(), limit(n), |pages, budget| {
                plan_serialized(&r, &p, pages, budget).map_err(|e| e.to_string())
            })
        };
        let full = packed(10000).unwrap();
        assert_eq!(
            full["structuredContent"]["items"],
            v()["structuredContent"]["items"]
        );
        let small = packed(850).unwrap();
        assert_eq!(
            small["structuredContent"]["items"],
            json!([v()["structuredContent"]["items"][1].clone()])
        );
        assert_eq!(small["structuredContent"]["generation"], 42);
        assert_eq!(small["structuredContent"]["payload_bytes"], 6);
        assert_eq!(small["structuredContent"]["qpage_deferred_items"], 1);
        assert!(serde_json::to_vec(&small).unwrap().len() <= 850);
        assert!(packed(1).is_err());
        assert!(pack_with_plan("other", v(), limit(10000), |_, _| panic!(
            "wrong scope must not reach planner"
        ))
        .is_err());
    }
}
