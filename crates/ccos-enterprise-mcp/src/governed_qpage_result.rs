//! Public contract for the cost-bounded variant of governed document recall.
use crate::document_recall_contract::governed_document_recall_tool_spec;
pub use crate::document_recall_contract::GOVERNED_COST_BOUNDED_RECALL_TOOL;
pub use crate::governed_recall_packing::pack_governed_cost_bounded_result;
use serde_json::{json, Value};

/// The durable tool identity fixes the variant, including during crash
/// settlement. No client-supplied variant label is accepted.
pub fn governed_cost_bounded_tool_spec() -> Value {
    let mut spec = governed_document_recall_tool_spec();
    spec["name"] = json!(GOVERNED_COST_BOUNDED_RECALL_TOOL);
    spec["description"]=json!("Experimental policy-enabled governed document recall with rank-preserving whole-item postselection within a compact JSON byte ceiling. Not a token count; verified-only trust and tenant loadout are unchanged.");
    spec["inputSchema"]["required"] = json!(["query", "result_max_json_bytes"]);
    spec
}
