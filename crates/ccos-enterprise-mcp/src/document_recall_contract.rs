//! Stable tool identities, ceilings and MCP schemas shared by the two recall variants.

use crate::governed_context_tool::MAX_RESULT_JSON_BYTES;
use serde_json::{json, Value};

/// Tool name for ordinary governed text recall.
pub const GOVERNED_DOCUMENT_RECALL_TOOL: &str = "memory.document_recall";
/// Required read permission for both document recall tools.
pub const GOVERNED_DOCUMENT_RECALL_PERMISSION: &str = "memory.read";

pub(crate) const MAX_QUERY_BYTES: usize = 8192;
pub(crate) const MAX_K: u64 = 256;

/// MCP schema. The client supplies only text and ceilings: no spaces, no tenant, no policy.
pub fn governed_document_recall_tool_spec() -> Value {
    json!({
        "name": GOVERNED_DOCUMENT_RECALL_TOOL,
        "description": "Text recall over tenant-governed DocumentMemory (lexical BM25 by default; dense or fused only when the operator configured an encoder, reported in structuredContent.ranking). Spaces come from the durable bootstrap loadout; results must pass governed recall admission (verified assets only); scores never grant authority.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "minLength": 1, "maxLength": MAX_QUERY_BYTES },
                "k": { "type": "integer", "minimum": 1, "maximum": MAX_K },
                "context_max_items": { "type": "integer", "minimum": 1, "maximum": 256 },
                "context_max_payload_bytes": { "type": "integer", "minimum": 1, "maximum": 4194304 },
                "result_max_json_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_RESULT_JSON_BYTES }
            }
        }
    })
}

/// Tool name for the policy-enabled cost-bounded variant.
pub const GOVERNED_COST_BOUNDED_RECALL_TOOL: &str = "memory.document_recall_cost_bounded";

/// The durable tool identity fixes the variant, including during crash
/// settlement. No client-supplied variant label is accepted.
pub fn governed_cost_bounded_tool_spec() -> Value {
    let mut spec = governed_document_recall_tool_spec();
    spec["name"] = json!(GOVERNED_COST_BOUNDED_RECALL_TOOL);
    spec["description"]=json!("Experimental policy-enabled governed document recall with rank-preserving whole-item postselection within a compact JSON byte ceiling. Not a token count; verified-only trust and tenant loadout are unchanged.");
    spec["inputSchema"]["required"] = json!(["query", "result_max_json_bytes"]);
    spec
}
