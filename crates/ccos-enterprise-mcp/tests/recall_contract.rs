//! Both public paths must retain the same admitted input surface.
use ccos_enterprise_mcp::governed_document_recall::{
    governed_document_recall_tool_spec, GOVERNED_DOCUMENT_RECALL_PERMISSION,
    GOVERNED_DOCUMENT_RECALL_TOOL,
};
use ccos_enterprise_mcp::governed_qpage_result::{
    governed_cost_bounded_tool_spec, GOVERNED_COST_BOUNDED_RECALL_TOOL,
};
use serde_json::json;

#[test]
fn bounded_recall_only_adds_a_required_byte_ceiling_to_the_input_schema() {
    let ordinary = governed_document_recall_tool_spec();
    let bounded = governed_cost_bounded_tool_spec();
    assert_eq!(GOVERNED_DOCUMENT_RECALL_PERMISSION, "memory.read");
    assert_eq!(GOVERNED_DOCUMENT_RECALL_TOOL, "memory.document_recall");
    assert_eq!(
        GOVERNED_COST_BOUNDED_RECALL_TOOL,
        "memory.document_recall_cost_bounded"
    );
    assert_eq!(ordinary["name"], GOVERNED_DOCUMENT_RECALL_TOOL);
    assert_eq!(bounded["name"], GOVERNED_COST_BOUNDED_RECALL_TOOL);
    let mut schema = ordinary["inputSchema"].clone();
    assert_eq!(schema["required"], json!(["query"]));
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["result_max_json_bytes"]["maximum"],
        32 * 1024 * 1024
    );
    schema["required"] = json!(["query", "result_max_json_bytes"]);
    assert_eq!(bounded["inputSchema"], schema);
}
