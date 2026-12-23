//! Enterprise-local served governed-context capability.
//!
//! This tool is intentionally not a Core translation. `memory.recall` keeps its
//! historical Core contract; `memory.context` is the explicit Enterprise path
//! that uses reconstructed provider data plus Enterprise governance.

use ccos_enterprise_runtime::Deployment;
use serde_json::{json, Value};

/// Explicit caller ceiling on the compact JSON MCP result value, excluding
/// the JSON-RPC envelope and newline. This is not a token count or memory cap.
pub const MAX_RESULT_JSON_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultJsonLimit(usize);

impl ResultJsonLimit {
    pub fn parse(value: Option<&Value>) -> Result<Option<Self>, String> {
        match value {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .filter(|&n| (1..=MAX_RESULT_JSON_BYTES as u64).contains(&n))
                .map(|n| Some(Self(n as usize)))
                .ok_or_else(|| {
                    format!(
                        "result_max_json_bytes must be an integer in 1..={MAX_RESULT_JSON_BYTES}"
                    )
                }),
        }
    }

    pub const fn bytes(self) -> usize {
        self.0
    }

    /// Check the exact compact serialization without allocating a second
    /// result-sized buffer. A failure returns no truncated payload or citation.
    pub fn check(self, result: &Value) -> Result<(), String> {
        count_json_bytes(result, self.0).map(|_| ())
    }
}

/// Exact compact MCP result serialization length, not an estimate of tokens.
pub(crate) fn count_json_bytes(result: &Value, ceiling: usize) -> Result<usize, String> {
    struct Counter {
        remaining: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.remaining = self
                .remaining
                .checked_sub(data.len())
                .ok_or_else(|| std::io::Error::other("result JSON byte limit exceeded"))?;
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter { remaining: ceiling };
    serde_json::to_writer(&mut counter, result).map_err(|error| {
        format!("governed MCP result exceeds JSON budget or could not be serialized: {error}")
    })?;
    Ok(ceiling - counter.remaining)
}

pub const GOVERNED_CONTEXT_TOOL: &str = "memory.context";
pub const GOVERNED_CONTEXT_PERMISSION: &str = "memory.read";

pub fn govern_governed_context(deployment: &mut Deployment) {
    deployment.govern_tool(GOVERNED_CONTEXT_TOOL, GOVERNED_CONTEXT_PERMISSION);
}

/// MCP schema for the read-only governed context tool.
///
/// The caller supplies only an embedding and optional resource ceilings. Memory
/// spaces and trust policy are not client-controlled: the server derives the
/// bootstrap loadout from durable governance and requires verified assets.
pub fn governed_context_tool_spec() -> Value {
    json!({
        "name": GOVERNED_CONTEXT_TOOL,
        "description": "Retrieve verified, tenant-governed semantic memory as a bounded structured context. Spaces come from the durable bootstrap loadout; similarity never grants authority.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["embedding"],
            "properties": {
                "embedding": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8192,
                    "items": { "type": "number" }
                },
                "recall_max_items": { "type": "integer", "minimum": 1, "maximum": 1024 },
                "recall_max_shortlist": { "type": "integer", "minimum": 1, "maximum": 8192 },
                "recall_max_payload_bytes": { "type": "integer", "minimum": 1, "maximum": 16777216 },
                "context_max_items": { "type": "integer", "minimum": 1, "maximum": 256 },
                "context_max_payload_bytes": { "type": "integer", "minimum": 1, "maximum": 4194304 },
                "result_max_json_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_RESULT_JSON_BYTES }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccos_enterprise_auth::AuthStrength;
    use ccos_enterprise_gateway::{classify, Disposition, GatewayRequest};
    use ccos_enterprise_runtime::{actor, request, Call, Outcome, TenantState};

    #[test]
    fn exact_result_budget_includes_escaping_utf8_numeric_arrays_and_metadata() {
        let v = json!({"content":[{"type":"text","text":"é\n\""}],
            "structuredContent":{"payload":[0,1,127,255],"evidence":["a","éclair"]}});
        let n = serde_json::to_vec(&v).unwrap().len();
        assert!(ResultJsonLimit::parse(Some(&json!(n)))
            .unwrap()
            .unwrap()
            .check(&v)
            .is_ok());
        assert!(ResultJsonLimit::parse(Some(&json!(n - 1)))
            .unwrap()
            .unwrap()
            .check(&v)
            .is_err());
        assert_eq!(ResultJsonLimit::parse(None).unwrap(), None);
        for bad in [
            json!(0),
            json!(MAX_RESULT_JSON_BYTES + 1),
            json!(-1),
            json!("5"),
            json!(null),
        ] {
            assert!(ResultJsonLimit::parse(Some(&bad)).is_err());
        }
    }

    #[test]
    fn capability_crosses_gateway_only_under_the_existing_memory_namespace() {
        let request = GatewayRequest {
            tenant: "acme".into(),
            actor: "alice".into(),
            tool: GOVERNED_CONTEXT_TOOL.into(),
            request_id: "context-1".into(),
        };
        assert_eq!(classify(&request), Disposition::Forward);
    }

    #[test]
    fn capability_uses_existing_memory_read_permission() {
        let mut deployment = Deployment::new();
        deployment.add_role("reader", &[GOVERNED_CONTEXT_PERMISSION]);
        govern_governed_context(&mut deployment);
        let mut tenant = TenantState::new(100);
        tenant.allow_model("model");
        deployment.add_tenant("memorithm", "acme", tenant);
        deployment.assign("memorithm", "alice", "reader");
        let identity = actor("memorithm", "alice", AuthStrength::Token);
        let request = request("acme", "alice", GOVERNED_CONTEXT_TOOL, "context-1");
        assert!(matches!(
            deployment.admit(Call {
                actor: &identity,
                request: &request,
                model: "model",
                cost_tokens: 1,
                variant: None,
                justification: None,
            }),
            Outcome::Forwarded
        ));
    }
}
