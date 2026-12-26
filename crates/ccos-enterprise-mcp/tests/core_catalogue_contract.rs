//! # The contract with Core's catalogue
//!
//! `docs/` promises that Enterprise is the *governed edition* of CCOS, not a
//! subset of it. The way that promise rots is silent: Core grows a tool, the
//! translation table does not, and the capability becomes reachable only by
//! bypassing every gate Enterprise exists to impose. Nobody notices, because
//! nothing fails.
//!
//! This file is what fails. It asks a **live** `ccos_core` session for its
//! `tools/list` — not a copy of the list, not a constant checked in here — and
//! compares it with [`ccos_enterprise_mcp::CATALOGUE`]. A tool in Core that
//! this table does not mention is a hard error naming the tool, and so is a
//! table entry for a tool Core no longer has.
//!
//! When this test fails after a Core upgrade, the fix is never to edit the
//! expected list: it is to decide, explicitly, whether the new capability is
//! governed (give it an Enterprise name and a permission) or outside the
//! boundary (give it a reason). That decision is the point.
//!
//! ## Core's catalogue is feature-conditional, and so is the governed surface
//!
//! Core advertises **16** tools by default and a 17th, `octa_feedback`, only
//! when built with its `octasoma` feature. Workspace feature unification can
//! enable that feature even though Enterprise requests no Core defaults.
//! Check the separate recall strategy schema against the feedback tool and
//! pin the expected build in CI. The Enterprise table must exclude feedback
//! in both builds and govern exactly the same 16 tools.

use std::collections::BTreeSet;

use ccos_core::agent_session::AgentSession;
use ccos_enterprise_mcp::{governed_names, Disposition, CATALOGUE, OCTA_FEEDBACK};
use serde_json::{json, Value};

/// Ask Core what it advertises, through the same entry point a client uses.
fn core_catalogue() -> (BTreeSet<String>, bool) {
    let mut session = AgentSession::new();
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": null
    });
    let response = ccos_core::mcp::handle(&mut session, &request).expect("Core answers tools/list");
    let tools = response
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("tools/list returns a tools array");
    // Core independently gates the recall strategy and the feedback entry.
    let recall = tools
        .iter()
        .find(|t| t["name"] == "recall")
        .expect("recall");
    let octasoma = recall["inputSchema"]["properties"]["strategy"]["enum"]
        .as_array()
        .expect("recall strategy enum")
        .iter()
        .any(|s| s == "octa-semantic");
    let names: BTreeSet<_> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("named Core tool").to_owned())
        .collect();
    assert_eq!(names.len(), tools.len(), "duplicate Core tool");
    (names, octasoma)
}

#[test]
fn catalogue_covers_every_core_tool() {
    let (core, octasoma) = core_catalogue();
    assert!(
        !core.is_empty(),
        "Core advertised no tools at all — the contract cannot be checked"
    );

    let table: BTreeSet<String> = CATALOGUE.iter().map(|t| t.core.to_string()).collect();

    let missing: Vec<&String> = core.difference(&table).collect();
    assert!(
        missing.is_empty(),
        "Core advertises {missing:?}, which the Enterprise translation table \
         does not mention. Do NOT add them to an expected list — decide, in \
         ccos-enterprise-mcp::CATALOGUE, whether each is governed (Enterprise \
         name + permission) or outside the boundary (with a reason). A Core \
         capability unreachable through Enterprise is the drift this test exists \
         to stop."
    );

    // A *governed* entry for a tool Core does not advertise is a defect: the
    // front door would offer a capability that is not there. A standing
    // *exclusion* for an absent tool is not — it is a decision held in advance,
    // and it is what stops a feature flag from quietly widening the surface.
    let governed_but_absent: Vec<&str> = CATALOGUE
        .iter()
        .filter(|t| matches!(t.disposition, Disposition::Governed { .. }))
        .map(|t| t.core)
        .filter(|c| !core.contains(*c))
        .collect();
    assert!(
        governed_but_absent.is_empty(),
        "the table governs {governed_but_absent:?}, which Core does not advertise \
         — the front door would offer a capability that does not exist"
    );

    let excluded_and_absent: Vec<&str> = CATALOGUE
        .iter()
        .filter(|t| matches!(t.disposition, Disposition::OutsideBoundary { .. }))
        .map(|t| t.core)
        .filter(|c| !core.contains(*c))
        .collect();
    let expected_absent = if octasoma {
        vec![]
    } else {
        vec![OCTA_FEEDBACK]
    };
    assert_eq!(excluded_and_absent, expected_absent);
}

/// The catalogue's *size* is asserted separately and deliberately: a table that
/// grew and a Core that grew by the same tool would keep the test above green
/// while this one records that the surface changed at all.
#[test]
fn the_governed_surface_is_the_size_it_is_documented_to_be() {
    let (core, octasoma) = core_catalogue();
    assert_eq!(core.contains(OCTA_FEEDBACK), octasoma);
    assert_eq!(
        core.len(),
        16 + usize::from(octasoma),
        "Core tools: {core:?}"
    );
    if let Some(expected) = std::env::var_os("CCOS_TEST_CORE_TOOLS") {
        assert_eq!(
            core.len().to_string(),
            expected.to_str().expect("UTF-8 tool count")
        );
    }
    assert_eq!(CATALOGUE.len(), 17, "16 governed + 1 excluded");
    assert_eq!(
        governed_names().len(),
        16,
        "16 governed, 1 deliberately outside the boundary"
    );
    let outside: Vec<&str> = CATALOGUE
        .iter()
        .filter(|t| matches!(t.disposition, Disposition::OutsideBoundary { .. }))
        .map(|t| t.core)
        .collect();
    assert_eq!(outside, vec![OCTA_FEEDBACK]);
}

/// Every Core tool this table claims to govern must actually be *callable* on
/// Core — a table entry that translates to a `tools/call` Core rejects as
/// unknown would turn a governed capability into a 500 at the far end.
#[test]
fn every_governed_tool_is_one_core_will_answer() {
    let (core, _) = core_catalogue();
    for tool in CATALOGUE {
        if let Disposition::Governed { .. } = tool.disposition {
            assert!(
                core.contains(tool.core),
                "the table governs {:?}, which Core does not advertise",
                tool.core
            );
        }
    }
}
