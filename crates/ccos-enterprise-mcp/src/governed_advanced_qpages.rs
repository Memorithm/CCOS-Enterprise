//! Operator-pinned QPage metadata, composed with actual verified provider
//! sources. The temporal/causal/hierarchical algorithms are the native QPage
//! implementations; this adapter handles only admission and query contracts.
use crate::governed_context_tool::{ResultJsonLimit, MAX_RESULT_JSON_BYTES};
use ccos_enterprise_memory::MemoryAssetId;
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_qpages::AdvancedQPageVariant;
use ccos_enterprise_qpages::{
    causal,
    connections::{Authority, ProofPin, Scope},
    hierarchy,
    served_evidence::{self, EvidenceIndex, Inputs, Kind},
    temporal,
};
use ccos_enterprise_runtime::Deployment;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const TEMPORAL_TOOL: &str = "memory.qpage_temporal";
pub const CAUSAL_TOOL: &str = "memory.qpage_causal_chain";
pub const HIERARCHICAL_TOOL: &str = "memory.qpage_hierarchical";
pub const ADVANCED_TOOLS: [&str; 3] = [TEMPORAL_TOOL, CAUSAL_TOOL, HIERARCHICAL_TOOL];
pub fn advanced_kind(tool: &str) -> Option<Kind> {
    match tool {
        TEMPORAL_TOOL => Some(Kind::Temporal),
        CAUSAL_TOOL => Some(Kind::Causal),
        HIERARCHICAL_TOOL => Some(Kind::Hierarchical),
        _ => None,
    }
}

pub fn advanced_variant(kind: Kind) -> AdvancedQPageVariant {
    match kind {
        Kind::Temporal => AdvancedQPageVariant::TemporalWindowed,
        Kind::Causal => AdvancedQPageVariant::CausalChain,
        Kind::Hierarchical => AdvancedQPageVariant::Hierarchical,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporalWire {
    id: u64,
    claim: u64,
    valid_from: i64,
    valid_until: Option<i64>,
    recorded_from: i64,
    recorded_until: Option<i64>,
    proof: ProofPin,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventWire {
    id: u64,
    time: i64,
}
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RelationWire {
    ObservedSupport,
    ObservedObjection,
    Hypothetical,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeWire {
    id: u64,
    source: u64,
    target: u64,
    relation: RelationWire,
    cost: u64,
    proof: ProofPin,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageWire {
    id: u64,
    group: u64,
    proof: ProofPin,
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvancedWire {
    #[serde(default)]
    temporal: Vec<TemporalWire>,
    #[serde(default)]
    events: Vec<EventWire>,
    #[serde(default)]
    edges: Vec<EdgeWire>,
    #[serde(default)]
    hierarchy: Vec<PageWire>,
}

pub struct AdvancedCatalog {
    index: EvidenceIndex,
    dictionary: BTreeMap<String, u32>,
}
fn known_proof(known: &BTreeMap<ProofPin, MemoryAssetId>, pin: ProofPin) -> Result<(), String> {
    if known.contains_key(&pin) {
        Ok(())
    } else {
        Err("advanced QPage names unknown proof pin".into())
    }
}
impl AdvancedCatalog {
    pub fn from_wire(
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        scope: Scope,
        authority: &Authority<'_>,
        known: &BTreeMap<ProofPin, MemoryAssetId>,
        wire: AdvancedWire,
    ) -> Result<Self, String> {
        if wire.temporal.len() > served_evidence::MAX_PAGES
            || wire.hierarchy.len() > served_evidence::MAX_PAGES
            || wire.events.len() > served_evidence::MAX_PAGES
            || wire.edges.len() > served_evidence::MAX_EDGES
        {
            return Err("advanced QPage input ceiling exceeded".into());
        }
        let mut inputs = Inputs::default();
        let mut seen = BTreeSet::new();
        for p in wire.temporal {
            known_proof(known, p.proof)?;
            if p.id == 0
                || p.claim == 0
                || !seen.insert(p.id)
                || p.valid_until.is_some_and(|end| end <= p.valid_from)
                || p.recorded_until.is_some_and(|end| end <= p.recorded_from)
            {
                return Err("invalid temporal QPage metadata".into());
            }
            if authority.proofs.contains(&p.proof) {
                inputs.temporal.push(served_evidence::TemporalInput {
                    page: temporal::TemporalPage {
                        id: p.id,
                        claim: p.claim,
                        valid: temporal::Interval {
                            from: p.valid_from,
                            until: p.valid_until,
                        },
                        recorded: temporal::Interval {
                            from: p.recorded_from,
                            until: p.recorded_until,
                        },
                    },
                    proof: p.proof,
                });
            }
        }
        let mut events = BTreeMap::new();
        for e in wire.events {
            if e.id == 0 || events.insert(e.id, e.time).is_some() {
                return Err("duplicate or invalid causal event identity".into());
            }
        }
        let mut seen = BTreeSet::new();
        let mut admitted_events = BTreeSet::new();
        let mut evidence_ids = BTreeMap::new();
        for e in wire.edges {
            known_proof(known, e.proof)?;
            if e.id == 0
                || e.cost == 0
                || !seen.insert(e.id)
                || !matches!((events.get(&e.source),events.get(&e.target)),(Some(a),Some(b)) if a<b)
            {
                return Err("invalid or non-time-ordered causal evidence edge".into());
            }
            if authority.proofs.contains(&e.proof) {
                let next = evidence_ids.len() as u64 + 1;
                let evidence = *evidence_ids.entry(e.proof).or_insert(next);
                admitted_events.insert(e.source);
                admitted_events.insert(e.target);
                inputs.causal_edges.push(served_evidence::CausalInput {
                    edge: causal::Edge {
                        id: e.id,
                        source: e.source,
                        target: e.target,
                        evidence,
                        relation: match e.relation {
                            RelationWire::ObservedSupport => causal::Relation::ObservedSupport,
                            RelationWire::ObservedObjection => causal::Relation::ObservedObjection,
                            RelationWire::Hypothetical => causal::Relation::Hypothetical,
                        },
                        cost: e.cost,
                    },
                    proof: e.proof,
                });
            }
        }
        inputs.causal_events = admitted_events
            .into_iter()
            .map(|id| causal::Event {
                id,
                time: events[&id],
            })
            .collect();
        let mut seen = BTreeSet::new();
        let mut pages = Vec::new();
        let mut request = BTreeSet::new();
        for p in wire.hierarchy {
            known_proof(known, p.proof)?;
            if p.id == 0 || !seen.insert(p.id) {
                return Err("invalid hierarchy page identity".into());
            }
            if authority.proofs.contains(&p.proof) {
                let source = known[&p.proof].clone();
                request.insert(source.clone());
                pages.push((p, source));
            }
        }
        // Never trust a client-supplied term list or lossy hash IDs. Compute
        // exact lexical terms from the already-selected verified sources.
        let terms = if request.is_empty() {
            BTreeMap::new()
        } else {
            store
                .recovered()
                .verified_asset_terms(store.tenant(), scope.provider_image, &request)
                .map_err(|e| e.to_string())?
        };
        let dictionary: BTreeMap<String, u32> = terms
            .values()
            .flat_map(|terms| terms.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .enumerate()
            .map(|(i, term)| (term, (i + 1) as u32))
            .collect();
        let mut hash = Sha256::new();
        hash.update(b"ccos.enterprise.qpage/core-bm25-tokenizer-v1\0");
        hash.update(serde_json::to_vec(&dictionary).map_err(|e| e.to_string())?);
        inputs.tokenizer = hash.finalize().into();
        let mut term_count = 0usize;
        for (p, asset) in pages {
            let exact_terms = terms.get(&asset).ok_or("hierarchy source lost admission")?;
            term_count = term_count
                .checked_add(exact_terms.len())
                .ok_or("hierarchical terms overflow")?;
            if term_count > served_evidence::MAX_TERMS {
                return Err("hierarchy duplicated page terms exceed ceiling".into());
            }
            inputs
                .hierarchical
                .push(served_evidence::HierarchicalInput {
                    page: hierarchy::Page {
                        id: p.id,
                        group: p.group,
                        terms: exact_terms.iter().map(|term| dictionary[term]).collect(),
                    },
                    proof: p.proof,
                });
        }
        let index = deployment
            .open_evidence_qpages(store.tenant(), scope, authority, inputs)
            .map_err(|e| format!("advanced QPage index: {e:?}"))?;
        Ok(Self { index, dictionary })
    }
    pub fn has(&self, kind: Kind) -> bool {
        self.index.has(kind)
    }
    pub fn plan(
        &self,
        deployment: &Deployment,
        store: &ProviderGenerationStore,
        authority: &Authority<'_>,
        args: &AdvancedArguments,
    ) -> Result<Value, String> {
        let terms;
        let query = match &args.query {
            Request::Temporal {
                valid_at,
                known_at,
                max_matches,
            } => served_evidence::Query::Temporal {
                valid_at: *valid_at,
                known_at: *known_at,
                max_matches: *max_matches,
            },
            Request::Causal {
                source,
                target,
                budget,
            } => served_evidence::Query::Causal {
                source: *source,
                target: *target,
                budget: *budget,
            },
            Request::Hierarchical { query, k, limits } => {
                let exact = ccos_core::retrieval::bm25_tokenize(query)
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                if exact.len() > 128 {
                    return Err("too many hierarchical query terms".into());
                }
                terms = exact
                    .iter()
                    .filter_map(|term| {
                        self.dictionary
                            .get(term)
                            .map(|id| hierarchy::QueryTerm { id: *id, weight: 1 })
                    })
                    .collect::<Vec<_>>();
                served_evidence::Query::Hierarchical {
                    terms: &terms,
                    k: *k,
                    limits: *limits,
                }
            }
        };
        let selected = deployment
            .plan_evidence_qpages(store.tenant(), &self.index, authority, query)
            .map_err(|e| format!("advanced QPage query: {e:?}"))?;
        let result = json!({"content":[{"type":"text","text":"CCOS governed evidence references (not a causal or truth verdict)"}],"structuredContent":{"tenant":store.tenant().as_str(),"provider_generation":authority.scope.provider_generation,"provider_image_sha256":authority.scope.provider_image,"projection_sha256":authority.scope.projection,"plan":selected,"scope":"verified_evidence_references_only"}});
        args.limit.check(&result)?;
        Ok(result)
    }
}

#[derive(Debug)]
enum Request {
    Temporal {
        valid_at: i64,
        known_at: i64,
        max_matches: usize,
    },
    Causal {
        source: u64,
        target: u64,
        budget: causal::Budget,
    },
    Hierarchical {
        query: String,
        k: usize,
        limits: hierarchy::QueryLimits,
    },
}
#[derive(Debug)]
pub struct AdvancedArguments {
    query: Request,
    limit: ResultJsonLimit,
}
pub fn parse_advanced_arguments(kind: Kind, args: &Value) -> Result<AdvancedArguments, String> {
    let obj = args
        .as_object()
        .ok_or("advanced QPage arguments must be object")?;
    let allowed: &[&str] = match kind {
        Kind::Temporal => &[
            "valid_at",
            "known_at",
            "max_matches",
            "result_max_json_bytes",
        ],
        Kind::Causal => &[
            "source",
            "target",
            "max_hops",
            "max_examined_edges",
            "max_states",
            "result_max_json_bytes",
        ],
        Kind::Hierarchical => &[
            "query",
            "k",
            "max_nodes",
            "max_leaves",
            "result_max_json_bytes",
        ],
    };
    if obj.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("unknown advanced QPage argument".into());
    }
    let u = |key: &str, min: u64, max: u64| -> Result<u64, String> {
        obj.get(key)
            .and_then(Value::as_u64)
            .filter(|v| *v >= min && *v <= max)
            .ok_or_else(|| format!("invalid {key}"))
    };
    let i = |key: &str| -> Result<i64, String> {
        obj.get(key)
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("invalid {key}"))
    };
    let query = match kind {
        Kind::Temporal => Request::Temporal {
            valid_at: i("valid_at")?,
            known_at: i("known_at")?,
            max_matches: u("max_matches", 1, 256)? as usize,
        },
        Kind::Causal => Request::Causal {
            source: u("source", 1, u64::MAX)?,
            target: u("target", 1, u64::MAX)?,
            budget: causal::Budget {
                max_hops: u("max_hops", 1, 32)? as usize,
                max_examined_edges: u("max_examined_edges", 1, served_evidence::MAX_EDGES as u64)?
                    as usize,
                max_states: u("max_states", 1, served_evidence::MAX_EDGES as u64)? as usize,
            },
        },
        Kind::Hierarchical => Request::Hierarchical {
            query: obj
                .get("query")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty() && s.len() <= 8192)
                .ok_or("invalid hierarchical query")?
                .to_owned(),
            k: u("k", 1, 256)? as usize,
            limits: hierarchy::QueryLimits {
                query_terms: 128,
                results: 256,
                nodes: u("max_nodes", 1, (served_evidence::MAX_PAGES * 2) as u64)? as usize,
                leaves: u("max_leaves", 1, served_evidence::MAX_PAGES as u64)? as usize,
            },
        },
    };
    Ok(AdvancedArguments {
        query,
        limit: ResultJsonLimit::parse(obj.get("result_max_json_bytes"))?
            .ok_or("result byte limit required")?,
    })
}
pub fn advanced_tool_spec(name: &str) -> Value {
    let kind = advanced_kind(name).expect("fixed tool catalogue");
    let positive = |max: u64| json!({"type":"integer","minimum":1,"maximum":max});
    let mut properties = match kind {
        Kind::Temporal => {
            json!({"valid_at":{"type":"integer"},"known_at":{"type":"integer"},"max_matches":positive(256)})
        }
        Kind::Causal => {
            json!({"source":positive(u64::MAX),"target":positive(u64::MAX),"max_hops":positive(32),"max_examined_edges":positive(served_evidence::MAX_EDGES as u64),"max_states":positive(served_evidence::MAX_EDGES as u64)})
        }
        Kind::Hierarchical => {
            json!({"query":{"type":"string","minLength":1,"maxLength":8192},"k":positive(256),"max_nodes":positive((served_evidence::MAX_PAGES*2) as u64),"max_leaves":positive(served_evidence::MAX_PAGES as u64)})
        }
    };
    properties["result_max_json_bytes"] = positive(MAX_RESULT_JSON_BYTES as u64);
    let required: Vec<_> = properties
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    json!({"name":name,"description":"Read-only QPage evidence reference planning from explicitly pinned current sources. No truth, causal discovery, source access or model update is implied.","inputSchema":{"type":"object","additionalProperties":false,"required":required,"properties":properties}})
}
