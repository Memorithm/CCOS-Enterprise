//! Composition of the existing QPage primitives over already-admitted evidence
//! metadata. A host pins provider image, source identity and tokenizer. The
//! index returns references only, not causal truth or permission to load data.
use crate::connections::{Authority, Digest, ProofPin, Scope};
use crate::policy::VariantPolicy;
use crate::{causal, hierarchy, temporal, QPageRegistry};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PAGES: usize = 131_072;
pub const MAX_EDGES: usize = 250_000;
pub const MAX_TERMS: usize = 1_000_000;

pub struct TemporalInput {
    pub page: temporal::TemporalPage,
    pub proof: ProofPin,
}
pub struct CausalInput {
    pub edge: causal::Edge,
    pub proof: ProofPin,
}
pub struct HierarchicalInput {
    pub page: hierarchy::Page,
    pub proof: ProofPin,
}
#[derive(Default)]
pub struct Inputs {
    pub temporal: Vec<TemporalInput>,
    pub causal_events: Vec<causal::Event>,
    pub causal_edges: Vec<CausalInput>,
    pub hierarchical: Vec<HierarchicalInput>,
    pub tokenizer: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Temporal,
    Causal,
    Hierarchical,
}

pub enum Query<'a> {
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
        terms: &'a [hierarchy::QueryTerm],
        k: usize,
        limits: hierarchy::QueryLimits,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceHit {
    pub id: u64,
    pub proof: ProofPin,
    pub score: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Path {
    pub cost: u64,
    pub edges: Vec<EvidenceHit>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResultPlan {
    Temporal {
        hits: Vec<EvidenceHit>,
        multiple_records: Vec<u64>,
    },
    Causal {
        support: Option<Path>,
        objection: Option<Path>,
    },
    Hierarchical {
        hits: Vec<EvidenceHit>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    ScopeMismatch,
    InvalidInput,
    SourceWithdrawn,
    NotConfigured,
    Temporal(temporal::TemporalError),
    Causal(causal::Error),
    Hierarchy(hierarchy::Error),
}

pub struct EvidenceIndex {
    scope: Scope,
    tokenizer: Digest,
    admitted: BTreeSet<ProofPin>,
    temporal: Option<(temporal::TemporalIndex, BTreeMap<u64, ProofPin>)>,
    causal: Option<(causal::CausalIndex, BTreeMap<u64, ProofPin>)>,
    hierarchical: Option<(hierarchy::Hierarchy, BTreeMap<u64, ProofPin>)>,
}
fn proof_insert(
    map: &mut BTreeMap<u64, ProofPin>,
    id: u64,
    proof: ProofPin,
    allowed: &BTreeSet<ProofPin>,
) -> Result<(), Error> {
    if id == 0 || !allowed.contains(&proof) || map.insert(id, proof).is_some() {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn hit(map: &BTreeMap<u64, ProofPin>, id: u64, score: Option<u64>) -> Result<EvidenceHit, Error> {
    Ok(EvidenceHit {
        id,
        proof: *map.get(&id).ok_or(Error::InvalidInput)?,
        score,
    })
}
impl EvidenceIndex {
    pub fn build(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        authority: &Authority<'_>,
        inputs: Inputs,
    ) -> Result<Self, Error> {
        if scope != authority.scope
            || scope.tenant == [0; 32]
            || scope.projection == [0; 32]
            || scope.provider_image == [0; 32]
        {
            return Err(Error::ScopeMismatch);
        }
        if inputs.temporal.len() > MAX_PAGES
            || inputs.hierarchical.len() > MAX_PAGES
            || inputs.causal_events.len() > MAX_PAGES
            || inputs.causal_edges.len() > MAX_EDGES
        {
            return Err(Error::InvalidInput);
        }
        let mut admitted = BTreeSet::new();
        let temporal_scope = temporal::Scope {
            tenant_identity: scope.tenant,
            projection_identity: scope.projection,
        };
        let time = if inputs.temporal.is_empty() {
            None
        } else {
            let mut ids = BTreeMap::new();
            let mut pages = Vec::new();
            for i in inputs.temporal {
                proof_insert(&mut ids, i.page.id, i.proof, authority.proofs)?;
                admitted.insert(i.proof);
                pages.push(i.page);
            }
            Some((
                temporal::TemporalIndex::build(registry, policy, temporal_scope, &pages, MAX_PAGES)
                    .map_err(Error::Temporal)?,
                ids,
            ))
        };
        let causal = if inputs.causal_edges.is_empty() {
            None
        } else {
            let mut ids = BTreeMap::new();
            let mut edges = Vec::new();
            for i in inputs.causal_edges {
                proof_insert(&mut ids, i.edge.id, i.proof, authority.proofs)?;
                admitted.insert(i.proof);
                edges.push(i.edge);
            }
            let causal_scope = causal::Scope {
                tenant_identity: scope.tenant,
                projection_identity: scope.projection,
            };
            Some((
                causal::CausalIndex::new(
                    registry,
                    policy,
                    causal_scope,
                    &inputs.causal_events,
                    &edges,
                    causal::Limits {
                        events: MAX_PAGES,
                        edges: MAX_EDGES,
                    },
                )
                .map_err(Error::Causal)?,
                ids,
            ))
        };
        let hierarchical = if inputs.hierarchical.is_empty() {
            None
        } else {
            if inputs.tokenizer == [0; 32] {
                return Err(Error::InvalidInput);
            }
            let mut ids = BTreeMap::new();
            let mut pages = Vec::new();
            for i in inputs.hierarchical {
                proof_insert(&mut ids, i.page.id, i.proof, authority.proofs)?;
                admitted.insert(i.proof);
                pages.push(i.page);
            }
            let hierarchy_scope = hierarchy::Scope {
                tenant_identity: scope.tenant,
                projection_identity: scope.projection,
                tokenizer_identity: inputs.tokenizer,
            };
            Some((
                hierarchy::Hierarchy::build(
                    registry,
                    policy,
                    hierarchy_scope,
                    pages,
                    hierarchy::Limits {
                        pages: MAX_PAGES,
                        terms: MAX_TERMS,
                        terms_per_page: 4096,
                    },
                )
                .map_err(Error::Hierarchy)?,
                ids,
            ))
        };
        Ok(Self {
            scope,
            tokenizer: inputs.tokenizer,
            admitted,
            temporal: time,
            causal,
            hierarchical,
        })
    }
    pub fn has(&self, kind: Kind) -> bool {
        match kind {
            Kind::Temporal => self.temporal.is_some(),
            Kind::Causal => self.causal.is_some(),
            Kind::Hierarchical => self.hierarchical.is_some(),
        }
    }
    pub fn query(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        query: Query<'_>,
    ) -> Result<ResultPlan, Error> {
        if self.scope != authority.scope {
            return Err(Error::ScopeMismatch);
        }
        if !self.admitted.is_subset(authority.proofs) {
            return Err(Error::SourceWithdrawn);
        }
        match query {
            Query::Temporal {
                valid_at,
                known_at,
                max_matches,
            } => {
                let (index, ids) = self.temporal.as_ref().ok_or(Error::NotConfigured)?;
                if max_matches == 0 || max_matches > 256 {
                    return Err(Error::InvalidInput);
                }
                let scope = temporal::Scope {
                    tenant_identity: self.scope.tenant,
                    projection_identity: self.scope.projection,
                };
                let selected = index
                    .select(registry, policy, scope, valid_at, known_at, max_matches)
                    .map_err(Error::Temporal)?;
                Ok(ResultPlan::Temporal {
                    hits: selected
                        .ids
                        .into_iter()
                        .map(|id| hit(ids, id, None))
                        .collect::<Result<_, _>>()?,
                    multiple_records: selected.multiple_records,
                })
            }
            Query::Causal {
                source,
                target,
                budget,
            } => {
                let (index, ids) = self.causal.as_ref().ok_or(Error::NotConfigured)?;
                if budget.max_examined_edges > MAX_EDGES || budget.max_states > MAX_EDGES {
                    return Err(Error::InvalidInput);
                }
                let scope = causal::Scope {
                    tenant_identity: self.scope.tenant,
                    projection_identity: self.scope.projection,
                };
                let selected = index
                    .query(registry, policy, scope, source, target, budget)
                    .map_err(Error::Causal)?;
                let path = |p: causal::Candidate| -> Result<Path, Error> {
                    Ok(Path {
                        cost: p.cost,
                        edges: p
                            .edge_ids
                            .into_iter()
                            .map(|id| hit(ids, id, None))
                            .collect::<Result<_, _>>()?,
                    })
                };
                Ok(ResultPlan::Causal {
                    support: selected.support_candidate.map(path).transpose()?,
                    objection: selected.objection_candidate.map(path).transpose()?,
                })
            }
            Query::Hierarchical { terms, k, limits } => {
                let (index, ids) = self.hierarchical.as_ref().ok_or(Error::NotConfigured)?;
                if k == 0
                    || k > 256
                    || limits.query_terms > 128
                    || limits.results > 256
                    || limits.nodes > MAX_PAGES * 2
                    || limits.leaves > MAX_PAGES
                {
                    return Err(Error::InvalidInput);
                }
                let scope = hierarchy::Scope {
                    tenant_identity: self.scope.tenant,
                    projection_identity: self.scope.projection,
                    tokenizer_identity: self.tokenizer,
                };
                let selected = index
                    .search(registry, policy, scope, terms, k, limits)
                    .map_err(Error::Hierarchy)?;
                Ok(ResultPlan::Hierarchical {
                    hits: selected
                        .hits
                        .into_iter()
                        .map(|h| hit(ids, h.id, Some(h.score)))
                        .collect::<Result<_, _>>()?,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdvancedQPageVariant;
    fn pin(n: u8) -> ProofPin {
        ProofPin {
            evidence: [n; 32],
            family: [n + 50; 32],
        }
    }
    #[test]
    fn composed_native_qpages_preserve_temporal_versions_objections_and_exact_rank() {
        let scope = Scope {
            tenant: [1; 32],
            checkpoint: [2; 32],
            projection: [3; 32],
            provider_image: [4; 32],
            provider_generation: 1,
            expert_count: 25_000,
        };
        let mut allowed = BTreeSet::from([pin(10), pin(11), pin(12)]);
        let a = Authority {
            scope,
            proofs: &allowed,
        };
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        for v in [
            AdvancedQPageVariant::TemporalWindowed,
            AdvancedQPageVariant::CausalChain,
            AdvancedQPageVariant::Hierarchical,
        ] {
            r.activate(v);
            p.permit(v);
        }
        let time = |id, known_from, known_to, proof| TemporalInput {
            page: temporal::TemporalPage {
                id,
                claim: 1,
                valid: temporal::Interval {
                    from: 0,
                    until: None,
                },
                recorded: temporal::Interval {
                    from: known_from,
                    until: known_to,
                },
            },
            proof,
        };
        let edge = |id, source, target, relation, proof| CausalInput {
            edge: causal::Edge {
                id,
                source,
                target,
                evidence: id,
                relation,
                cost: 1,
            },
            proof,
        };
        let page = |id, terms, proof| HierarchicalInput {
            page: hierarchy::Page {
                id,
                group: 1,
                terms,
            },
            proof,
        };
        let inputs = Inputs {
            temporal: vec![
                time(1, 0, Some(20), pin(10)),
                time(2, 20, None, pin(11)),
                time(3, 20, None, pin(12)),
            ],
            causal_events: vec![
                causal::Event { id: 1, time: 0 },
                causal::Event { id: 2, time: 1 },
                causal::Event { id: 3, time: 2 },
            ],
            causal_edges: vec![
                edge(1, 1, 2, causal::Relation::ObservedSupport, pin(10)),
                edge(2, 2, 3, causal::Relation::ObservedSupport, pin(11)),
                edge(3, 1, 3, causal::Relation::ObservedObjection, pin(12)),
                edge(4, 1, 3, causal::Relation::Hypothetical, pin(10)),
            ],
            hierarchical: vec![
                page(1, vec![1, 2], pin(10)),
                page(2, vec![2, 3], pin(11)),
                page(3, vec![4], pin(12)),
            ],
            tokenizer: [9; 32],
        };
        let index = EvidenceIndex::build(&r, &p, scope, &a, inputs).unwrap();
        let before = index
            .query(
                &r,
                &p,
                &a,
                Query::Temporal {
                    valid_at: 1,
                    known_at: 19,
                    max_matches: 16,
                },
            )
            .unwrap();
        assert_eq!(
            before,
            ResultPlan::Temporal {
                hits: vec![EvidenceHit {
                    id: 1,
                    proof: pin(10),
                    score: None
                }],
                multiple_records: vec![]
            }
        );
        let after = index
            .query(
                &r,
                &p,
                &a,
                Query::Temporal {
                    valid_at: 1,
                    known_at: 20,
                    max_matches: 16,
                },
            )
            .unwrap();
        assert_eq!(
            after,
            ResultPlan::Temporal {
                hits: vec![
                    EvidenceHit {
                        id: 2,
                        proof: pin(11),
                        score: None
                    },
                    EvidenceHit {
                        id: 3,
                        proof: pin(12),
                        score: None
                    }
                ],
                multiple_records: vec![1]
            }
        );
        let causal = index
            .query(
                &r,
                &p,
                &a,
                Query::Causal {
                    source: 1,
                    target: 3,
                    budget: causal::Budget {
                        max_hops: 3,
                        max_examined_edges: 32,
                        max_states: 32,
                    },
                },
            )
            .unwrap();
        assert_eq!(
            causal,
            ResultPlan::Causal {
                support: Some(Path {
                    cost: 2,
                    edges: vec![
                        EvidenceHit {
                            id: 1,
                            proof: pin(10),
                            score: None
                        },
                        EvidenceHit {
                            id: 2,
                            proof: pin(11),
                            score: None
                        }
                    ]
                }),
                objection: Some(Path {
                    cost: 1,
                    edges: vec![EvidenceHit {
                        id: 3,
                        proof: pin(12),
                        score: None
                    }]
                })
            }
        );
        let rank = index
            .query(
                &r,
                &p,
                &a,
                Query::Hierarchical {
                    terms: &[
                        hierarchy::QueryTerm { id: 2, weight: 1 },
                        hierarchy::QueryTerm { id: 3, weight: 1 },
                    ],
                    k: 2,
                    limits: hierarchy::QueryLimits {
                        query_terms: 8,
                        results: 8,
                        nodes: 32,
                        leaves: 32,
                    },
                },
            )
            .unwrap();
        assert_eq!(
            rank,
            ResultPlan::Hierarchical {
                hits: vec![
                    EvidenceHit {
                        id: 2,
                        proof: pin(11),
                        score: Some(2)
                    },
                    EvidenceHit {
                        id: 1,
                        proof: pin(10),
                        score: Some(1)
                    }
                ]
            }
        );
        allowed.remove(&pin(12));
        let withdrawn = Authority {
            scope,
            proofs: &allowed,
        };
        assert_eq!(
            index.query(
                &r,
                &p,
                &withdrawn,
                Query::Temporal {
                    valid_at: 1,
                    known_at: 19,
                    max_matches: 16
                }
            ),
            Err(Error::SourceWithdrawn)
        );
    }
}
