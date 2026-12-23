//! Experimental path retrieval over explicitly admitted, time-ordered evidence.
//! This is not a causal discovery or truth engine. A returned path is a collection
//! of source references; transitive entailment and causal identification require
//! separate validation. Hypotheses are never substituted for observations.
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_identity: [u8; 32],
    pub projection_identity: [u8; 32],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    pub id: u64,
    pub time: i64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    ObservedSupport,
    ObservedObjection,
    Hypothetical,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edge {
    pub id: u64,
    pub source: u64,
    pub target: u64,
    /// Host-admitted evidence identity, not a confidence score.
    pub evidence: u64,
    pub relation: Relation,
    /// Positive retrieval cost; not a likelihood or authority.
    pub cost: u64,
}
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub events: usize,
    pub edges: usize,
}
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub max_hops: usize,
    pub max_examined_edges: usize,
    pub max_states: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Candidate {
    pub cost: u64,
    pub edge_ids: Vec<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultPaths {
    pub support_candidate: Option<Candidate>,
    /// Contains at least one explicitly observed objection. Does not prove a
    /// negative causal conclusion; preserve the sources for inspection.
    pub objection_candidate: Option<Candidate>,
    pub examined_edges: usize,
    pub stored_states: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    NotAdmitted,
    ScopeMismatch,
    InvalidInput,
    BudgetExhausted,
    CostOverflow,
}

fn require(registry: &QPageRegistry, policy: &VariantPolicy) -> Result<(), Error> {
    policy.validate().map_err(|_| Error::InvalidPolicy)?;
    let v = AdvancedQPageVariant::CausalChain;
    if !registry.is_active(v) || policy.evaluate(v) != ActivationDecision::Allowed {
        return Err(Error::NotAdmitted);
    }
    Ok(())
}

pub struct CausalIndex {
    scope: Scope,
    events: BTreeMap<u64, i64>,
    edges: BTreeMap<u64, Edge>,
    successors: BTreeMap<u64, Vec<u64>>,
}

impl CausalIndex {
    pub fn new(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        events: &[Event],
        edges: &[Edge],
        limits: Limits,
    ) -> Result<Self, Error> {
        require(registry, policy)?;
        if events.len() > limits.events
            || edges.len() > limits.edges
            || scope.tenant_identity == [0; 32]
            || scope.projection_identity == [0; 32]
        {
            return Err(Error::InvalidInput);
        }
        let mut known = BTreeMap::new();
        for e in events {
            if e.id == 0 || known.insert(e.id, e.time).is_some() {
                return Err(Error::InvalidInput);
            }
        }
        let mut by_id = BTreeMap::new();
        let mut successors = BTreeMap::<u64, Vec<u64>>::new();
        for e in edges {
            if e.id == 0
                || e.evidence == 0
                || e.cost == 0
                || !matches!((known.get(&e.source), known.get(&e.target)), (Some(a), Some(b)) if a < b)
                || by_id.insert(e.id, *e).is_some()
            {
                return Err(Error::InvalidInput);
            }
            successors.entry(e.source).or_default().push(e.id);
        }
        for ids in successors.values_mut() {
            ids.sort_unstable();
        }
        Ok(Self {
            scope,
            events: known,
            edges: by_id,
            successors,
        })
    }

    pub fn edge(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        id: u64,
    ) -> Result<Option<Edge>, Error> {
        require(registry, policy)?;
        if self.scope != scope {
            return Err(Error::ScopeMismatch);
        }
        Ok(self.edges.get(&id).copied())
    }

    pub fn query(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        source: u64,
        target: u64,
        budget: Budget,
    ) -> Result<ResultPaths, Error> {
        require(registry, policy)?;
        if self.scope != scope {
            return Err(Error::ScopeMismatch);
        }
        if budget.max_hops == 0
            || budget.max_hops > 32
            || budget.max_states == 0
            || !matches!((self.events.get(&source), self.events.get(&target)), (Some(a),Some(b)) if a < b)
        {
            return Err(Error::InvalidInput);
        }
        // Layered DP: one best prefix for each (endpoint, hop count, objection bit).
        // Lexicographic IDs break ties; equal-length prefixes preserve that ordering
        // after any common suffix. Time strictly increases so no repeated event.
        let mut layer = BTreeMap::from([(
            (source, false),
            Candidate {
                cost: 0,
                edge_ids: Vec::new(),
            },
        )]);
        let mut out = ResultPaths {
            support_candidate: None,
            objection_candidate: None,
            examined_edges: 0,
            stored_states: 1,
        };
        for _ in 0..budget.max_hops {
            let mut next = BTreeMap::<(u64, bool), Candidate>::new();
            for ((node, refuted), prefix) in &layer {
                if *node == target {
                    continue;
                }
                let Some(ids) = self.successors.get(node) else {
                    continue;
                };
                for id in ids {
                    if out.examined_edges >= budget.max_examined_edges {
                        return Err(Error::BudgetExhausted);
                    }
                    out.examined_edges += 1;
                    let edge = &self.edges[id];
                    if edge.relation == Relation::Hypothetical
                        || self.events[&edge.target] > self.events[&target]
                    {
                        continue;
                    }
                    let refuted = *refuted || edge.relation == Relation::ObservedObjection;
                    let cost = prefix
                        .cost
                        .checked_add(edge.cost)
                        .ok_or(Error::CostOverflow)?;
                    let key = (edge.target, refuted);
                    let mut edge_ids = prefix.edge_ids.clone();
                    edge_ids.push(edge.id);
                    let candidate = Candidate { cost, edge_ids };
                    match next.entry(key) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            if out.stored_states >= budget.max_states {
                                return Err(Error::BudgetExhausted);
                            }
                            out.stored_states += 1;
                            slot.insert(candidate);
                        }
                        std::collections::btree_map::Entry::Occupied(mut slot) => {
                            if candidate < *slot.get() {
                                slot.insert(candidate);
                            }
                        }
                    }
                }
            }
            for ((node, refuted), candidate) in &next {
                if *node == target {
                    let result = if *refuted {
                        &mut out.objection_candidate
                    } else {
                        &mut out.support_candidate
                    };
                    if result.as_ref().is_none_or(|old| candidate < old) {
                        *result = Some(candidate.clone());
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            layer = next;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn gate() -> (QPageRegistry, VariantPolicy, Scope) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        r.activate(AdvancedQPageVariant::CausalChain);
        p.permit(AdvancedQPageVariant::CausalChain);
        (
            r,
            p,
            Scope {
                tenant_identity: [1; 32],
                projection_identity: [2; 32],
            },
        )
    }
    fn budget(h: usize) -> Budget {
        Budget {
            max_hops: h,
            max_examined_edges: 10000,
            max_states: 10000,
        }
    }
    fn edge(id: u64, source: u64, target: u64, cost: u64, relation: Relation) -> Edge {
        Edge {
            id,
            source,
            target,
            evidence: id + 1000,
            relation,
            cost,
        }
    }
    #[test]
    fn contradictory_sources_retained_and_hypotheses_excluded() {
        let (r, p, s) = gate();
        let events: Vec<_> = (1..=4)
            .map(|id| Event {
                id,
                time: id as i64,
            })
            .collect();
        let edges = [
            edge(1, 1, 2, 2, Relation::ObservedSupport),
            edge(2, 2, 4, 2, Relation::ObservedSupport),
            edge(3, 1, 3, 1, Relation::ObservedSupport),
            edge(4, 3, 4, 1, Relation::ObservedObjection),
            edge(5, 1, 4, 1, Relation::Hypothetical),
            edge(6, 1, 4, 4, Relation::ObservedSupport),
        ];
        let ix = CausalIndex::new(
            &r,
            &p,
            s,
            &events,
            &edges,
            Limits {
                events: 4,
                edges: 6,
            },
        )
        .unwrap();
        let q = ix.query(&r, &p, s, 1, 4, budget(3)).unwrap();
        assert_eq!(
            q.support_candidate,
            Some(Candidate {
                cost: 4,
                edge_ids: vec![1, 2]
            })
        );
        assert_eq!(
            q.objection_candidate,
            Some(Candidate {
                cost: 2,
                edge_ids: vec![3, 4]
            })
        );
        assert_eq!(ix.edge(&r, &p, s, 4).unwrap().unwrap().evidence, 1004);
        let one = ix.query(&r, &p, s, 1, 4, budget(1)).unwrap();
        assert_eq!(one.support_candidate.unwrap().edge_ids, vec![6]);
        assert!(one.objection_candidate.is_none());
        let mut denied = p.clone();
        denied.revoke(AdvancedQPageVariant::CausalChain);
        assert_eq!(
            ix.query(&r, &denied, s, 1, 4, budget(3)),
            Err(Error::NotAdmitted)
        );
        assert_eq!(ix.edge(&r, &denied, s, 1), Err(Error::NotAdmitted));
        let other = Scope {
            tenant_identity: [3; 32],
            ..s
        };
        assert_eq!(
            ix.query(&r, &p, other, 1, 4, budget(3)),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            ix.query(
                &r,
                &p,
                s,
                1,
                4,
                Budget {
                    max_examined_edges: 0,
                    ..budget(3)
                }
            ),
            Err(Error::BudgetExhausted)
        );
        assert_eq!(
            ix.query(
                &r,
                &p,
                s,
                1,
                4,
                Budget {
                    max_states: 1,
                    ..budget(3)
                }
            ),
            Err(Error::BudgetExhausted)
        );
    }

    #[test]
    fn invalid_or_out_of_scope_metadata_rejected() {
        let (r, p, s) = gate();
        let events = [
            Event { id: 1, time: 0 },
            Event { id: 2, time: 1 },
            Event { id: 3, time: 2 },
        ];
        let limits = Limits {
            events: 3,
            edges: 3,
        };
        let base = edge(1, 1, 2, 1, Relation::ObservedSupport);
        for bad in [
            Edge {
                source: 2,
                target: 1,
                ..base
            },
            Edge {
                source: 3,
                target: 3,
                ..base
            },
            Edge { target: 99, ..base },
            Edge {
                evidence: 0,
                ..base
            },
            Edge { cost: 0, ..base },
        ] {
            assert!(matches!(
                CausalIndex::new(&r, &p, s, &events, &[bad], limits),
                Err(Error::InvalidInput)
            ));
        }
        assert!(matches!(
            CausalIndex::new(&r, &p, s, &events, &[base, base], limits),
            Err(Error::InvalidInput)
        ));
        let ix = CausalIndex::new(
            &r,
            &p,
            s,
            &events,
            &[
                Edge {
                    cost: u64::MAX,
                    ..base
                },
                edge(2, 2, 3, 1, Relation::ObservedSupport),
            ],
            limits,
        )
        .unwrap();
        assert_eq!(
            ix.query(&r, &p, s, 1, 3, budget(2)),
            Err(Error::CostOverflow)
        );
    }

    fn enumerate(
        edges: &[Edge],
        node: u64,
        target: u64,
        hops: usize,
        c: &Candidate,
        objection: bool,
        results: &mut [Option<Candidate>; 2],
    ) {
        if node == target {
            let at = &mut results[usize::from(objection)];
            if at.as_ref().is_none_or(|old| c < old) {
                *at = Some(c.clone());
            }
            return;
        }
        if hops == 0 {
            return;
        }
        for e in edges
            .iter()
            .filter(|e| e.source == node && e.relation != Relation::Hypothetical)
        {
            let mut next = c.clone();
            next.cost += e.cost;
            next.edge_ids.push(e.id);
            enumerate(
                edges,
                e.target,
                target,
                hops - 1,
                &next,
                objection || e.relation == Relation::ObservedObjection,
                results,
            );
        }
    }

    #[test]
    fn dp_matches_exhaustive_paths_on_independent_small_dags() {
        let (r, p, s) = gate();
        let mut seed = 0x9e3779b9u32;
        let mut rand = |n: u32| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 8) % n
        };
        let mut checks = 0;
        for _ in 0..1024 {
            let events: Vec<_> = (1..=8)
                .map(|id| Event {
                    id,
                    time: id as i64,
                })
                .collect();
            let mut edges = Vec::new();
            for a in 1..8 {
                for b in a + 1..=8 {
                    if rand(3) > 0 {
                        for _ in 0..1 + rand(2) {
                            let relation = match rand(3) {
                                0 => Relation::ObservedSupport,
                                1 => Relation::ObservedObjection,
                                _ => Relation::Hypothetical,
                            };
                            edges.push(edge(
                                edges.len() as u64 + 1,
                                a,
                                b,
                                1 + rand(7) as u64,
                                relation,
                            ));
                        }
                    }
                }
            }
            let ix = CausalIndex::new(
                &r,
                &p,
                s,
                &events,
                &edges,
                Limits {
                    events: 8,
                    edges: 56,
                },
            )
            .unwrap();
            for source in 1..=3 {
                for target in 6..=8 {
                    for h in 1..=5 {
                        let mut expected = [None, None];
                        enumerate(
                            &edges,
                            source,
                            target,
                            h,
                            &Candidate {
                                cost: 0,
                                edge_ids: Vec::new(),
                            },
                            false,
                            &mut expected,
                        );
                        let actual = ix.query(&r, &p, s, source, target, budget(h)).unwrap();
                        assert_eq!(
                            [actual.support_candidate, actual.objection_candidate],
                            expected
                        );
                        checks += 1;
                    }
                }
            }
        }
        assert_eq!(checks, 46080);
    }
}
