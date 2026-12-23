//! E8: Composable, versioned episode, procedure and analogy metadata.
//! The caller owns authenticated source admission, semantic labels, facts and
//! body retrieval. This module returns references, never executes procedures,
//! learns weights, grants access or establishes the truth of an analogy.
use crate::connections::{Digest, ProofPin, Scope, MAX_BODY_BYTES};
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_VERSIONS: usize = 100_000;
pub const MAX_CANDIDATES: usize = 4_096;
pub const MAX_RESULTS: usize = 256;
pub const MAX_TERMS: usize = 32;
pub const MAX_BODY_BUDGET: u64 = 16 * 1024 * 1024;
type Id = u64;
type Symbol = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Observed,
    Success,
    Failure,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Episode {
    pub episode: Id,
    pub occurred_at: u64,
    pub ordinal: u32,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcedureStep {
    pub procedure: Id,
    pub version: u32,
    pub ordinal: u32,
    pub total_steps: u32,
    /// Host-defined propositions, not code or commands.
    pub requires: BTreeSet<Symbol>,
    pub yields: BTreeSet<Symbol>,
    pub clears: BTreeSet<Symbol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// Canonical roles and predicates are supplied by the host; no lexical
    /// similarity or automated semantic alignment is assumed.
    pub from: Symbol,
    pub predicate: Symbol,
    pub to: Symbol,
    pub negated: bool,
}
impl Edge {
    fn opposite(self) -> Self {
        Self {
            negated: !self.negated,
            ..self
        }
    }
    fn valid(self) -> bool {
        self.from != 0 && self.to != 0 && self.predicate != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Analogy {
    pub domain: Symbol,
    pub edges: BTreeSet<Edge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRef {
    pub id: Id,
    pub revision: u32,
    pub proof: ProofPin,
    pub body_sha256: Digest,
    pub body_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub reference: PageRef,
    pub recorded_at: u64,
    pub valid_from: u64,
    pub valid_until: Option<u64>,
    pub episode: Option<Episode>,
    pub procedure: Option<ProcedureStep>,
    pub analogy: Option<Analogy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub scope: Scope,
    pub pages: Vec<Page>,
}

pub struct Authority<'a> {
    pub scope: Scope,
    pub proofs: &'a BTreeSet<ProofPin>,
    pub now: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub candidates: usize,
    pub pages: usize,
    pub body_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Episode {
        episode: Id,
        start: u64,
        end: u64,
    },
    Procedure {
        procedure: Id,
        version: u32,
        initial: BTreeSet<Symbol>,
        goal: BTreeSet<Symbol>,
    },
    Analogy {
        domain: Symbol,
        edges: BTreeSet<Edge>,
        min_shared: usize,
    },
}

pub struct RecallRequest<'a> {
    pub known_at: u64,
    pub valid_at: u64,
    pub limits: Limits,
    pub queries: &'a [Query],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Facet {
    Episode(Episode),
    Procedure(ProcedureStep),
    Analogy { domain: Symbol, shared_edges: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub page: PageRef,
    pub facet: Facet,
}
impl Hit {
    pub fn shared_edges(&self) -> usize {
        match self.facet {
            Facet::Analogy { shared_edges, .. } => shared_edges,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recall {
    /// Per-query order preserved, including empty results.
    pub tracks: Vec<Vec<Hit>>,
    /// Each stable page/version is charged once across all facets.
    pub unique: Vec<PageRef>,
    pub body_bytes: u64,
    pub candidate_visits: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSnapshot,
    InvalidQuery,
    ScopeMismatch,
    NotAdmitted,
    BudgetExhausted,
    AmbiguousProcedure,
    IncompleteProcedure,
}

pub struct Catalog {
    scope: Scope,
    history: BTreeMap<Id, Vec<Page>>,
    episodes: BTreeMap<Id, BTreeSet<Id>>,
    procedures: BTreeMap<Id, BTreeSet<Id>>,
    edges: BTreeMap<Edge, BTreeSet<Id>>,
}

fn valid_set(s: &BTreeSet<Symbol>) -> bool {
    s.len() <= MAX_TERMS && !s.contains(&0)
}
fn valid_edges(s: &BTreeSet<Edge>) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TERMS
        && s.iter().all(|e| e.valid() && !s.contains(&e.opposite()))
}

impl Catalog {
    /// The caller must bound the bytes before deserializing a snapshot. All
    /// revisions for an identity are strictly contiguous in recorded time.
    /// Historic index entries are only hints; current selection is rechecked.
    pub fn open(snapshot: Snapshot, expected: Scope) -> Result<Self, Error> {
        if snapshot.scope != expected {
            return Err(Error::ScopeMismatch);
        }
        if snapshot.schema_version != 1
            || snapshot.pages.len() > MAX_VERSIONS
            || [
                expected.tenant,
                expected.checkpoint,
                expected.projection,
                expected.provider_image,
            ]
            .contains(&[0; 32])
            || expected.expert_count == 0
            || expected.expert_count > 1_000_000
        {
            return Err(Error::InvalidSnapshot);
        }
        let mut c = Self {
            scope: expected,
            history: BTreeMap::new(),
            episodes: BTreeMap::new(),
            procedures: BTreeMap::new(),
            edges: BTreeMap::new(),
        };
        for p in snapshot.pages {
            let r = p.reference;
            if r.id == 0
                || r.revision == 0
                || r.body_bytes == 0
                || r.body_bytes > MAX_BODY_BYTES
                || r.body_sha256 == [0; 32]
                || r.proof.evidence == [0; 32]
                || r.proof.family == [0; 32]
                || p.valid_until.is_some_and(|v| v <= p.valid_from)
                || (p.episode.is_none() && p.procedure.is_none() && p.analogy.is_none())
            {
                return Err(Error::InvalidSnapshot);
            }
            if let Some(e) = p.episode {
                if e.episode == 0 || e.occurred_at > p.recorded_at {
                    return Err(Error::InvalidSnapshot);
                }
                c.episodes.entry(e.episode).or_default().insert(r.id);
            }
            if let Some(s) = &p.procedure {
                if s.procedure == 0
                    || s.version == 0
                    || s.total_steps == 0
                    || s.total_steps as usize > MAX_RESULTS
                    || s.ordinal >= s.total_steps
                    || !valid_set(&s.requires)
                    || !valid_set(&s.yields)
                    || !valid_set(&s.clears)
                    || !s.yields.is_disjoint(&s.clears)
                {
                    return Err(Error::InvalidSnapshot);
                }
                c.procedures.entry(s.procedure).or_default().insert(r.id);
            }
            if let Some(a) = &p.analogy {
                if a.domain == 0 || !valid_edges(&a.edges) {
                    return Err(Error::InvalidSnapshot);
                }
                for edge in &a.edges {
                    c.edges.entry(*edge).or_default().insert(r.id);
                }
            }
            c.history.entry(r.id).or_default().push(p);
        }
        for h in c.history.values_mut() {
            h.sort_unstable_by_key(|p| p.reference.revision);
            for (i, p) in h.iter().enumerate() {
                if p.reference.revision != (i as u32 + 1)
                    || (i > 0 && h[i - 1].recorded_at >= p.recorded_at)
                {
                    return Err(Error::InvalidSnapshot);
                }
            }
        }
        Ok(c)
    }

    fn selected(&self, id: Id, known_at: u64, valid_at: u64, a: &Authority<'_>) -> Option<&Page> {
        let h = self.history.get(&id)?;
        let p = h.get(
            h.partition_point(|p| p.recorded_at <= known_at)
                .checked_sub(1)?,
        )?;
        // Never fall back to an obsolete version when the selected one is
        // withdrawn, expired or no longer a member of the requested facet.
        (p.valid_from <= valid_at
            && p.valid_until.is_none_or(|v| valid_at < v)
            && a.proofs.contains(&p.reference.proof))
        .then_some(p)
    }

    /// All facet requests share a bounded candidate-visit and result budget.
    /// No budget-truncated results or incomplete procedures are returned.
    /// Episodes contain visible authorized events, not proof of completeness.
    /// One, two or three distinct facet queries are supported per call.
    pub fn recall(
        &self,
        a: &Authority<'_>,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        request: RecallRequest<'_>,
    ) -> Result<Recall, Error> {
        let RecallRequest {
            known_at,
            valid_at,
            limits,
            queries,
        } = request;
        if a.scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if known_at > a.now
            || valid_at > a.now
            || queries.is_empty()
            || queries.len() > 3
            || limits.candidates == 0
            || limits.candidates > MAX_CANDIDATES
            || limits.pages == 0
            || limits.pages > MAX_RESULTS
            || limits.body_bytes == 0
            || limits.body_bytes > MAX_BODY_BUDGET
        {
            return Err(Error::InvalidQuery);
        }
        let mut used = BTreeSet::new();
        let mut unique = BTreeMap::new();
        let mut bytes = 0u64;
        let mut visits = 0usize;
        let mut tracks = Vec::new();
        for q in queries {
            let variant = match q {
                Query::Episode { .. } => AdvancedQPageVariant::Episodic,
                Query::Procedure { .. } => AdvancedQPageVariant::Procedural,
                Query::Analogy { .. } => AdvancedQPageVariant::Analogical,
            };
            if !used.insert(variant) {
                return Err(Error::InvalidQuery);
            }
            if !registry.is_active(variant)
                || policy.evaluate(variant) != ActivationDecision::Allowed
                || policy.validate().is_err()
            {
                return Err(Error::NotAdmitted);
            }
            let mut ids = BTreeSet::new();
            let mut add = |source: &BTreeSet<Id>| -> Result<(), Error> {
                // Charge posting visits, even duplicate identities, so
                // high-degree repeated edges cannot evade the ceiling.
                visits = visits
                    .checked_add(source.len())
                    .ok_or(Error::BudgetExhausted)?;
                if visits > limits.candidates {
                    return Err(Error::BudgetExhausted);
                }
                ids.extend(source);
                Ok(())
            };
            match q {
                Query::Episode {
                    episode,
                    start,
                    end,
                } => {
                    if *episode == 0 || start >= end {
                        return Err(Error::InvalidQuery);
                    }
                    if let Some(s) = self.episodes.get(episode) {
                        add(s)?;
                    }
                }
                Query::Procedure {
                    procedure,
                    version,
                    initial,
                    goal,
                } => {
                    if *procedure == 0
                        || *version == 0
                        || !valid_set(initial)
                        || !valid_set(goal)
                        || goal.is_empty()
                    {
                        return Err(Error::InvalidQuery);
                    }
                    if let Some(s) = self.procedures.get(procedure) {
                        add(s)?;
                    }
                }
                Query::Analogy {
                    domain,
                    edges,
                    min_shared,
                } => {
                    if *domain == 0
                        || !valid_edges(edges)
                        || *min_shared == 0
                        || *min_shared > edges.len()
                    {
                        return Err(Error::InvalidQuery);
                    }
                    for edge in edges {
                        if let Some(s) = self.edges.get(edge) {
                            add(s)?;
                        }
                    }
                }
            }
            let mut hits: Vec<Hit> = Vec::new();
            let selected: Vec<&Page> = ids
                .into_iter()
                .filter_map(|id| self.selected(id, known_at, valid_at, a))
                .collect();
            match q {
                Query::Episode {
                    episode,
                    start,
                    end,
                } => {
                    let mut ordered: Vec<_> = selected
                        .iter()
                        .filter_map(|p| {
                            let e = p.episode?;
                            (e.episode == *episode
                                && *start <= e.occurred_at
                                && e.occurred_at < *end)
                                .then_some((e, p.reference))
                        })
                        .collect();
                    ordered.sort_unstable_by_key(|(e, r)| (e.occurred_at, e.ordinal, r.id));
                    hits.extend(ordered.into_iter().map(|(e, page)| Hit {
                        page,
                        facet: Facet::Episode(e),
                    }));
                }
                Query::Procedure {
                    procedure,
                    version,
                    initial,
                    goal,
                } => {
                    let mut ordered: Vec<_> = selected
                        .iter()
                        .filter_map(|p| {
                            let s = p.procedure.as_ref()?;
                            (s.procedure == *procedure && s.version == *version)
                                .then_some((s, p.reference))
                        })
                        .collect();
                    ordered.sort_unstable_by_key(|(s, r)| (s.ordinal, r.id));
                    // A procedure is a declared, ordered evidence trace, not
                    // a planner that may invent a missing operation.
                    let mut facts = initial.clone();
                    if ordered.is_empty() {
                        return Err(Error::IncompleteProcedure);
                    }
                    if ordered.windows(2).any(|w| w[0].0.ordinal == w[1].0.ordinal) {
                        return Err(Error::AmbiguousProcedure);
                    }
                    if ordered
                        .iter()
                        .any(|(s, _)| s.total_steps as usize != ordered.len())
                    {
                        return Err(Error::IncompleteProcedure);
                    }
                    for (i, (s, r)) in ordered.iter().enumerate() {
                        if s.ordinal as usize != i || !s.requires.is_subset(&facts) {
                            return Err(Error::IncompleteProcedure);
                        }
                        facts.retain(|f| !s.clears.contains(f));
                        facts.extend(&s.yields);
                        if facts.len() > MAX_TERMS {
                            return Err(Error::BudgetExhausted);
                        }
                        hits.push(Hit {
                            page: *r,
                            facet: Facet::Procedure((*s).clone()),
                        });
                    }
                    if !goal.is_subset(&facts) {
                        return Err(Error::IncompleteProcedure);
                    }
                }
                Query::Analogy {
                    domain,
                    edges,
                    min_shared,
                } => {
                    for p in selected {
                        if let Some(s) = &p.analogy {
                            if s.domain == *domain
                                || edges.iter().any(|e| s.edges.contains(&e.opposite()))
                            {
                                continue;
                            }
                            let shared = edges.intersection(&s.edges).count();
                            if shared >= *min_shared {
                                hits.push(Hit {
                                    page: p.reference,
                                    facet: Facet::Analogy {
                                        domain: s.domain,
                                        shared_edges: shared,
                                    },
                                });
                            }
                        }
                    }
                    hits.sort_unstable_by_key(|h| (std::cmp::Reverse(h.shared_edges()), h.page.id));
                }
            }
            let mut track = Vec::new();
            for hit in hits {
                let r = hit.page;
                if let std::collections::btree_map::Entry::Vacant(slot) = unique.entry(r.id) {
                    bytes += u64::from(r.body_bytes);
                    if bytes > limits.body_bytes {
                        return Err(Error::BudgetExhausted);
                    }
                    slot.insert(r);
                }
                if unique.len() > limits.pages {
                    return Err(Error::BudgetExhausted);
                }
                track.push(hit);
            }
            tracks.push(track);
        }
        Ok(Recall {
            tracks,
            unique: unique.into_values().collect(),
            body_bytes: bytes,
            candidate_visits: visits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: Scope = Scope {
        tenant: [1; 32],
        checkpoint: [2; 32],
        projection: [3; 32],
        provider_image: [4; 32],
        provider_generation: 7,
        expert_count: 25_000,
    };
    fn proof(n: u8) -> ProofPin {
        ProofPin {
            evidence: [n; 32],
            family: [n; 32],
        }
    }
    fn terms(vals: &[u32]) -> BTreeSet<u32> {
        vals.iter().copied().collect()
    }
    fn edge(from: u32, predicate: u32, to: u32, negated: bool) -> Edge {
        Edge {
            from,
            predicate,
            to,
            negated,
        }
    }
    fn edges(vals: &[Edge]) -> BTreeSet<Edge> {
        vals.iter().copied().collect()
    }
    fn page(id: u64, rev: u32, p: u8, at: u64) -> Page {
        Page {
            reference: PageRef {
                id,
                revision: rev,
                proof: proof(p),
                body_sha256: [p; 32],
                body_bytes: 40,
            },
            recorded_at: at,
            valid_from: 0,
            valid_until: None,
            episode: None,
            procedure: None,
            analogy: None,
        }
    }
    fn ep(id: u64, t: u64, ordinal: u32, outcome: Outcome) -> Episode {
        Episode {
            episode: id,
            occurred_at: t,
            ordinal,
            outcome,
        }
    }
    fn step(
        id: u64,
        idx: u32,
        n: u32,
        req: &[u32],
        yields: &[u32],
        clears: &[u32],
    ) -> ProcedureStep {
        ProcedureStep {
            procedure: id,
            version: 1,
            ordinal: idx,
            total_steps: n,
            requires: terms(req),
            yields: terms(yields),
            clears: terms(clears),
        }
    }
    fn a(domain: u32, e: &[Edge]) -> Analogy {
        Analogy {
            domain,
            edges: edges(e),
        }
    }
    fn snapshot(pages: Vec<Page>) -> Snapshot {
        Snapshot {
            schema_version: 1,
            scope: SCOPE,
            pages,
        }
    }
    fn gates() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        for v in [
            AdvancedQPageVariant::Episodic,
            AdvancedQPageVariant::Procedural,
            AdvancedQPageVariant::Analogical,
        ] {
            p.permit(v);
            r.activate(v);
        }
        (r, p)
    }
    fn lim() -> Limits {
        Limits {
            candidates: 128,
            pages: 32,
            body_bytes: 1280,
        }
    }
    fn ids(track: &[Hit]) -> Vec<u64> {
        track.iter().map(|h| h.page.id).collect()
    }
    fn call(
        c: &Catalog,
        ps: &BTreeSet<ProofPin>,
        r: &QPageRegistry,
        p: &VariantPolicy,
        q: &[Query],
        known: u64,
        limits: Limits,
    ) -> Result<Recall, Error> {
        // Host time is distinct from as-known time.
        c.recall(
            &Authority {
                scope: SCOPE,
                proofs: ps,
                now: 100,
            },
            r,
            p,
            RecallRequest {
                known_at: known,
                valid_at: known,
                limits,
                queries: q,
            },
        )
    }
    fn fixture() -> (Vec<Page>, BTreeSet<ProofPin>, Vec<Query>) {
        let x = edge(1, 2, 3, false);
        let y = edge(3, 4, 5, false);
        let mut p1 = page(1, 1, 1, 10);
        p1.episode = Some(ep(9, 8, 1, Outcome::Failure));
        p1.procedure = Some(step(7, 0, 2, &[10], &[11], &[10]));
        p1.analogy = Some(a(2, &[x, y]));
        let mut p2 = page(2, 1, 2, 12);
        p2.episode = Some(ep(9, 12, 2, Outcome::Success));
        p2.procedure = Some(step(7, 1, 2, &[11], &[12], &[11]));
        let mut p3 = page(3, 1, 3, 14);
        p3.analogy = Some(a(3, &[x, y.opposite()]));
        let mut p4 = page(4, 1, 4, 14);
        p4.analogy = Some(a(1, &[x, y]));
        let mut p5 = page(5, 1, 5, 14);
        p5.analogy = Some(a(4, &[x, edge(5, 4, 3, false)]));
        let q = vec![
            Query::Episode {
                episode: 9,
                start: 0,
                end: 20,
            },
            Query::Procedure {
                procedure: 7,
                version: 1,
                initial: terms(&[10]),
                goal: terms(&[12]),
            },
            Query::Analogy {
                domain: 1,
                edges: edges(&[x, y]),
                min_shared: 2,
            },
        ];
        (vec![p1, p2, p3, p4, p5], (1..=5).map(proof).collect(), q)
    }
    #[test]
    fn composed_recall_preserves_identity_and_charges_body_once() {
        let (pages, ps, q) = fixture();
        let c = Catalog::open(snapshot(pages.clone()), SCOPE).unwrap();
        let (r, p) = gates();
        let result = call(&c, &ps, &r, &p, &q, 20, lim()).unwrap();
        assert_eq!(ids(&result.tracks[0]), vec![1, 2]);
        assert_eq!(ids(&result.tracks[1]), vec![1, 2]);
        assert_eq!(ids(&result.tracks[2]), vec![1]);
        assert_eq!(result.tracks[2][0].shared_edges(), 2);
        assert!(matches!(
            result.tracks[0][0].facet,
            Facet::Episode(Episode {
                outcome: Outcome::Failure,
                ..
            })
        ));
        assert!(matches!(
            result.tracks[1][0].facet,
            Facet::Procedure(ProcedureStep {
                version: 1,
                ordinal: 0,
                ..
            })
        ));
        assert_eq!(result.unique, vec![pages[0].reference, pages[1].reference]);
        assert_eq!(result.body_bytes, 80);
        // Input order and serialized restart do not change output.
        let mut reversed = pages;
        reversed.reverse();
        let data = serde_json::to_string(&snapshot(reversed)).unwrap();
        let reopened = Catalog::open(serde_json::from_str(&data).unwrap(), SCOPE).unwrap();
        assert_eq!(call(&reopened, &ps, &r, &p, &q, 20, lim()).unwrap(), result);
    }
    #[test]
    fn correction_no_fallback_and_current_revocation() {
        let (mut pages, mut ps, q) = fixture();
        let mut correction = pages[0].clone();
        correction.reference.revision = 2;
        correction.reference.proof = proof(6);
        correction.reference.body_sha256 = [6; 32];
        correction.recorded_at = 30;
        correction.episode = Some(ep(9, 8, 1, Outcome::Success));
        ps.insert(proof(6));
        pages.push(correction);
        let c = Catalog::open(snapshot(pages), SCOPE).unwrap();
        let (r, p) = gates();
        let q = &q[..1];
        assert_eq!(
            call(&c, &ps, &r, &p, q, 20, lim()).unwrap().unique[0].revision,
            1
        );
        assert_eq!(
            call(&c, &ps, &r, &p, q, 30, lim()).unwrap().unique[0].revision,
            2
        );
        ps.remove(&proof(6));
        assert_eq!(
            ids(&call(&c, &ps, &r, &p, q, 40, lim()).unwrap().tracks[0]),
            vec![2]
        );
        // Current revocation applies even to historical as-known recall.
        ps.remove(&proof(1));
        assert_eq!(
            ids(&call(&c, &ps, &r, &p, q, 20, lim()).unwrap().tracks[0]),
            vec![2]
        );
    }
    #[test]
    fn procedure_requires_complete_chain_and_rejects_revocation_ambiguity_and_missing_goal() {
        let (pages, mut ps, q) = fixture();
        let c = Catalog::open(snapshot(pages.clone()), SCOPE).unwrap();
        let (r, p) = gates();
        let wrong = Query::Procedure {
            procedure: 7,
            version: 1,
            initial: terms(&[99]),
            goal: terms(&[12]),
        };
        assert_eq!(
            call(&c, &ps, &r, &p, &[wrong], 20, lim()),
            Err(Error::IncompleteProcedure)
        );
        let impossible = Query::Procedure {
            procedure: 7,
            version: 1,
            initial: terms(&[10]),
            goal: terms(&[10]),
        };
        assert_eq!(
            call(&c, &ps, &r, &p, &[impossible], 20, lim()),
            Err(Error::IncompleteProcedure)
        );
        ps.remove(&proof(2));
        assert_eq!(
            call(&c, &ps, &r, &p, &q[1..2], 20, lim()),
            Err(Error::IncompleteProcedure)
        );
        ps.insert(proof(2));
        let mut dupe = pages[1].clone();
        dupe.reference.id = 6;
        dupe.reference.proof = proof(6);
        ps.insert(proof(6));
        let mut pgs = pages;
        pgs.push(dupe);
        // Three declared two-step records cannot form a complete unique trace.
        let c = Catalog::open(snapshot(pgs), SCOPE).unwrap();
        assert_eq!(
            call(&c, &ps, &r, &p, &q[1..2], 20, lim()),
            Err(Error::AmbiguousProcedure)
        );
    }
    #[test]
    fn gates_scope_and_budget_fail_closed() {
        let (pages, ps, q) = fixture();
        let c = Catalog::open(snapshot(pages), SCOPE).unwrap();
        let (mut r, mut p) = gates();
        let l = Limits {
            body_bytes: 79,
            ..lim()
        };
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 20, l),
            Err(Error::BudgetExhausted)
        );
        let l = Limits { pages: 1, ..lim() };
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 20, l),
            Err(Error::BudgetExhausted)
        );
        let l = Limits {
            candidates: 1,
            ..lim()
        };
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 20, l),
            Err(Error::BudgetExhausted)
        );
        p.revoke(AdvancedQPageVariant::Analogical);
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 20, lim()),
            Err(Error::NotAdmitted)
        );
        p.permit(AdvancedQPageVariant::Analogical);
        r.deactivate(AdvancedQPageVariant::Analogical);
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 20, lim()),
            Err(Error::NotAdmitted)
        );
        let other = Scope {
            tenant: [8; 32],
            ..SCOPE
        };
        assert_eq!(
            c.recall(
                &Authority {
                    scope: other,
                    proofs: &ps,
                    now: 100
                },
                &r,
                &p,
                RecallRequest {
                    known_at: 20,
                    valid_at: 20,
                    limits: lim(),
                    queries: &q
                }
            ),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            call(&c, &ps, &r, &p, &q, 101, lim()),
            Err(Error::InvalidQuery)
        );
    }
    #[test]
    fn malformed_histories_and_facets_are_rejected() {
        let (pages, _, _) = fixture();
        let mut p = pages.clone();
        p.push(p[0].clone());
        assert!(matches!(
            Catalog::open(snapshot(p), SCOPE),
            Err(Error::InvalidSnapshot)
        ));
        let mut p = pages.clone();
        p[0].reference.revision = 2;
        assert!(matches!(
            Catalog::open(snapshot(p), SCOPE),
            Err(Error::InvalidSnapshot)
        ));
        let mut p = pages.clone();
        p[0].valid_until = Some(0);
        assert!(matches!(
            Catalog::open(snapshot(p), SCOPE),
            Err(Error::InvalidSnapshot)
        ));
        let mut p = pages.clone();
        p[0].analogy
            .as_mut()
            .unwrap()
            .edges
            .insert(edge(1, 2, 3, true));
        assert!(matches!(
            Catalog::open(snapshot(p), SCOPE),
            Err(Error::InvalidSnapshot)
        ));
        let mut p = pages;
        p[0].procedure.as_mut().unwrap().total_steps = 0;
        assert!(matches!(
            Catalog::open(snapshot(p), SCOPE),
            Err(Error::InvalidSnapshot)
        ));
    }
    #[test]
    fn analogical_index_matches_independent_scan_over_signed_graphs() {
        // All 3^4 signed directed edge configurations; same-domain and
        // opposing evidence controls. Oracle iterates complete admitted rows.
        let base = [
            edge(1, 1, 2, false),
            edge(2, 1, 1, false),
            edge(1, 2, 3, false),
            edge(3, 2, 2, false),
        ];
        let mut pages = Vec::new();
        for code in 1..81 {
            let mut n = code;
            let mut es = Vec::new();
            for e in base {
                let d = n % 3;
                n /= 3;
                if d != 0 {
                    es.push(if d == 1 { e } else { e.opposite() });
                }
            }
            let mut p = page(code, 1, 1, 10);
            p.analogy = Some(a(if code % 5 == 0 { 1 } else { 2 }, &es));
            pages.push(p);
        }
        let ps = [proof(1)].into_iter().collect();
        let c = Catalog::open(snapshot(pages.clone()), SCOPE).unwrap();
        let (r, p) = gates();
        let limits = Limits {
            candidates: 4096,
            pages: 256,
            body_bytes: 16_384,
        };
        let mut checks = 0;
        for code in 1..81 {
            let query = pages[(code - 1) as usize].analogy.as_ref().unwrap();
            for threshold in 1..=query.edges.len() {
                let q = Query::Analogy {
                    domain: 1,
                    edges: query.edges.clone(),
                    min_shared: threshold,
                };
                let mut expected = Vec::new();
                for page in &pages {
                    let s = page.analogy.as_ref().unwrap();
                    if s.domain == 1 {
                        continue;
                    }
                    let mut shared = 0;
                    let mut conflict = false;
                    for x in &query.edges {
                        for y in &s.edges {
                            if x.from == y.from && x.to == y.to && x.predicate == y.predicate {
                                if x.negated == y.negated {
                                    shared += 1
                                } else {
                                    conflict = true;
                                }
                            }
                        }
                    }
                    if !conflict && shared >= threshold {
                        expected.push((page.reference.id, shared));
                    }
                    checks += 1;
                }
                expected.sort_unstable_by_key(|(id, n)| (std::cmp::Reverse(*n), *id));
                let got = call(&c, &ps, &r, &p, &[q], 20, limits).unwrap();
                assert_eq!(
                    got.tracks[0]
                        .iter()
                        .map(|h| (h.page.id, h.shared_edges()))
                        .collect::<Vec<_>>(),
                    expected
                );
            }
        }
        assert!(checks > 10_000);
    }

    #[test]
    fn versioned_procedure_cannot_mix_editions_and_episode_correction_respects_interval() {
        let (mut pages, mut ps, q) = fixture();
        let mut correction = pages[1].clone();
        correction.reference.revision = 2;
        correction.reference.proof = proof(6);
        correction.reference.body_sha256 = [6; 32];
        correction.recorded_at = 30;
        correction.procedure.as_mut().unwrap().version = 2;
        correction.episode = None; // withdrawal of an event on this version
        ps.insert(proof(6));
        pages.push(correction);
        let c = Catalog::open(snapshot(pages), SCOPE).unwrap();
        let (r, p) = gates();
        assert_eq!(
            ids(&call(&c, &ps, &r, &p, &q[..1], 20, lim()).unwrap().tracks[0]),
            vec![1, 2]
        );
        assert_eq!(
            ids(&call(&c, &ps, &r, &p, &q[..1], 30, lim()).unwrap().tracks[0]),
            vec![1]
        );
        assert_eq!(
            call(&c, &ps, &r, &p, &q[1..2], 30, lim()),
            Err(Error::IncompleteProcedure)
        );
        let other = Query::Procedure {
            procedure: 7,
            version: 2,
            initial: terms(&[10]),
            goal: terms(&[12]),
        };
        assert_eq!(
            call(&c, &ps, &r, &p, &[other], 30, lim()),
            Err(Error::IncompleteProcedure)
        );
    }

    #[test]
    fn all_composed_activation_subsets_require_both_policy_and_registry() {
        let (pages, ps, queries) = fixture();
        let c = Catalog::open(snapshot(pages), SCOPE).unwrap();
        let variants = [
            AdvancedQPageVariant::Episodic,
            AdvancedQPageVariant::Procedural,
            AdvancedQPageVariant::Analogical,
        ];
        for active in 0..8 {
            for allowed in 0..8 {
                let mut r = QPageRegistry::default();
                let mut p = VariantPolicy::default();
                for (i, v) in variants.iter().enumerate() {
                    if active & (1 << i) != 0 {
                        r.activate(*v);
                    }
                    if allowed & (1 << i) != 0 {
                        p.permit(*v);
                    }
                }
                for mask in 1..8 {
                    let chosen: Vec<_> = queries
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, q)| q.clone())
                        .collect();
                    let got = call(&c, &ps, &r, &p, &chosen, 20, lim());
                    assert_eq!(got.is_ok(), mask & active & allowed == mask);
                }
            }
        }
    }

    #[test]
    fn large_sparse_catalog_uses_only_touched_postings() {
        let pages: Vec<_> = (0..25_000u64)
            .map(|id| {
                let g = (id / 100) as u32 + 1;
                let mut p = page(id + 1, 1, 1, 10);
                p.episode = Some(ep(u64::from(g), 5, (id % 100) as u32, Outcome::Observed));
                p.analogy = Some(a(2, &[edge(g, 1, 1000, false), edge(1000, 2, g, false)]));
                p
            })
            .collect();
        let c = Catalog::open(snapshot(pages), SCOPE).unwrap();
        let (r, p) = gates();
        let ps = [proof(1)].into_iter().collect();
        let q = [
            Query::Episode {
                episode: 25,
                start: 0,
                end: 10,
            },
            Query::Analogy {
                domain: 1,
                edges: edges(&[edge(25, 1, 1000, false), edge(1000, 2, 25, false)]),
                min_shared: 2,
            },
        ];
        let limits = Limits {
            candidates: 300,
            pages: 100,
            body_bytes: 4000,
        };
        let result = call(&c, &ps, &r, &p, &q, 20, limits).unwrap();
        let expected = (2401..=2500).collect::<Vec<_>>();
        assert_eq!(ids(&result.tracks[0]), expected);
        assert_eq!(ids(&result.tracks[1]), expected);
        assert_eq!(result.candidate_visits, 300);
        assert_eq!(result.body_bytes, 4000);
        assert_eq!(result.unique.len(), 100);
        assert_eq!(
            call(
                &c,
                &ps,
                &r,
                &p,
                &q,
                20,
                Limits {
                    candidates: 299,
                    ..limits
                }
            ),
            Err(Error::BudgetExhausted)
        );
    }
}
