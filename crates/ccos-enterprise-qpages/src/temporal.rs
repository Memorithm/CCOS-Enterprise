//! Experimental bitemporal metadata index for TemporalWindowed Q-Pages.
//!
//! Pure, opt-in and not served: the host must admit all input rows in one
//! authorized context and independently verify the time intervals, snapshot,
//! identity and provenance. This module neither authorizes nor restores pages.
//! Valid time describes when a claim applies; recorded time describes when the
//! admitted record was available. Neither establishes that the claim is true.

use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::collections::{BTreeMap, BTreeSet};

/// Half-open [from, until) interval. None is explicitly unbounded (not unknown).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interval {
    pub from: i64,
    pub until: Option<i64>,
}
impl Interval {
    fn valid(self) -> bool {
        self.until.is_none_or(|end| self.from < end)
    }
    fn contains(self, point: i64) -> bool {
        self.from <= point && self.until.is_none_or(|end| point < end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalPage {
    pub id: u64,
    /// Host-defined claim identity; equal identities may be corroboration,
    /// competing versions or disagreement, never an automatic truth ranking.
    pub claim: u64,
    pub valid: Interval,
    pub recorded: Interval,
}

/// Opaque identifiers supplied and verified independently by the host. A match
/// is cache identity, not authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_identity: [u8; 32],
    pub projection_identity: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemporalError {
    Policy,
    NotAdmitted,
    ScopeMismatch,
    Duplicate(u64),
    InvalidInterval(u64),
    TooManyCandidates,
    TooManyMatches,
}

/// IDs in original ranking order, with all claims that have several applicable
/// records. The host must examine their evidence; never infer a conflict is
/// resolved just by selecting the newest timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporalResult {
    pub ids: Vec<u64>,
    pub multiple_records: Vec<u64>,
}

#[derive(Debug, Clone)]
struct Node {
    page: TemporalPage,
    rank: usize,
    /// Maximum finite end, or None if any interval is unbounded.
    max_until: Option<i64>,
}

#[derive(Clone, Copy)]
enum Axis {
    Valid,
    Recorded,
}

impl Axis {
    fn interval(self, page: TemporalPage) -> Interval {
        match self {
            Self::Valid => page.valid,
            Self::Recorded => page.recorded,
        }
    }
}

struct AxisIndex {
    axis: Axis,
    nodes: Vec<Node>,
    finite_ends: Vec<i64>,
}

impl AxisIndex {
    fn build(axis: Axis, mut nodes: Vec<Node>) -> Self {
        nodes.sort_unstable_by_key(|n| (axis.interval(n.page).from, n.rank));
        let mut finite_ends = nodes
            .iter()
            .filter_map(|n| axis.interval(n.page).until)
            .collect::<Vec<_>>();
        finite_ends.sort_unstable();
        if !nodes.is_empty() {
            augment(axis, &mut nodes);
        }
        Self {
            axis,
            nodes,
            finite_ends,
        }
    }

    // Exact one-dimensional active-interval count in O(log n), since an
    // interval whose end has passed must also have started.
    fn active_count(&self, point: i64) -> usize {
        self.nodes
            .partition_point(|n| self.axis.interval(n.page).from <= point)
            - self.finite_ends.partition_point(|end| *end <= point)
    }
}

pub struct TemporalIndex {
    scope: Scope,
    valid: AxisIndex,
    recorded: AxisIndex,
    // Preserve original ranking without sorting all matches in the dense path.
    valid_by_rank: Vec<usize>,
}

fn require_admission(
    registry: &QPageRegistry,
    policy: &VariantPolicy,
) -> Result<(), TemporalError> {
    policy.validate().map_err(|_| TemporalError::Policy)?;
    let v = AdvancedQPageVariant::TemporalWindowed;
    if !registry.is_active(v) || policy.evaluate(v) != ActivationDecision::Allowed {
        return Err(TemporalError::NotAdmitted);
    }
    Ok(())
}

fn max_end(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        _ => None,
    }
}

fn augment(axis: Axis, nodes: &mut [Node]) -> Option<i64> {
    debug_assert!(!nodes.is_empty());
    let middle = nodes.len() / 2;
    let (left, rest) = nodes.split_at_mut(middle);
    let (root, right) = rest.split_first_mut().expect("nonempty subtree");
    let mut end = axis.interval(root.page).until;
    if !left.is_empty() {
        end = max_end(end, augment(axis, left));
    }
    if !right.is_empty() {
        end = max_end(end, augment(axis, right));
    }
    root.max_until = end;
    end
}

impl TemporalIndex {
    pub fn build(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        ranked: &[TemporalPage],
        max_candidates: usize,
    ) -> Result<Self, TemporalError> {
        require_admission(registry, policy)?;
        if ranked.len() > max_candidates {
            return Err(TemporalError::TooManyCandidates);
        }
        let mut ids = BTreeSet::new();
        let mut nodes = Vec::with_capacity(ranked.len());
        for (rank, page) in ranked.iter().copied().enumerate() {
            if !ids.insert(page.id) {
                return Err(TemporalError::Duplicate(page.id));
            }
            if !page.valid.valid() || !page.recorded.valid() {
                return Err(TemporalError::InvalidInterval(page.id));
            }
            nodes.push(Node {
                page,
                rank,
                max_until: page.valid.until,
            });
        }
        let valid = AxisIndex::build(Axis::Valid, nodes.clone());
        let recorded = AxisIndex::build(Axis::Recorded, nodes);
        let mut valid_by_rank = vec![0; valid.nodes.len()];
        for (index, node) in valid.nodes.iter().enumerate() {
            valid_by_rank[node.rank] = index;
        }
        Ok(Self {
            scope,
            valid,
            recorded,
            valid_by_rank,
        })
    }

    /// Reject on overflow instead of silently truncating potentially important
    /// simultaneous records. Scope, permission and activation are checked on
    /// every query; the host must still revalidate before retrieving any content.
    pub fn select(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        valid_at: i64,
        known_at: i64,
        max_matches: usize,
    ) -> Result<TemporalResult, TemporalError> {
        require_admission(registry, policy)?;
        if scope != self.scope {
            return Err(TemporalError::ScopeMismatch);
        }
        let mut matched = Vec::new();
        let valid_count = self.valid.active_count(valid_at);
        let recorded_count = self.recorded.active_count(known_at);
        let (index, point, count) = if valid_count <= recorded_count {
            (&self.valid, valid_at, valid_count)
        } else {
            (&self.recorded, known_at, recorded_count)
        };
        // For a dense query, a sequential scan avoids tree recursion overhead.
        // This fixed threshold is a conservative prototype heuristic, not a
        // claim of optimal latency; qualification must measure both regimes.
        if count > index.nodes.len() / 4 {
            for &position in &self.valid_by_rank {
                push_match(
                    &self.valid.nodes[position],
                    valid_at,
                    known_at,
                    max_matches,
                    &mut matched,
                )?;
            }
        } else if count > 0 {
            visit(
                index.axis,
                &index.nodes,
                point,
                valid_at,
                known_at,
                max_matches,
                &mut matched,
            )?;
            matched.sort_unstable_by_key(|n| n.rank);
        }
        let mut claims = BTreeMap::<u64, usize>::new();
        let mut ids = Vec::with_capacity(matched.len());
        for node in matched {
            ids.push(node.page.id);
            *claims.entry(node.page.claim).or_default() += 1;
        }
        Ok(TemporalResult {
            ids,
            multiple_records: claims
                .into_iter()
                .filter_map(|(claim, count)| (count > 1).then_some(claim))
                .collect(),
        })
    }
}

fn push_match<'a>(
    node: &'a Node,
    valid_at: i64,
    known_at: i64,
    limit: usize,
    matched: &mut Vec<&'a Node>,
) -> Result<(), TemporalError> {
    if node.page.valid.contains(valid_at) && node.page.recorded.contains(known_at) {
        if matched.len() == limit {
            return Err(TemporalError::TooManyMatches);
        }
        matched.push(node);
    }
    Ok(())
}

/// Prune on the chosen axis's maximal end and sorted start, then require both
/// intervals. Work may still be O(n) if both axes have broad populations.
fn visit<'a>(
    axis: Axis,
    nodes: &'a [Node],
    point: i64,
    valid_at: i64,
    known_at: i64,
    limit: usize,
    matched: &mut Vec<&'a Node>,
) -> Result<(), TemporalError> {
    if nodes.is_empty() {
        return Ok(());
    }
    let middle = nodes.len() / 2;
    let root = &nodes[middle];
    if root.max_until.is_some_and(|end| end <= point) || axis.interval(nodes[0].page).from > point {
        return Ok(());
    }
    visit(
        axis,
        &nodes[..middle],
        point,
        valid_at,
        known_at,
        limit,
        matched,
    )?;
    push_match(root, valid_at, known_at, limit, matched)?;
    if axis.interval(root.page).from <= point {
        visit(
            axis,
            &nodes[middle + 1..],
            point,
            valid_at,
            known_at,
            limit,
            matched,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn gate() -> (QPageRegistry, VariantPolicy) {
        let v = AdvancedQPageVariant::TemporalWindowed;
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        p.permit(v);
        r.activate(v);
        (r, p)
    }
    fn scope() -> Scope {
        Scope {
            tenant_identity: [1; 32],
            projection_identity: [2; 32],
        }
    }
    fn page(
        id: u64,
        claim: u64,
        from: i64,
        until: Option<i64>,
        seen: i64,
        end: Option<i64>,
    ) -> TemporalPage {
        TemporalPage {
            id,
            claim,
            valid: Interval { from, until },
            recorded: Interval {
                from: seen,
                until: end,
            },
        }
    }

    #[test]
    fn bitemporal_correction_and_overlap_are_not_newest_wins() {
        let (r, p) = gate();
        let rows = [
            page(3, 10, 0, None, 15, None),
            page(1, 10, 0, None, 0, Some(15)),
            page(2, 20, 0, Some(8), 0, None),
            page(4, 10, 4, Some(9), 20, None),
        ];
        let i = TemporalIndex::build(&r, &p, scope(), &rows, 4).unwrap();
        assert_eq!(
            i.select(&r, &p, scope(), 5, 10, 10).unwrap().ids,
            vec![1, 2]
        );
        assert_eq!(i.select(&r, &p, scope(), 8, 15, 10).unwrap().ids, vec![3]);
        let result = i.select(&r, &p, scope(), 5, 20, 10).unwrap();
        assert_eq!(result.ids, vec![3, 2, 4]);
        assert_eq!(result.multiple_records, vec![10]);
        assert_eq!(
            i.select(&r, &p, scope(), 5, 20, 2),
            Err(TemporalError::TooManyMatches)
        );
    }

    #[test]
    fn gate_scope_and_all_input_validation_are_fail_closed() {
        let (mut r, mut p) = gate();
        let rows = [page(1, 1, 0, None, 0, None)];
        let i = TemporalIndex::build(&r, &p, scope(), &rows, 1).unwrap();
        let mut wrong = scope();
        wrong.projection_identity = [3; 32];
        assert_eq!(
            i.select(&r, &p, wrong, 0, 0, 1),
            Err(TemporalError::ScopeMismatch)
        );
        wrong = scope();
        wrong.tenant_identity = [3; 32];
        assert_eq!(
            i.select(&r, &p, wrong, 0, 0, 1),
            Err(TemporalError::ScopeMismatch)
        );
        assert!(matches!(
            TemporalIndex::build(&r, &p, scope(), &[rows[0], rows[0]], 2),
            Err(TemporalError::Duplicate(1))
        ));
        assert!(matches!(
            TemporalIndex::build(&r, &p, scope(), &[page(2, 1, 2, Some(2), 0, None)], 1),
            Err(TemporalError::InvalidInterval(2))
        ));
        assert!(matches!(
            TemporalIndex::build(&r, &p, scope(), &rows, 0),
            Err(TemporalError::TooManyCandidates)
        ));
        assert_eq!(
            i.select(&r, &p, scope(), 0, 0, 0),
            Err(TemporalError::TooManyMatches)
        );
        p.revoke(AdvancedQPageVariant::TemporalWindowed);
        assert_eq!(
            i.select(&r, &p, scope(), 0, 0, 1),
            Err(TemporalError::NotAdmitted)
        );
        p.permit(AdvancedQPageVariant::TemporalWindowed);
        r.deactivate(AdvancedQPageVariant::TemporalWindowed);
        assert_eq!(
            i.select(&r, &p, scope(), 0, 0, 1),
            Err(TemporalError::NotAdmitted)
        );
    }

    #[test]
    fn extreme_and_empty_intervals() {
        let (r, p) = gate();
        let rows = [
            page(1, 1, i64::MIN, Some(i64::MAX), i64::MIN, None),
            page(2, 2, i64::MAX, None, i64::MIN, None),
        ];
        let i = TemporalIndex::build(&r, &p, scope(), &rows, 2).unwrap();
        assert_eq!(
            i.select(&r, &p, scope(), i64::MIN, 0, 2).unwrap().ids,
            vec![1]
        );
        assert_eq!(
            i.select(&r, &p, scope(), i64::MAX, 0, 2).unwrap().ids,
            vec![2]
        );
        let i = TemporalIndex::build(&r, &p, scope(), &[], 0).unwrap();
        assert!(i.select(&r, &p, scope(), 0, 0, 0).unwrap().ids.is_empty());
    }

    #[test]
    fn exact_against_independent_scan() {
        let (r, p) = gate();
        let mut rng = 7u64;
        let mut next = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng >> 32
        };
        for population in 0..96 {
            let rows = (0..population)
                .map(|id| {
                    let a = (next() % 200) as i64 - 100;
                    let b = (next() % 200) as i64 - 100;
                    page(
                        id as u64,
                        next() % 7,
                        a,
                        if next() % 6 == 0 {
                            None
                        } else {
                            Some(a + 1 + (next() % 40) as i64)
                        },
                        b,
                        if next() % 5 == 0 {
                            None
                        } else {
                            Some(b + 1 + (next() % 40) as i64)
                        },
                    )
                })
                .collect::<Vec<_>>();
            let i = TemporalIndex::build(&r, &p, scope(), &rows, population).unwrap();
            for _ in 0..128 {
                let v = (next() % 220) as i64 - 110;
                let k = (next() % 220) as i64 - 110;
                let expected = rows
                    .iter()
                    .filter(|x| {
                        x.valid.from <= v
                            && x.valid.until.is_none_or(|e| v < e)
                            && x.recorded.from <= k
                            && x.recorded.until.is_none_or(|e| k < e)
                    })
                    .collect::<Vec<_>>();
                let want = expected.iter().map(|x| x.id).collect::<Vec<_>>();
                let result = i.select(&r, &p, scope(), v, k, population).unwrap();
                assert_eq!(result.ids, want);
                let mut counts = BTreeMap::new();
                for x in expected {
                    *counts.entry(x.claim).or_insert(0) += 1;
                }
                assert_eq!(
                    result.multiple_records,
                    counts
                        .into_iter()
                        .filter_map(|(id, n)| (n > 1).then_some(id))
                        .collect::<Vec<_>>()
                );
                if !want.is_empty() {
                    assert_eq!(
                        i.select(&r, &p, scope(), v, k, want.len() - 1),
                        Err(TemporalError::TooManyMatches)
                    );
                }
            }
        }
    }
}
