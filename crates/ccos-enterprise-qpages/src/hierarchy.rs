//! Private experimental Hierarchical Q-Page exact lexical candidate planner.
//!
//! The admitted host supplies one immutable authorized set of page identities
//! and exact term IDs under a pinned tokenizer. A node signature summarizes
//! membership, not truth, meaning, or a generated abstract. It cannot grant
//! access or replace the original evidence. No restore, I/O or activation here.

use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeSet, BinaryHeap};

const FANOUT: usize = 8;
const SIGNATURE_WORDS: usize = 8;
type Signature = [u64; SIGNATURE_WORDS];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_identity: [u8; 32],
    pub projection_identity: [u8; 32],
    pub tokenizer_identity: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub id: u64,
    /// Host-defined locality group, never tenant or authority. All terms must be
    /// exact IDs, not lossy hash IDs; only the node summary is lossy.
    pub group: u64,
    pub terms: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub terms: usize,
    pub terms_per_page: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct QueryLimits {
    pub query_terms: usize,
    pub results: usize,
    pub nodes: usize,
    pub leaves: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryTerm {
    pub id: u32,
    pub weight: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Hit {
    pub id: u64,
    pub score: u64,
}
// Larger is better: high score then lowest page ID.
impl Ord for Hit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .cmp(&other.score)
            .then_with(|| other.id.cmp(&self.id))
    }
}
impl PartialOrd for Hit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub hits: Vec<Hit>,
    pub examined_nodes: usize,
    pub exact_leaves: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    NotAdmitted,
    ScopeMismatch,
    TooManyPages,
    TooManyTerms,
    DuplicatePage(u64),
    DuplicateTerm(u64),
    InvalidQuery,
    BudgetExhausted,
}

fn require(registry: &QPageRegistry, policy: &VariantPolicy) -> Result<(), Error> {
    policy.validate().map_err(|_| Error::InvalidPolicy)?;
    let v = AdvancedQPageVariant::Hierarchical;
    if !registry.is_active(v) || policy.evaluate(v) != ActivationDecision::Allowed {
        return Err(Error::NotAdmitted);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum Branch {
    Leaf(usize),
    Children { first: usize, end: usize },
}

#[derive(Debug, Clone)]
struct Node {
    signature: Signature,
    min_id: u64,
    branch: Branch,
}

pub struct Hierarchy {
    scope: Scope,
    pages: Vec<Page>,
    nodes: Vec<Node>,
}

type SignatureBits = [(usize, u64); 2];

fn signature_bits(term: u32) -> SignatureBits {
    // Two distinct deterministic lanes. A collision in either lane cannot
    // cause a false negative; requiring both reduces false positives.
    let a = term.wrapping_mul(0x9e37_79b9).rotate_left(13) as usize % 256;
    let mut x = term ^ (term >> 16);
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    let b = x as usize % 256;
    [(a / 64, 1u64 << (a % 64)), (4 + b / 64, 1u64 << (b % 64))]
}

fn summarize(terms: &[u32]) -> Signature {
    let mut sig = [0; SIGNATURE_WORDS];
    for &term in terms {
        for (i, b) in signature_bits(term) {
            sig[i] |= b;
        }
    }
    sig
}

fn consider(
    page: &Page,
    query: &[(QueryTerm, SignatureBits)],
    k: usize,
    best: &mut BinaryHeap<Reverse<Hit>>,
) {
    let score = query
        .iter()
        .filter(|(q, _)| page.terms.binary_search(&q.id).is_ok())
        .map(|(q, _)| q.weight)
        .sum();
    if score == 0 {
        return;
    }
    let hit = Hit { id: page.id, score };
    if best.len() < k {
        best.push(Reverse(hit));
    } else if hit > best.peek().expect("full heap").0 {
        best.pop();
        best.push(Reverse(hit));
    }
}

impl Hierarchy {
    pub fn build(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        mut pages: Vec<Page>,
        limits: Limits,
    ) -> Result<Self, Error> {
        require(registry, policy)?;
        if pages.len() > limits.pages {
            return Err(Error::TooManyPages);
        }
        let mut ids = BTreeSet::new();
        let mut left = limits.terms;
        for page in &mut pages {
            if !ids.insert(page.id) {
                return Err(Error::DuplicatePage(page.id));
            }
            if page.terms.len() > limits.terms_per_page || page.terms.len() > left {
                return Err(Error::TooManyTerms);
            }
            left -= page.terms.len();
            page.terms.sort_unstable();
            if page.terms.windows(2).any(|p| p[0] == p[1]) {
                return Err(Error::DuplicateTerm(page.id));
            }
        }
        pages.sort_unstable_by_key(|p| (p.group, p.id));
        let mut nodes = pages
            .iter()
            .enumerate()
            .map(|(i, p)| Node {
                signature: summarize(&p.terms),
                min_id: p.id,
                branch: Branch::Leaf(i),
            })
            .collect::<Vec<_>>();
        let mut first = 0usize;
        let mut end = nodes.len();
        while end - first > 1 {
            let next = nodes.len();
            for c in (first..end).step_by(FANOUT) {
                let stop = c.saturating_add(FANOUT).min(end);
                let mut sig = [0; SIGNATURE_WORDS];
                let mut min_id = u64::MAX;
                for child in &nodes[c..stop] {
                    min_id = min_id.min(child.min_id);
                    for (dst, src) in sig.iter_mut().zip(child.signature) {
                        *dst |= src;
                    }
                }
                nodes.push(Node {
                    signature: sig,
                    min_id,
                    branch: Branch::Children {
                        first: c,
                        end: stop,
                    },
                });
            }
            first = next;
            end = nodes.len();
        }
        Ok(Self {
            scope,
            pages,
            nodes,
        })
    }

    fn bound(&self, node: usize, query: &[(QueryTerm, SignatureBits)]) -> Hit {
        let n = &self.nodes[node];
        // The entire query's positive weight sum was checked up front.
        let score = query
            .iter()
            .filter(|(_, bits)| bits.iter().all(|&(slot, bit)| n.signature[slot] & bit != 0))
            .map(|(term, _)| term.weight)
            .sum();
        Hit {
            id: n.min_id,
            score,
        }
    }

    /// Exact top-k for positive weighted term presence. An incomplete traversal
    /// returns an error, not a purported complete ranking. Caller must recheck
    /// current authorization and actual evidence cost before restoring content.
    pub fn search(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        query: &[QueryTerm],
        k: usize,
        limits: QueryLimits,
    ) -> Result<SearchResult, Error> {
        require(registry, policy)?;
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if query.len() > limits.query_terms
            || k > limits.results
            || query.iter().any(|q| q.weight == 0)
        {
            return Err(Error::InvalidQuery);
        }
        let mut ids = BTreeSet::new();
        let mut sum = 0u64;
        for q in query {
            if !ids.insert(q.id) {
                return Err(Error::InvalidQuery);
            }
            sum = sum.checked_add(q.weight).ok_or(Error::InvalidQuery)?;
        }
        let query = query
            .iter()
            .map(|&q| (q, signature_bits(q.id)))
            .collect::<Vec<_>>();
        let mut result = SearchResult {
            hits: vec![],
            examined_nodes: 0,
            exact_leaves: 0,
        };
        if self.nodes.is_empty() || k == 0 || sum == 0 {
            return Ok(result);
        }
        let mut frontier = BinaryHeap::<(Hit, usize)>::new();
        let mut best = BinaryHeap::<Reverse<Hit>>::new();
        // A complete flat fallback is only eligible if the caller's exact-leaf
        // budget covers every page. Never expand a smaller resource grant.
        let mut examined =
            (limits.leaves >= self.pages.len()).then(|| vec![0u64; self.pages.len().div_ceil(64)]);
        let fallback_at = (self.pages.len() / 16).max(64);
        let mut examine = |node, frontier: &mut BinaryHeap<(Hit, usize)>| -> Result<(), Error> {
            if result.examined_nodes >= limits.nodes {
                return Err(Error::BudgetExhausted);
            }
            result.examined_nodes += 1;
            let bound = self.bound(node, &query);
            if bound.score > 0 {
                frontier.push((bound, node));
            }
            Ok(())
        };
        examine(self.nodes.len() - 1, &mut frontier)?;
        while let Some((bound, node)) = frontier.pop() {
            if best.len() == k && bound <= best.peek().expect("full heap").0 {
                break;
            }
            match self.nodes[node].branch {
                Branch::Leaf(i) => {
                    if result.exact_leaves >= limits.leaves {
                        return Err(Error::BudgetExhausted);
                    }
                    result.exact_leaves += 1;
                    if let Some(bits) = &mut examined {
                        bits[i / 64] |= 1u64 << (i % 64);
                    }
                    consider(&self.pages[i], &query, k, &mut best);
                    if result.exact_leaves >= fallback_at {
                        if let Some(bits) = examined.take() {
                            // Include every as-yet unexamined page, even if its
                            // tree node was pruned. Counts remain exact and
                            // results identical; no hidden leaf work is allowed.
                            for (i, page) in self.pages.iter().enumerate() {
                                if bits[i / 64] & (1u64 << (i % 64)) == 0 {
                                    if result.exact_leaves >= limits.leaves {
                                        return Err(Error::BudgetExhausted);
                                    }
                                    result.exact_leaves += 1;
                                    consider(page, &query, k, &mut best);
                                }
                            }
                            break;
                        }
                    }
                }
                Branch::Children { first, end } => {
                    for child in first..end {
                        examine(child, &mut frontier)?;
                    }
                }
            }
        }
        result.hits = best.into_iter().map(|r| r.0).collect();
        result.hits.sort_unstable_by(|a, b| b.cmp(a));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn gate() -> (QPageRegistry, VariantPolicy) {
        let v = AdvancedQPageVariant::Hierarchical;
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
            tokenizer_identity: [3; 32],
        }
    }
    fn limits() -> Limits {
        Limits {
            pages: 131072,
            terms: 4_000_000,
            terms_per_page: 1024,
        }
    }
    fn qlimits() -> QueryLimits {
        QueryLimits {
            query_terms: 64,
            results: 256,
            nodes: 200_000,
            leaves: 131072,
        }
    }
    fn oracle(pages: &[Page], query: &[QueryTerm], k: usize) -> Vec<Hit> {
        let mut out = pages
            .iter()
            .filter_map(|p| {
                let score = query
                    .iter()
                    .filter(|q| p.terms.contains(&q.id))
                    .map(|q| q.weight)
                    .sum();
                (score > 0).then_some(Hit { id: p.id, score })
            })
            .collect::<Vec<_>>();
        out.sort_unstable_by(|a, b| b.cmp(a));
        out.truncate(k);
        out
    }
    #[test]
    fn exact_ties_collision_and_budget() {
        let (r, p) = gate();
        let a = 7;
        let b = (8..1_000_000)
            .find(|&b| signature_bits(a) == signature_bits(b))
            .unwrap();
        let pages = vec![
            Page {
                id: 4,
                group: 0,
                terms: vec![a],
            },
            Page {
                id: 2,
                group: 1,
                terms: vec![a],
            },
            Page {
                id: 1,
                group: 2,
                terms: vec![b],
            },
        ];
        let index = Hierarchy::build(&r, &p, scope(), pages.clone(), limits()).unwrap();
        let q = [QueryTerm { id: a, weight: 3 }];
        let result = index.search(&r, &p, scope(), &q, 1, qlimits()).unwrap();
        assert_eq!(result.hits, vec![Hit { id: 2, score: 3 }]);
        let mut cap = qlimits();
        cap.leaves = 0;
        assert_eq!(
            index.search(&r, &p, scope(), &q, 1, cap),
            Err(Error::BudgetExhausted)
        );
        let mut cap = qlimits();
        cap.nodes = 0;
        assert_eq!(
            index.search(&r, &p, scope(), &q, 1, cap),
            Err(Error::BudgetExhausted)
        );
    }
    #[test]
    fn scope_policy_and_malformed_inputs_refused() {
        let (mut r, mut p) = gate();
        let pages = vec![Page {
            id: 1,
            group: 0,
            terms: vec![1, 2],
        }];
        let index = Hierarchy::build(&r, &p, scope(), pages.clone(), limits()).unwrap();
        let mut wrong = scope();
        wrong.tokenizer_identity = [8; 32];
        assert_eq!(
            index.search(&r, &p, wrong, &[], 1, qlimits()),
            Err(Error::ScopeMismatch)
        );
        let mut wrong = scope();
        wrong.projection_identity = [8; 32];
        assert_eq!(
            index.search(&r, &p, wrong, &[], 1, qlimits()),
            Err(Error::ScopeMismatch)
        );
        assert!(matches!(
            Hierarchy::build(
                &r,
                &p,
                scope(),
                vec![pages[0].clone(), pages[0].clone()],
                limits()
            ),
            Err(Error::DuplicatePage(1))
        ));
        assert!(matches!(
            Hierarchy::build(
                &r,
                &p,
                scope(),
                vec![Page {
                    id: 2,
                    group: 0,
                    terms: vec![1, 1]
                }],
                limits()
            ),
            Err(Error::DuplicateTerm(2))
        ));
        assert_eq!(
            index.search(
                &r,
                &p,
                scope(),
                &[
                    QueryTerm {
                        id: 1,
                        weight: u64::MAX
                    },
                    QueryTerm { id: 2, weight: 1 }
                ],
                1,
                qlimits()
            ),
            Err(Error::InvalidQuery)
        );
        p.revoke(AdvancedQPageVariant::Hierarchical);
        assert_eq!(
            index.search(&r, &p, scope(), &[], 1, qlimits()),
            Err(Error::NotAdmitted)
        );
        p.permit(AdvancedQPageVariant::Hierarchical);
        r.deactivate(AdvancedQPageVariant::Hierarchical);
        assert_eq!(
            index.search(&r, &p, scope(), &[], 1, qlimits()),
            Err(Error::NotAdmitted)
        );
    }
    #[test]
    fn double_collision_falls_back_only_with_a_full_leaf_grant() {
        let (r, p) = gate();
        let other = (1..1_000_000)
            .find(|&v| signature_bits(v) == signature_bits(0))
            .unwrap();
        let pages = (0..300)
            .map(|id| Page {
                id,
                group: id / 10,
                terms: vec![other],
            })
            .collect::<Vec<_>>();
        let index = Hierarchy::build(&r, &p, scope(), pages, limits()).unwrap();
        let query = [QueryTerm { id: 0, weight: 1 }];
        let full = index
            .search(&r, &p, scope(), &query, 10, qlimits())
            .unwrap();
        assert!(full.hits.is_empty());
        assert_eq!(full.exact_leaves, 300);
        assert!(full.examined_nodes < 300);
        let mut cap = qlimits();
        cap.leaves = 100;
        assert_eq!(
            index.search(&r, &p, scope(), &query, 10, cap),
            Err(Error::BudgetExhausted)
        );
    }

    #[test]
    fn exact_against_independent_flat_scan() {
        let (r, p) = gate();
        let mut seed = 19u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        for n in 0..96 {
            let pages = (0..n)
                .rev()
                .map(|id| {
                    let terms = (0..next() % 15)
                        .map(|_| (next() % 256) as u32)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    Page {
                        id,
                        group: next() % 9,
                        terms,
                    }
                })
                .collect::<Vec<_>>();
            let index = Hierarchy::build(&r, &p, scope(), pages.clone(), limits()).unwrap();
            for _ in 0..128 {
                let query = (0..next() % 9)
                    .map(|_| (next() % 256) as u32)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|id| QueryTerm {
                        id,
                        weight: 1 + next() % 10,
                    })
                    .collect::<Vec<_>>();
                let k = (next() % 12) as usize;
                assert_eq!(
                    index
                        .search(&r, &p, scope(), &query, k, qlimits())
                        .unwrap()
                        .hits,
                    oracle(&pages, &query, k)
                );
            }
        }
    }
}
