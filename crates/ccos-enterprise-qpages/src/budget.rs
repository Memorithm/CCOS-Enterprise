//! Opt-in CostBounded Q-Page planning over already authorized, ranked metadata.
//!
//! This is a pure planner, not a memory provider or authorization boundary. The
//! admitted host must supply candidates from ONE authorized context, token counts
//! from its fixed tokenizer and byte costs from its actual serialization. It must
//! revalidate admission and actual measured cost before restoring content. No
//! payload, tenant policy, persistent storage, page tier or weight is mutated.

use std::collections::BTreeSet;
use std::fmt;

use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};

/// Stable caller-bound page identity and independently supplied costs. Input
/// order is the ranking, and page ids have no authority or routing meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedPage {
    pub id: u64,
    pub tokens: u64,
    pub bytes: u64,
}

/// Independent upper bounds for the working set and metadata considered.
/// A zero working-set bound is valid and selects no pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageBudget {
    pub max_tokens: u64,
    pub max_bytes: u64,
    pub max_pages: usize,
    pub max_candidates: usize,
}

/// Ordered restore plan. Unselected pages remain untouched and available to
/// the host; this result grants no access, does not restore them and never evicts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagePlan {
    pub selected: Vec<u64>,
    pub tokens: u64,
    pub bytes: u64,
    /// Number of candidates that did not fit this working set.
    pub deferred: usize,
}

/// A refused plan has no partial result and makes no state change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    InvalidPolicy,
    VariantNotAdmitted,
    TooManyCandidates { provided: usize, maximum: usize },
    DuplicatePage(u64),
    InvalidCost(u64),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => write!(f, "invalid Q-Page policy schema"),
            Self::VariantNotAdmitted => write!(f, "CostBounded Q-Page variant not admitted"),
            Self::TooManyCandidates { provided, maximum } => {
                write!(f, "{provided} candidates exceed budget {maximum}")
            }
            Self::DuplicatePage(id) => write!(f, "duplicate page {id}"),
            Self::InvalidCost(id) => write!(f, "zero token or byte cost for page {id}"),
        }
    }
}
impl std::error::Error for PlanError {}

/// Plan greedy rank-preserving recall, skipping pages too big for the remaining
/// budget rather than blocking all lower-ranked eligible pages. Never reorder
/// ties, infer similarity or trust, or claim globally optimal knapsack value.
///
/// Both activation and the current policy must permit CostBounded. Candidate
/// validation is performed for the entire supplied list before choosing pages,
/// including candidates after the eventual page cap. Allocation is bounded by
/// candidate and selected-page limits; cost addition is guarded by subtraction.
pub fn plan(
    registry: &QPageRegistry,
    policy: &VariantPolicy,
    ranked: &[RankedPage],
    budget: PageBudget,
) -> Result<PagePlan, PlanError> {
    policy.validate().map_err(|_| PlanError::InvalidPolicy)?;
    let variant = AdvancedQPageVariant::CostBounded;
    if !registry.is_active(variant) || policy.evaluate(variant) != ActivationDecision::Allowed {
        return Err(PlanError::VariantNotAdmitted);
    }
    if ranked.len() > budget.max_candidates {
        return Err(PlanError::TooManyCandidates {
            provided: ranked.len(),
            maximum: budget.max_candidates,
        });
    }
    let mut seen = BTreeSet::new();
    for p in ranked {
        if p.tokens == 0 || p.bytes == 0 {
            return Err(PlanError::InvalidCost(p.id));
        }
        if !seen.insert(p.id) {
            return Err(PlanError::DuplicatePage(p.id));
        }
    }
    let mut out = PagePlan {
        selected: Vec::new(),
        tokens: 0,
        bytes: 0,
        deferred: ranked.len(),
    };
    for p in ranked {
        if out.selected.len() == budget.max_pages {
            break;
        }
        if p.tokens > budget.max_tokens - out.tokens || p.bytes > budget.max_bytes - out.bytes {
            continue;
        }
        out.tokens += p.tokens;
        out.bytes += p.bytes;
        out.selected.push(p.id);
        out.deferred -= 1;
    }
    Ok(out)
}

/// Actual serialized byte cost of one complete candidate. The host must
/// measure the complete wire envelope separately and recheck the final result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerializedPage {
    pub id: u64,
    pub json_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerializedPageBudget {
    pub max_json_bytes: u64,
    pub max_pages: usize,
    pub max_candidates: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedPagePlan {
    pub selected: Vec<u64>,
    pub json_bytes: u64,
    pub deferred: usize,
}

/// Byte-only specialization of the shared rank-preserving planner. The
/// internal unit is one count per page, not a language-model token.
pub fn plan_serialized(
    registry: &QPageRegistry,
    policy: &VariantPolicy,
    ranked: &[SerializedPage],
    budget: SerializedPageBudget,
) -> Result<SerializedPagePlan, PlanError> {
    if ranked.len() > budget.max_candidates {
        return Err(PlanError::TooManyCandidates {
            provided: ranked.len(),
            maximum: budget.max_candidates,
        });
    }
    let pages: Vec<_> = ranked
        .iter()
        .map(|p| RankedPage {
            id: p.id,
            tokens: 1,
            bytes: p.json_bytes,
        })
        .collect();
    let result = plan(
        registry,
        policy,
        &pages,
        PageBudget {
            max_tokens: u64::MAX,
            max_bytes: budget.max_json_bytes,
            max_pages: budget.max_pages,
            max_candidates: budget.max_candidates,
        },
    )?;
    Ok(SerializedPagePlan {
        selected: result.selected,
        json_bytes: result.bytes,
        deferred: result.deferred,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        p.permit(AdvancedQPageVariant::CostBounded);
        r.activate(AdvancedQPageVariant::CostBounded);
        (r, p)
    }
    fn b(tokens: u64, bytes: u64, pages: usize, candidates: usize) -> PageBudget {
        PageBudget {
            max_tokens: tokens,
            max_bytes: bytes,
            max_pages: pages,
            max_candidates: candidates,
        }
    }
    fn p(id: u64, tokens: u64, bytes: u64) -> RankedPage {
        RankedPage { id, tokens, bytes }
    }
    #[test]
    fn current_policy_and_registry_both_required() {
        let (mut r, mut policy) = admitted();
        let ranked = [p(1, 1, 1)];
        let budget = b(1, 1, 1, 1);
        assert_eq!(
            plan(&r, &policy, &ranked, budget).unwrap().selected,
            vec![1]
        );
        policy.revoke(AdvancedQPageVariant::CostBounded);
        assert_eq!(
            plan(&r, &policy, &ranked, budget),
            Err(PlanError::VariantNotAdmitted)
        );
        policy.permit(AdvancedQPageVariant::CostBounded);
        r.deactivate(AdvancedQPageVariant::CostBounded);
        assert_eq!(
            plan(&r, &policy, &ranked, budget),
            Err(PlanError::VariantNotAdmitted)
        );
        r.activate(AdvancedQPageVariant::CostBounded);
        policy.schema_version += 1;
        assert_eq!(
            plan(&r, &policy, &ranked, budget),
            Err(PlanError::InvalidPolicy)
        );
    }
    #[test]
    fn preserves_rank_and_skips_oversized_pages() {
        let (r, pol) = admitted();
        let ranked = [p(4, 11, 1), p(8, 3, 7), p(6, 1, 15), p(2, 5, 4), p(3, 3, 1)];
        let got = plan(&r, &pol, &ranked, b(10, 12, 4, 5)).unwrap();
        assert_eq!(
            got,
            PagePlan {
                selected: vec![8, 2],
                tokens: 8,
                bytes: 11,
                deferred: 3
            }
        );
        assert_eq!(
            plan(&r, &pol, &ranked, b(10, 12, 1, 5)).unwrap().selected,
            vec![8]
        );
    }
    #[test]
    fn rejects_duplicates_and_zero_cost_even_beyond_selected_cap() {
        let (r, pol) = admitted();
        assert_eq!(
            plan(&r, &pol, &[p(1, 1, 1), p(1, 1, 1)], b(1, 1, 1, 2)),
            Err(PlanError::DuplicatePage(1))
        );
        assert_eq!(
            plan(&r, &pol, &[p(1, 1, 1), p(2, 0, 1)], b(1, 1, 1, 2)),
            Err(PlanError::InvalidCost(2))
        );
        assert_eq!(
            plan(&r, &pol, &[p(1, 1, 1), p(2, 1, 0)], b(1, 1, 1, 2)),
            Err(PlanError::InvalidCost(2))
        );
        assert_eq!(
            plan(&r, &pol, &[p(1, 1, 1)], b(1, 1, 1, 0)),
            Err(PlanError::TooManyCandidates {
                provided: 1,
                maximum: 0
            })
        );
    }
    #[test]
    fn zero_limits_and_u64_max_are_safe() {
        let (r, pol) = admitted();
        let ranked = [p(1, u64::MAX, u64::MAX), p(2, 1, 1)];
        assert_eq!(
            plan(&r, &pol, &ranked, b(u64::MAX, u64::MAX, 2, 2)).unwrap(),
            PagePlan {
                selected: vec![1],
                tokens: u64::MAX,
                bytes: u64::MAX,
                deferred: 1
            }
        );
        assert_eq!(
            plan(&r, &pol, &ranked, b(0, u64::MAX, 2, 2))
                .unwrap()
                .deferred,
            2
        );
        assert_eq!(
            plan(&r, &pol, &ranked, b(u64::MAX, u64::MAX, 0, 2))
                .unwrap()
                .selected
                .len(),
            0
        );
    }
    #[test]
    fn eight_million_token_metadata_keeps_working_budget_bounded() {
        let (r, pol) = admitted();
        let ranked: Vec<_> = (0..40_000).map(|id| p(id, 200, 800)).collect();
        assert_eq!(ranked.iter().map(|x| x.tokens).sum::<u64>(), 8_000_000);
        let got = plan(&r, &pol, &ranked, b(32_768, 131_072, 64, 40_000)).unwrap();
        assert_eq!(got.selected, (0..64).collect::<Vec<_>>());
        assert_eq!(
            (got.tokens, got.bytes, got.deferred),
            (12_800, 51_200, 39_936)
        );
        let tiny = plan(&r, &pol, &ranked, b(32_768, 1_024, 64, 40_000)).unwrap();
        assert_eq!((tiny.selected.len(), tiny.bytes), (1, 800));
    }
    #[test]
    fn independent_u128_accumulator_matches_bounded_planner() {
        let (r, pol) = admitted();
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rand = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        for _ in 0..10_000 {
            let ranked: Vec<_> = (0..12)
                .map(|id| p(id, 1 + rand() % 30, 1 + rand() % 100))
                .collect();
            let limit = b(rand() % 180, rand() % 700, (rand() % 13) as usize, 12);
            let mut ids = Vec::new();
            let (mut t, mut z) = (0u128, 0u128);
            for page in &ranked {
                let (a, h) = (t + page.tokens as u128, z + page.bytes as u128);
                if ids.len() < limit.max_pages
                    && a <= limit.max_tokens as u128
                    && h <= limit.max_bytes as u128
                {
                    ids.push(page.id);
                    t = a;
                    z = h;
                }
            }
            let got = plan(&r, &pol, &ranked, limit).unwrap();
            assert_eq!(got.selected, ids);
            assert_eq!((got.tokens as u128, got.bytes as u128), (t, z));
            assert_eq!(got.deferred, ranked.len() - ids.len());
        }
    }
}
