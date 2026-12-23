//! Experimental merge of explicitly admitted, in-memory candidate sets.
//! No provider, network, tenant lookup, credentials, or cross-tenant access
//! is performed here. The host must authorize the requested exact snapshots
//! and score identity independently before constructing this request.
use crate::evidence::{Budget, Candidate, EvidenceIndex, QueryContext, Ranked, Scope};
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeKey([u8; 32], [u8; 32]);
impl From<Scope> for ScopeKey {
    fn from(value: Scope) -> Self {
        Self(value.tenant_identity, value.projection_identity)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Grant<'a> {
    /// Explicit authorized snapshots: one per tenant. A grant is a pure
    /// value from the host, not a credential and not an authorization system.
    pub scopes: &'a [Scope],
    pub score_identity: [u8; 32],
    pub max_sources: usize,
    pub max_candidates_total: usize,
    pub top_k: usize,
    pub authority_weights: [u16; 4],
}

pub struct Source<'a> {
    pub index: &'a EvidenceIndex,
    pub query: QueryContext,
    pub registry: &'a QPageRegistry,
    pub policy: &'a VariantPolicy,
    pub score_identity: [u8; 32],
    /// The complete candidate set submitted for this admitted source.
    pub candidates: &'a [Candidate],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualifiedPage {
    pub scope: Scope,
    pub ranked: Ranked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidGrant,
    NotAdmitted,
    ScopeMismatch,
    ScoreMismatch,
    BudgetExhausted,
    SourceRejected,
}

/// Merge the local top-k lists under the same preference and scores.
/// Local top-k is sufficient for the global top-k with the declared
/// deterministic order. This does not discover additional source candidates.
/// A denial, missing source, malformed grant or incomplete budget rejects
/// the complete operation, not just one tenant. No implicit tenant widening.
pub fn rank(grant: Grant<'_>, sources: &[Source<'_>]) -> Result<Vec<QualifiedPage>, Error> {
    if grant.score_identity == [0; 32]
        || grant.scopes.is_empty()
        || grant.max_sources > 16
        || grant.max_candidates_total > 1_000_000
        || grant.top_k > 256
    {
        return Err(Error::InvalidGrant);
    }
    if sources.len() > grant.max_sources || grant.scopes.len() > grant.max_sources {
        return Err(Error::BudgetExhausted);
    }
    let mut allowed = BTreeSet::new();
    let mut tenants = BTreeSet::new();
    for &scope in grant.scopes {
        if scope.tenant_identity == [0; 32]
            || scope.projection_identity == [0; 32]
            || !tenants.insert(scope.tenant_identity)
            || !allowed.insert(ScopeKey::from(scope))
        {
            return Err(Error::InvalidGrant);
        }
    }
    let mut seen = BTreeSet::new();
    let mut sum = 0usize;
    // Complete admission before ranking any source.
    for source in sources {
        let scope = ScopeKey::from(source.query.scope);
        if !allowed.contains(&scope) || !seen.insert(scope) {
            return Err(Error::ScopeMismatch);
        }
        if source.score_identity != grant.score_identity {
            return Err(Error::ScoreMismatch);
        }
        source.policy.validate().map_err(|_| Error::NotAdmitted)?;
        for v in [
            AdvancedQPageVariant::MultiTenantFederated,
            AdvancedQPageVariant::ComplianceTagged,
            AdvancedQPageVariant::AuthorityWeighted,
        ] {
            if !source.registry.is_active(v)
                || source.policy.evaluate(v) != ActivationDecision::Allowed
            {
                return Err(Error::NotAdmitted);
            }
        }
        // Never increase the individual authorized output or work limit.
        if source.query.budget.max_returned < grant.top_k
            || source.candidates.len() > source.query.budget.max_candidates
        {
            return Err(Error::BudgetExhausted);
        }
        sum = sum
            .checked_add(source.candidates.len())
            .ok_or(Error::BudgetExhausted)?;
        if sum > grant.max_candidates_total {
            return Err(Error::BudgetExhausted);
        }
    }
    if seen != allowed {
        return Err(Error::ScopeMismatch);
    }
    let mut merged = Vec::new();
    for source in sources {
        let mut query = source.query;
        query.budget = Budget {
            max_returned: grant.top_k,
            ..query.budget
        };
        let ranked = source
            .index
            .rank(
                query,
                source.registry,
                source.policy,
                source.candidates,
                grant.authority_weights,
            )
            .map_err(|_| Error::SourceRejected)?;
        merged.extend(ranked.into_iter().map(|ranked| QualifiedPage {
            scope: query.scope,
            ranked,
        }));
    }
    merged.sort_unstable_by(|a, b| {
        b.ranked
            .weighted_relevance
            .cmp(&a.ranked.weighted_relevance)
            .then_with(|| b.ranked.relevance.cmp(&a.ranked.relevance))
            .then_with(|| a.scope.tenant_identity.cmp(&b.scope.tenant_identity))
            .then_with(|| a.ranked.evidence.page.cmp(&b.ranked.evidence.page))
    });
    merged.truncate(grant.top_k);
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{AuthorityClass, Compliance, Evidence, Stance};
    fn scope(i: u8) -> Scope {
        Scope {
            tenant_identity: [i; 32],
            projection_identity: [i + 10; 32],
        }
    }
    fn admission() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        for v in [
            AdvancedQPageVariant::MultiTenantFederated,
            AdvancedQPageVariant::AuthorityWeighted,
            AdvancedQPageVariant::ComplianceTagged,
        ] {
            r.activate(v);
            p.permit(v);
        }
        (r, p)
    }
    fn query(scope: Scope) -> QueryContext {
        QueryContext {
            scope,
            compliance: Compliance {
                recognized_tags: 3,
                allowed_tags: 1,
            },
            budget: Budget {
                max_candidates: 128,
                max_returned: 128,
                max_families: 128,
            },
        }
    }
    fn grant(scopes: &[Scope], top_k: usize) -> Grant<'_> {
        Grant {
            scopes,
            score_identity: [9; 32],
            max_sources: 4,
            max_candidates_total: 256,
            top_k,
            authority_weights: [1, 2, 3, 4],
        }
    }
    fn evidence(i: u64, tags: u64) -> Evidence {
        Evidence {
            page: i,
            source_family: i,
            proposition: 1,
            authority: AuthorityClass::Primary,
            stance: Stance::Supports,
            tags,
        }
    }
    #[test]
    fn exact_scope_admission_revocation_prevents_partial_results() {
        let scopes = [scope(1), scope(2)];
        let (r, p) = admission();
        let (r2, mut p2) = admission();
        let a = EvidenceIndex::new(&r, &p, scopes[0], &[evidence(1, 1)], 1).unwrap();
        let b = EvidenceIndex::new(&r2, &p2, scopes[1], &[evidence(1, 1)], 1).unwrap();
        let c = [Candidate {
            page: 1,
            relevance: 17,
        }];
        let sources = [
            Source {
                index: &a,
                query: query(scopes[0]),
                registry: &r,
                policy: &p,
                score_identity: [9; 32],
                candidates: &c,
            },
            Source {
                index: &b,
                query: query(scopes[1]),
                registry: &r2,
                policy: &p2,
                score_identity: [9; 32],
                candidates: &c,
            },
        ];
        assert_eq!(
            rank(grant(&scopes, 2), &sources)
                .unwrap()
                .iter()
                .map(|x| x.scope)
                .collect::<Vec<_>>(),
            scopes
        );
        assert_eq!(
            rank(grant(&scopes, 2), &sources[..1]),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            rank(grant(&scopes[..1], 2), &sources),
            Err(Error::ScopeMismatch)
        );
        p2.revoke(AdvancedQPageVariant::MultiTenantFederated);
        let sources = [
            Source {
                index: &a,
                query: query(scopes[0]),
                registry: &r,
                policy: &p,
                score_identity: [9; 32],
                candidates: &c,
            },
            Source {
                index: &b,
                query: query(scopes[1]),
                registry: &r2,
                policy: &p2,
                score_identity: [9; 32],
                candidates: &c,
            },
        ];
        assert_eq!(rank(grant(&scopes, 2), &sources), Err(Error::NotAdmitted));
    }

    #[test]
    fn independent_global_full_sort_matches_local_top_k_merge() {
        let scopes = [scope(1), scope(2)];
        let (r, p) = admission();
        let mut state = 0x9e3779b9_u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state >> 32
        };
        for _ in 0..128 {
            let a: Vec<_> = (1..=64).map(|i| evidence(i, 1 + next() % 3)).collect();
            let b: Vec<_> = (1..=64).map(|i| evidence(i, 1 + next() % 3)).collect();
            let ac: Vec<_> = a
                .iter()
                .map(|e| Candidate {
                    page: e.page,
                    relevance: (next() % 12) as u32,
                })
                .collect();
            let bc: Vec<_> = b
                .iter()
                .map(|e| Candidate {
                    page: e.page,
                    relevance: (next() % 12) as u32,
                })
                .collect();
            let ai = EvidenceIndex::new(&r, &p, scopes[0], &a, 64).unwrap();
            let bi = EvidenceIndex::new(&r, &p, scopes[1], &b, 64).unwrap();
            let mut reference = Vec::new();
            for (i, (rows, cs)) in [(&a, &ac), (&b, &bc)].into_iter().enumerate() {
                reference.extend(
                    rows.iter()
                        .zip(cs)
                        .filter(|(row, _)| row.tags == 1)
                        .map(|(row, c)| (std::cmp::Reverse(c.relevance), i as u8 + 1, row.page)),
                );
            }
            reference.sort();
            let sources = [
                Source {
                    index: &ai,
                    query: query(scopes[0]),
                    registry: &r,
                    policy: &p,
                    score_identity: [9; 32],
                    candidates: &ac,
                },
                Source {
                    index: &bi,
                    query: query(scopes[1]),
                    registry: &r,
                    policy: &p,
                    score_identity: [9; 32],
                    candidates: &bc,
                },
            ];
            for k in 0..=64 {
                let got = rank(grant(&scopes, k), &sources).unwrap();
                assert_eq!(
                    got.iter()
                        .map(|x| (
                            std::cmp::Reverse(x.ranked.relevance),
                            x.scope.tenant_identity[0],
                            x.ranked.evidence.page
                        ))
                        .collect::<Vec<_>>(),
                    reference.iter().take(k).copied().collect::<Vec<_>>()
                );
            }
        }
    }
}
