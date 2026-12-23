//! Experimental evidence retrieval primitives. The host must supply a scope
//! and already-admitted evidence metadata from its governed snapshot. Policy
//! activation and labels are not credentials; this module never grants access
//! or promotes evidence to verified knowledge.
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_identity: [u8; 32],
    pub projection_identity: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorityClass {
    Unrated,
    Secondary,
    Primary,
    Reviewed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stance {
    Supports,
    Objects,
    Unknown,
}

/// Host-admitted metadata only. Family identities must be assigned from
/// provenance groups, not self-reported by documents or their authors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    pub page: u64,
    pub source_family: u64,
    pub proposition: u64,
    pub authority: AuthorityClass,
    pub stance: Stance,
    /// All classifications required for this page; zero means unknown.
    pub tags: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub page: u64,
    /// Retrieval relevance, calibrated to [0, 1_000_000] by the caller.
    /// This is not a probability that the proposition is true.
    pub relevance: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compliance {
    /// Host-defined recognized classification bits.
    pub recognized_tags: u64,
    /// The caller has already been authorized for these classifications.
    pub allowed_tags: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub max_candidates: usize,
    pub max_returned: usize,
    pub max_families: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryContext {
    pub scope: Scope,
    pub compliance: Compliance,
    pub budget: Budget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    NotAdmitted,
    ScopeMismatch,
    InvalidInput,
    BudgetExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ranked {
    pub evidence: Evidence,
    pub relevance: u32,
    pub weighted_relevance: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FamilyEvidence {
    pub source_family: u64,
    /// Stable representative evidence identity for each stance.
    pub support_page: Option<u64>,
    pub objection_page: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consensus {
    Insufficient,
    Contradictory,
    CorroboratedCandidate,
    ObjectionCandidate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusResult {
    pub supporting_only: usize,
    pub objecting_only: usize,
    pub mixed_families: usize,
    pub result: Consensus,
    pub families: Vec<FamilyEvidence>,
}

fn require(
    registry: &QPageRegistry,
    policy: &VariantPolicy,
    variant: AdvancedQPageVariant,
) -> Result<(), Error> {
    policy.validate().map_err(|_| Error::InvalidPolicy)?;
    if !registry.is_active(variant) || policy.evaluate(variant) != ActivationDecision::Allowed {
        return Err(Error::NotAdmitted);
    }
    Ok(())
}

pub struct EvidenceIndex {
    scope: Scope,
    rows: BTreeMap<u64, Evidence>,
}

impl EvidenceIndex {
    pub fn new(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        rows: &[Evidence],
        max_rows: usize,
    ) -> Result<Self, Error> {
        require(registry, policy, AdvancedQPageVariant::ComplianceTagged)?;
        if scope.tenant_identity == [0; 32] || scope.projection_identity == [0; 32] {
            return Err(Error::InvalidInput);
        }
        if rows.len() > max_rows || max_rows > 1_000_000 {
            return Err(Error::BudgetExhausted);
        }
        let mut map = BTreeMap::new();
        for row in rows {
            if row.page == 0
                || row.source_family == 0
                || row.proposition == 0
                || map.insert(row.page, *row).is_some()
            {
                return Err(Error::InvalidInput);
            }
        }
        Ok(Self { scope, rows: map })
    }

    fn eligible(
        &self,
        context: QueryContext,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        candidates: &[Candidate],
    ) -> Result<Vec<(Evidence, u32)>, Error> {
        require(registry, policy, AdvancedQPageVariant::ComplianceTagged)?;
        let QueryContext {
            scope,
            compliance,
            budget,
        } = context;
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if compliance.allowed_tags & !compliance.recognized_tags != 0 {
            return Err(Error::InvalidInput);
        }
        if candidates.len() > budget.max_candidates
            || budget.max_candidates > 1_000_000
            || budget.max_returned > 256
            || budget.max_families > 65_536
        {
            return Err(Error::BudgetExhausted);
        }
        let mut seen = BTreeSet::new();
        let mut eligible = Vec::new();
        for candidate in candidates {
            if candidate.relevance > 1_000_000 || !seen.insert(candidate.page) {
                return Err(Error::InvalidInput);
            }
            let row = self.rows.get(&candidate.page).ok_or(Error::InvalidInput)?;
            // Unknown classification, unrecognized bits or missing permission
            // all exclude the item before ranking or family aggregation.
            if row.tags != 0
                && row.tags & !compliance.recognized_tags == 0
                && row.tags & !compliance.allowed_tags == 0
            {
                eligible.push((*row, candidate.relevance));
            }
        }
        Ok(eligible)
    }

    /// Rank only the admitted, compliant candidate population. Weights are a
    /// host-provided retrieval preference, never a truth/ACL decision.
    pub fn rank(
        &self,
        context: QueryContext,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        candidates: &[Candidate],
        weights: [u16; 4],
    ) -> Result<Vec<Ranked>, Error> {
        require(registry, policy, AdvancedQPageVariant::AuthorityWeighted)?;
        let budget = context.budget;
        let mut ranked: Vec<_> = self
            .eligible(context, registry, policy, candidates)?
            .into_iter()
            .map(|(evidence, relevance)| Ranked {
                evidence,
                relevance,
                weighted_relevance: u64::from(relevance)
                    * u64::from(weights[evidence.authority as usize]),
            })
            .collect();
        let compare = |a: &Ranked, b: &Ranked| {
            b.weighted_relevance
                .cmp(&a.weighted_relevance)
                .then_with(|| b.relevance.cmp(&a.relevance))
                .then_with(|| a.evidence.page.cmp(&b.evidence.page))
        };
        if budget.max_returned < ranked.len() {
            ranked.select_nth_unstable_by(budget.max_returned, compare);
            ranked.truncate(budget.max_returned);
        }
        ranked.sort_unstable_by(compare);
        Ok(ranked)
    }

    /// Count independent provenance families, not pages. A contradictory
    /// family or any opposing families prevents a positive consensus verdict.
    /// Missing and uncertain evidence is not a vote. This is retrieval
    /// diagnostics over an admitted candidate set, not proof of truth.
    pub fn consensus(
        &self,
        context: QueryContext,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        candidates: &[Candidate],
        proposition: u64,
        minimum_families: usize,
    ) -> Result<ConsensusResult, Error> {
        require(registry, policy, AdvancedQPageVariant::ConsensusMediated)?;
        let budget = context.budget;
        if proposition == 0 || minimum_families < 2 || minimum_families > budget.max_families {
            return Err(Error::InvalidInput);
        }
        let mut families = BTreeMap::<u64, FamilyEvidence>::new();
        for (row, _) in self.eligible(context, registry, policy, candidates)? {
            if row.proposition != proposition || row.stance == Stance::Unknown {
                continue;
            }
            if families.len() == budget.max_families && !families.contains_key(&row.source_family) {
                return Err(Error::BudgetExhausted);
            }
            let family = families.entry(row.source_family).or_insert(FamilyEvidence {
                source_family: row.source_family,
                ..FamilyEvidence::default()
            });
            let slot = match row.stance {
                Stance::Supports => &mut family.support_page,
                Stance::Objects => &mut family.objection_page,
                Stance::Unknown => continue,
            };
            *slot = Some(slot.map_or(row.page, |id| id.min(row.page)));
        }
        let mut supporting_only = 0;
        let mut objecting_only = 0;
        let mut mixed_families = 0;
        for family in families.values() {
            match (family.support_page, family.objection_page) {
                (Some(_), Some(_)) => mixed_families += 1,
                (Some(_), None) => supporting_only += 1,
                (None, Some(_)) => objecting_only += 1,
                (None, None) => {}
            }
        }
        let result = if mixed_families != 0 || supporting_only != 0 && objecting_only != 0 {
            Consensus::Contradictory
        } else if supporting_only >= minimum_families {
            Consensus::CorroboratedCandidate
        } else if objecting_only >= minimum_families {
            Consensus::ObjectionCandidate
        } else {
            Consensus::Insufficient
        };
        Ok(ConsensusResult {
            supporting_only,
            objecting_only,
            mixed_families,
            result,
            families: families.into_values().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            tenant_identity: [1; 32],
            projection_identity: [2; 32],
        }
    }
    fn admission() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        for variant in [
            AdvancedQPageVariant::ComplianceTagged,
            AdvancedQPageVariant::AuthorityWeighted,
            AdvancedQPageVariant::ConsensusMediated,
        ] {
            r.activate(variant);
            p.permit(variant);
        }
        (r, p)
    }
    fn budget() -> Budget {
        Budget {
            max_candidates: 4096,
            max_returned: 4,
            max_families: 512,
        }
    }
    fn compliance() -> Compliance {
        Compliance {
            recognized_tags: 7,
            allowed_tags: 3,
        }
    }
    fn query(scope: Scope, budget: Budget) -> QueryContext {
        QueryContext {
            scope,
            compliance: compliance(),
            budget,
        }
    }
    fn row(
        page: u64,
        family: u64,
        stance: Stance,
        tags: u64,
        authority: AuthorityClass,
    ) -> Evidence {
        Evidence {
            page,
            source_family: family,
            proposition: 7,
            stance,
            tags,
            authority,
        }
    }
    fn candidates(rows: &[Evidence]) -> Vec<Candidate> {
        rows.iter()
            .map(|r| Candidate {
                page: r.page,
                relevance: ((r.page * 139) % 1000) as u32,
            })
            .collect()
    }
    #[test]
    fn ranking_filters_before_top_k_and_revocation_is_immediate() {
        let (r, mut p) = admission();
        let rows = [
            row(1, 1, Stance::Supports, 4, AuthorityClass::Reviewed),
            row(2, 2, Stance::Objects, 0, AuthorityClass::Reviewed),
            row(3, 3, Stance::Supports, 1, AuthorityClass::Unrated),
            row(4, 4, Stance::Supports, 2, AuthorityClass::Primary),
            row(5, 5, Stance::Supports, 9, AuthorityClass::Reviewed),
        ];
        let idx = EvidenceIndex::new(&r, &p, scope(), &rows, 10).unwrap();
        let mut b = budget();
        b.max_returned = 1;
        let result = idx
            .rank(
                query(scope(), b),
                &r,
                &p,
                &candidates(&rows),
                [1, 2, 3, 100],
            )
            .unwrap();
        assert_eq!(result[0].evidence.page, 4);
        let mut foreign = scope();
        foreign.tenant_identity = [3; 32];
        assert_eq!(
            idx.rank(query(foreign, b), &r, &p, &[], [1; 4]),
            Err(Error::ScopeMismatch)
        );
        p.revoke(AdvancedQPageVariant::ComplianceTagged);
        assert_eq!(
            idx.rank(query(scope(), b), &r, &p, &[], [1; 4]),
            Err(Error::NotAdmitted)
        );
    }
    #[test]
    fn duplicated_documents_never_become_independent_votes() {
        let (r, p) = admission();
        let rows = [
            row(1, 1, Stance::Supports, 1, AuthorityClass::Primary),
            row(2, 1, Stance::Supports, 1, AuthorityClass::Reviewed),
            row(3, 2, Stance::Supports, 1, AuthorityClass::Unrated),
            row(4, 2, Stance::Objects, 1, AuthorityClass::Unrated),
            row(5, 3, Stance::Objects, 4, AuthorityClass::Reviewed),
        ];
        let idx = EvidenceIndex::new(&r, &p, scope(), &rows, 5).unwrap();
        let c = candidates(&rows);
        let get = |cs: &[Candidate]| {
            idx.consensus(query(scope(), budget()), &r, &p, cs, 7, 2)
                .unwrap()
        };
        assert_eq!(get(&c[..2]).result, Consensus::Insufficient);
        assert_eq!(get(&c[..3]).result, Consensus::CorroboratedCandidate);
        let result = get(&c);
        assert_eq!(result.result, Consensus::Contradictory);
        assert_eq!(
            (
                result.supporting_only,
                result.objecting_only,
                result.mixed_families
            ),
            (1, 0, 1)
        );
        assert_eq!(result.families[0].support_page, Some(1));
        assert_eq!(result.families[1].objection_page, Some(4));
    }
    #[test]
    fn consensus_matches_independent_family_masks_on_all_small_assignments() {
        let (r, p) = admission();
        for code in 0..729_u64 {
            let mut x = code;
            let rows: Vec<_> = (0..6)
                .map(|i| {
                    let stance = match x % 3 {
                        0 => Stance::Unknown,
                        1 => Stance::Supports,
                        _ => Stance::Objects,
                    };
                    x /= 3;
                    row(i + 1, 1 + i / 2, stance, 1, AuthorityClass::Unrated)
                })
                .collect();
            let idx = EvidenceIndex::new(&r, &p, scope(), &rows, 6).unwrap();
            let all = candidates(&rows);
            for mask in 0..64 {
                let mut family_masks = [0u8; 3];
                let cs: Vec<_> = all
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| {
                        if mask & (1 << i) == 0 {
                            return None;
                        }
                        family_masks[i / 2] |= match rows[i].stance {
                            Stance::Unknown => 0,
                            Stance::Supports => 1,
                            Stance::Objects => 2,
                        };
                        Some(*c)
                    })
                    .collect();
                let a = family_masks.iter().filter(|&&m| m == 1).count();
                let b = family_masks.iter().filter(|&&m| m == 2).count();
                let both = family_masks.iter().filter(|&&m| m == 3).count();
                let expected = match (a, b, both) {
                    (_, _, 1..) => Consensus::Contradictory,
                    (1.., 1.., 0) => Consensus::Contradictory,
                    (2.., 0, 0) => Consensus::CorroboratedCandidate,
                    (0, 2.., 0) => Consensus::ObjectionCandidate,
                    _ => Consensus::Insufficient,
                };
                let result = idx
                    .consensus(query(scope(), budget()), &r, &p, &cs, 7, 2)
                    .unwrap();
                assert_eq!(
                    (
                        result.supporting_only,
                        result.objecting_only,
                        result.mixed_families,
                        result.result
                    ),
                    (a, b, both, expected)
                );
            }
        }
    }

    #[test]
    fn bounded_query_refuses_duplicates_unknown_ids_and_incomplete_family_budget() {
        let (r, p) = admission();
        let rows = [
            row(1, 1, Stance::Supports, 1, AuthorityClass::Primary),
            row(2, 2, Stance::Supports, 1, AuthorityClass::Primary),
            row(3, 3, Stance::Supports, 1, AuthorityClass::Primary),
        ];
        let idx = EvidenceIndex::new(&r, &p, scope(), &rows, 3).unwrap();
        let c = candidates(&rows);
        let mut b = budget();
        b.max_families = 2;
        assert_eq!(
            idx.consensus(query(scope(), b), &r, &p, &c, 7, 2),
            Err(Error::BudgetExhausted)
        );
        assert_eq!(
            idx.rank(query(scope(), b), &r, &p, &[c[0], c[0]], [1; 4]),
            Err(Error::InvalidInput)
        );
        let bad = Candidate {
            page: 99,
            relevance: 10,
        };
        assert_eq!(
            idx.rank(query(scope(), b), &r, &p, &[bad], [1; 4]),
            Err(Error::InvalidInput)
        );
        b.max_candidates = 2;
        assert_eq!(
            idx.rank(query(scope(), b), &r, &p, &c, [1; 4]),
            Err(Error::BudgetExhausted)
        );
    }

    #[test]
    fn partial_top_k_matches_independent_full_sort_for_mixed_classifications() {
        let (r, p) = admission();
        let mut seed = 0x9e3779b9_u64;
        let mut random = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        let classes = [
            AuthorityClass::Unrated,
            AuthorityClass::Secondary,
            AuthorityClass::Primary,
            AuthorityClass::Reviewed,
        ];
        for _ in 0..256 {
            let rows: Vec<_> = (1..=64)
                .map(|i| {
                    row(
                        i,
                        1 + i % 12,
                        Stance::Supports,
                        random() % 16,
                        classes[(random() % 4) as usize],
                    )
                })
                .collect();
            let idx = EvidenceIndex::new(&r, &p, scope(), &rows, 64).unwrap();
            let candidates: Vec<_> = rows
                .iter()
                .map(|row| Candidate {
                    page: row.page,
                    relevance: (random() % 16) as u32,
                })
                .collect();
            let weights = [1, 3, 7, 11];
            let mut reference: Vec<_> = rows
                .iter()
                .zip(&candidates)
                .filter(|(row, _)| matches!(row.tags, 1..=3))
                .map(|(row, c)| {
                    let score = u64::from(c.relevance) * u64::from(weights[row.authority as usize]);
                    (
                        std::cmp::Reverse(score),
                        std::cmp::Reverse(c.relevance),
                        row.page,
                    )
                })
                .collect();
            reference.sort();
            for k in 0..=64 {
                let mut b = budget();
                b.max_returned = k;
                let actual = idx
                    .rank(query(scope(), b), &r, &p, &candidates, weights)
                    .unwrap();
                assert_eq!(
                    actual.iter().map(|v| v.evidence.page).collect::<Vec<_>>(),
                    reference.iter().take(k).map(|t| t.2).collect::<Vec<_>>()
                );
            }
        }
    }
}
