//! Bounded proposal gate for POSIT relationship dormancy. It does not create
//! or publish a connection, fetch a body, train a model or grant permission.
//! Current evidence and exact selected version/epoch must be supplied by the
//! governed owner. A proposal remains subordinate to the E5/E6 review gates.
use crate::connections::{Authority, ProofPin, Scope, Tier, Version, MAX_CANDIDATES, MAX_LINKS};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub wake_streak: u16,
    pub sleep_streak: u16,
    pub strong_score: i16,
    pub weak_score: i16,
    pub active_limit: usize,
    pub max_observations: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub tick: u64,
    pub version: Version,
    pub utility: i16,
    /// Optional independently admitted current proof from another declared
    /// family. A family label alone is not proof of scientific independence.
    pub rare_confirmation: Option<ProofPin>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Wake,
    Sleep,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub scope: Scope,
    pub expected_epoch: u64,
    pub link_id: u64,
    pub revision: u32,
    pub action: Action,
    pub observed_streak: u16,
    pub rare_confirmation: Option<ProofPin>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    Scope,
    Stale,
    Duplicate,
    Limit,
    Withdrawn,
}
#[derive(Debug, Clone, Copy)]
struct Counter {
    version: Version,
    last_tick: u64,
    strong: u16,
    weak: u16,
}
pub struct Gate {
    scope: Scope,
    epoch: u64,
    policy: Policy,
    counters: BTreeMap<u64, Counter>,
}
impl Gate {
    pub fn new(scope: Scope, epoch: u64, policy: Policy) -> Result<Self, Error> {
        if policy.wake_streak == 0
            || policy.sleep_streak == 0
            || policy.weak_score >= policy.strong_score
            || policy.active_limit == 0
            || policy.active_limit > MAX_LINKS
            || policy.max_observations == 0
            || policy.max_observations > MAX_CANDIDATES
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            scope,
            epoch,
            policy,
            counters: BTreeMap::new(),
        })
    }
    /// Re-pin after the reviewed publication. Scope changes require a fresh
    /// gate; stale samples from an earlier connection revision are discarded.
    /// No resources are reserved for all dormant edges on every inference.
    pub fn advance_epoch(&mut self, scope: Scope, epoch: u64) -> Result<(), Error> {
        if scope != self.scope {
            return Err(Error::Scope);
        }
        if epoch <= self.epoch {
            return Err(Error::Stale);
        }
        self.epoch = epoch;
        Ok(())
    }
    /// Evaluate only touched observations. The owner supplies real selected
    /// active_count. Proposed sleeps never free a slot until separately
    /// reviewed and published; wakes cannot exceed the remaining capacity.
    /// Invalid batch leaves all counters unchanged.
    pub fn propose(
        &mut self,
        authority: &Authority<'_>,
        epoch: u64,
        active_count: usize,
        observations: &[Observation],
    ) -> Result<Vec<Proposal>, Error> {
        if authority.scope != self.scope {
            return Err(Error::Scope);
        }
        if epoch != self.epoch {
            return Err(Error::Stale);
        }
        if active_count > MAX_LINKS || observations.len() > self.policy.max_observations {
            return Err(Error::Limit);
        }
        let mut updates = BTreeMap::new();
        let mut wakes = Vec::new();
        let mut sleeps = Vec::new();
        let mut seen = BTreeSet::new();
        for observation in observations {
            let v = observation.version;
            if v.key.id == 0
                || v.key.from >= self.scope.expert_count
                || v.key.to >= self.scope.expert_count
                || v.key.from == v.key.to
                || v.revision == 0
            {
                return Err(Error::Scope);
            }
            if !seen.insert(v.key.id) {
                return Err(Error::Duplicate);
            }
            if !authority.proofs.contains(&v.proof) {
                return Err(Error::Withdrawn);
            }
            if v.recorded_at > observation.tick
                || v.valid_from > observation.tick
                || v.valid_until.is_some_and(|end| observation.tick >= end)
            {
                return Err(Error::Stale);
            }
            if let Some(rare) = observation.rare_confirmation {
                if rare.family == v.proof.family || !authority.proofs.contains(&rare) {
                    return Err(Error::Withdrawn);
                }
            }
            let old = self.counters.get(&v.key.id).copied();
            if old.is_some_and(|c| {
                c.last_tick >= observation.tick
                    || c.version.key != v.key
                    || c.version.revision > v.revision
                    || (c.version.revision == v.revision && c.version != v)
            }) {
                return Err(Error::Stale);
            }
            let contiguous = old
                .filter(|c| c.version == v && c.last_tick.checked_add(1) == Some(observation.tick));
            let (mut strong, mut weak) = contiguous.map_or((0, 0), |c| (c.strong, c.weak));
            if observation.utility >= self.policy.strong_score {
                strong = strong.saturating_add(1);
                weak = 0;
            } else if observation.utility <= self.policy.weak_score {
                weak = weak.saturating_add(1);
                strong = 0;
            } else {
                strong = 0;
                weak = 0;
            }
            updates.insert(
                v.key.id,
                Counter {
                    version: v,
                    last_tick: observation.tick,
                    strong,
                    weak,
                },
            );
            let make = |action, streak, rare| Proposal {
                scope: self.scope,
                expected_epoch: epoch,
                link_id: v.key.id,
                revision: v.revision,
                action,
                observed_streak: streak,
                rare_confirmation: rare,
            };
            if v.tier == Tier::Active && weak >= self.policy.sleep_streak {
                sleeps.push((observation.utility, make(Action::Sleep, weak, None)));
            } else if v.tier != Tier::Active
                && (strong >= self.policy.wake_streak
                    || (observation.utility >= self.policy.strong_score
                        && observation.rare_confirmation.is_some()))
            {
                wakes.push((
                    observation.utility,
                    make(Action::Wake, strong, observation.rare_confirmation),
                ));
            }
        }
        let additional = updates
            .keys()
            .filter(|id| !self.counters.contains_key(id))
            .count();
        if self
            .counters
            .len()
            .checked_add(additional)
            .is_none_or(|n| n > MAX_LINKS)
        {
            return Err(Error::Limit);
        }
        self.counters.extend(updates);
        wakes.sort_unstable_by_key(|(utility, proposal)| {
            (std::cmp::Reverse(*utility), proposal.link_id)
        });
        sleeps.sort_unstable_by_key(|(utility, proposal)| (*utility, proposal.link_id));
        let slots = self.policy.active_limit.saturating_sub(active_count);
        Ok(sleeps
            .into_iter()
            .map(|(_, p)| p)
            .chain(wakes.into_iter().take(slots).map(|(_, p)| p))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{Key, Relation, Transition};
    const SCOPE: Scope = Scope {
        tenant: [1; 32],
        checkpoint: [2; 32],
        projection: [3; 32],
        provider_image: [4; 32],
        provider_generation: 1,
        expert_count: 256,
    };
    const PROOF: ProofPin = ProofPin {
        evidence: [5; 32],
        family: [6; 32],
    };
    const RARE: ProofPin = ProofPin {
        evidence: [7; 32],
        family: [8; 32],
    };
    fn policy(streak: u16) -> Policy {
        Policy {
            wake_streak: streak,
            sleep_streak: streak,
            strong_score: 10,
            weak_score: 0,
            active_limit: 32,
            max_observations: 256,
        }
    }
    fn version(i: u32, tier: Tier) -> Version {
        Version {
            key: Key {
                id: u64::from(i) + 1,
                from: i,
                to: (i + 1) % 256,
                relation: Relation::Cooperates,
            },
            revision: 1,
            recorded_at: 0,
            valid_from: 0,
            valid_until: None,
            tier,
            proof: PROOF,
            body_sha256: [20; 32],
            body_bytes: 128,
            priority: 1,
            approval: [9; 32],
            transition: Transition::Initial,
        }
    }
    #[derive(Debug, Default)]
    struct Metrics {
        oscillations: usize,
        old_retained: usize,
        stable_hits: usize,
        early_hits: usize,
        transitions: usize,
    }
    // Reference host simulator: it approves each proposal under the same cap,
    // advances a synthetic epoch and changes tier only. It is not E6 actual
    // publication, neural inference, or proof of biological behavior.
    fn trial(streak: Option<u16>) -> Metrics {
        let mut versions: Vec<_> = (0..256)
            .map(|i| {
                version(
                    i,
                    if i < 32 {
                        Tier::Active
                    } else {
                        Tier::Secondary
                    },
                )
            })
            .collect();
        let proofs = BTreeSet::from([PROOF, RARE]);
        let auth = Authority {
            scope: SCOPE,
            proofs: &proofs,
        };
        let mut gate = streak.map(|s| Gate::new(SCOPE, 0, policy(s)).unwrap());
        let mut epoch = 0;
        let mut result = Metrics::default();
        for tick in 1..=64u64 {
            let signals: Vec<_> = versions
                .iter()
                .enumerate()
                .map(|(i, v)| Observation {
                    tick,
                    version: *v,
                    utility: if i < 16
                        || (tick <= 32 && tick % 2 == 1)
                        || (tick > 32 && (32..48).contains(&i))
                    {
                        10
                    } else {
                        0
                    },
                    rare_confirmation: None,
                })
                .collect();
            let active = versions.iter().filter(|v| v.tier == Tier::Active).count();
            if let Some(gate) = &mut gate {
                let proposals = gate.propose(&auth, epoch, active, &signals).unwrap();
                for proposal in &proposals {
                    let v = &mut versions[proposal.link_id as usize - 1];
                    assert_eq!(v.revision, proposal.revision);
                    v.tier = match proposal.action {
                        Action::Wake => Tier::Active,
                        Action::Sleep => Tier::Secondary,
                    };
                    v.revision += 1;
                    v.recorded_at = tick;
                    result.transitions += 1;
                    if tick <= 32 {
                        result.oscillations += 1;
                    }
                }
                if !proposals.is_empty() {
                    epoch += 1;
                    gate.advance_epoch(SCOPE, epoch).unwrap();
                }
            }
            assert!(versions.iter().filter(|v| v.tier == Tier::Active).count() <= 32);
            result.old_retained += versions[..16]
                .iter()
                .filter(|v| v.tier == Tier::Active)
                .count();
            if tick <= 32 {
                result.early_hits += versions[16..32]
                    .iter()
                    .filter(|v| v.tier == Tier::Active)
                    .count();
            } else {
                result.stable_hits += versions[32..48]
                    .iter()
                    .filter(|v| v.tier == Tier::Active)
                    .count();
            }
        }
        result
    }
    #[test]
    fn morph256_equal_capacity_hysteresis_has_oscillation_and_transition_tradeoff() {
        let fixed = trial(None);
        let eager = trial(Some(1));
        let stable = trial(Some(3));
        assert_eq!(fixed.old_retained, 1024);
        assert_eq!(eager.old_retained, 1024);
        assert_eq!(stable.old_retained, 1024);
        assert!(eager.oscillations > 0);
        assert_eq!(stable.oscillations, 0);
        assert_eq!(fixed.stable_hits, 0);
        assert!(stable.stable_hits > fixed.stable_hits);
        assert!(
            stable.stable_hits < eager.stable_hits,
            "hysteresis has a transition cost"
        );
        assert!(stable.early_hits > eager.early_hits);
        println!("MORPH256 synthetic fixed={fixed:?} eager={eager:?} hysteresis={stable:?}");
    }
    #[test]
    fn rare_confirmation_still_needs_capacity_and_current_independent_pin() {
        let proofs = BTreeSet::from([PROOF, RARE]);
        let a = Authority {
            scope: SCOPE,
            proofs: &proofs,
        };
        let v = version(48, Tier::Quaternary);
        let signal = Observation {
            tick: 1,
            version: v,
            utility: 10,
            rare_confirmation: Some(RARE),
        };
        let mut gate = Gate::new(SCOPE, 0, policy(3)).unwrap();
        assert!(gate.propose(&a, 0, 32, &[signal]).unwrap().is_empty());
        let mut gate = Gate::new(SCOPE, 0, policy(3)).unwrap();
        assert_eq!(
            gate.propose(&a, 0, 31, &[signal]).unwrap()[0].action,
            Action::Wake
        );
        assert_eq!(gate.propose(&a, 0, 31, &[signal]), Err(Error::Stale));
        let mut gate = Gate::new(SCOPE, 0, policy(3)).unwrap();
        let absent = BTreeSet::from([PROOF]);
        assert_eq!(
            gate.propose(
                &Authority {
                    scope: SCOPE,
                    proofs: &absent
                },
                0,
                31,
                &[signal]
            ),
            Err(Error::Withdrawn)
        );
        assert_eq!(
            gate.propose(&a, 0, 31, &[signal, signal]),
            Err(Error::Duplicate)
        );
        assert_eq!(gate.propose(&a, 0, 31, &[signal]).unwrap().len(), 1);
    }
}
