//! Experimental score reliability calibration. The fitted frequencies are
//! estimates for the explicitly declared calibration population, not truth
//! probabilities for arbitrary facts. Provenance grouping, IID assumptions,
//! dataset split integrity and external evaluation are the host's obligations.
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use std::collections::BTreeSet;

const PPM: u64 = 1_000_000;
const MAX_GROUPS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_identity: [u8; 32],
    pub projection_identity: [u8; 32],
    pub score_model_identity: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// Distinct host-assigned family per observation, not a document ID.
    pub family: u64,
    pub score_ppm: u32,
    pub correct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub bins: usize,
    /// Minimum local bin observations (avoid extrapolation through PAVA pools).
    pub min_local: u64,
    pub min_pool: u64,
    pub max_groups: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    pub local_count: u64,
    pub pooled_count: u64,
    pub pooled_successes: u64,
    pub probability_ppm: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evaluation {
    pub observations: usize,
    pub covered: usize,
    pub abstained: usize,
    /// Equal-covered-cohort squared error sums in units of ppm².
    /// Divide by covered * 10^12 to obtain Brier scores.
    pub raw_covered_brier_sum_ppm2: u128,
    pub calibrated_covered_brier_sum_ppm2: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    NotAdmitted,
    ScopeMismatch,
    InvalidInput,
    BudgetExhausted,
    OverlappingFamily,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Count {
    successes: u64,
    total: u64,
}

#[derive(Debug, Clone, Copy)]
struct Block {
    first: usize,
    last: usize,
    count: Count,
}

fn require(registry: &QPageRegistry, policy: &VariantPolicy) -> Result<(), Error> {
    policy.validate().map_err(|_| Error::InvalidPolicy)?;
    let v = AdvancedQPageVariant::Probabilistic;
    if !registry.is_active(v) || policy.evaluate(v) != ActivationDecision::Allowed {
        return Err(Error::NotAdmitted);
    }
    Ok(())
}

fn bin(score: u32, bins: usize) -> Result<usize, Error> {
    if u64::from(score) > PPM {
        return Err(Error::InvalidInput);
    }
    Ok((u64::from(score) * bins as u64 / (PPM + 1)) as usize)
}

/// Pool-adjacent-violators over occupied fixed bins. Empty bins remain
/// abstentions at use time, even when lying between occupied pooled bins.
fn isotonic(counts: &[Count]) -> Vec<Option<Count>> {
    let mut stack: Vec<Block> = Vec::new();
    for (index, count) in counts.iter().copied().enumerate() {
        if count.total == 0 {
            continue;
        }
        stack.push(Block {
            first: index,
            last: index,
            count,
        });
        while stack.len() >= 2 {
            let right = stack[stack.len() - 1];
            let left = stack[stack.len() - 2];
            if u128::from(left.count.successes) * u128::from(right.count.total)
                <= u128::from(right.count.successes) * u128::from(left.count.total)
            {
                break;
            }
            stack.pop();
            stack.pop();
            stack.push(Block {
                first: left.first,
                last: right.last,
                count: Count {
                    successes: left.count.successes + right.count.successes,
                    total: left.count.total + right.count.total,
                },
            });
        }
    }
    let mut pooled = vec![None; counts.len()];
    for block in stack {
        for i in block.first..=block.last {
            if counts[i].total > 0 {
                pooled[i] = Some(block.count);
            }
        }
    }
    pooled
}

pub struct Calibration {
    scope: Scope,
    data_identity: [u8; 32],
    config: Config,
    families: BTreeSet<u64>,
    counts: Vec<Count>,
    pooled: Vec<Option<Count>>,
}

impl Calibration {
    pub fn fit(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        data_identity: [u8; 32],
        config: Config,
        samples: &[Sample],
    ) -> Result<Self, Error> {
        require(registry, policy)?;
        if scope.tenant_identity == [0; 32]
            || scope.projection_identity == [0; 32]
            || scope.score_model_identity == [0; 32]
            || data_identity == [0; 32]
            || !(2..=64).contains(&config.bins)
            || config.min_local == 0
            || config.min_pool < config.min_local
            || config.max_groups > MAX_GROUPS
            || samples.is_empty()
        {
            return Err(Error::InvalidInput);
        }
        if samples.len() > config.max_groups {
            return Err(Error::BudgetExhausted);
        }
        let mut families = BTreeSet::new();
        let mut counts = vec![Count::default(); config.bins];
        for sample in samples {
            if sample.family == 0 || !families.insert(sample.family) {
                return Err(Error::OverlappingFamily);
            }
            let index = bin(sample.score_ppm, config.bins)?;
            counts[index].total += 1;
            counts[index].successes += u64::from(sample.correct);
        }
        let pooled = isotonic(&counts);
        Ok(Self {
            scope,
            data_identity,
            config,
            families,
            counts,
            pooled,
        })
    }

    fn validate(
        &self,
        scope: Scope,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
    ) -> Result<(), Error> {
        require(registry, policy)?;
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        Ok(())
    }

    pub fn estimate(
        &self,
        scope: Scope,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        score_ppm: u32,
    ) -> Result<Option<Estimate>, Error> {
        self.validate(scope, registry, policy)?;
        self.estimate_inner(score_ppm)
    }

    fn estimate_inner(&self, score_ppm: u32) -> Result<Option<Estimate>, Error> {
        let index = bin(score_ppm, self.config.bins)?;
        let local_count = self.counts[index].total;
        let Some(pool) = self.pooled[index] else {
            return Ok(None);
        };
        if local_count < self.config.min_local || pool.total < self.config.min_pool {
            return Ok(None);
        }
        let probability_ppm = ((pool.successes * PPM + pool.total / 2) / pool.total) as u32;
        Ok(Some(Estimate {
            local_count,
            pooled_count: pool.total,
            pooled_successes: pool.successes,
            probability_ppm,
        }))
    }

    /// Independent evaluation with frozen parameters. Refuse identical data
    /// identity, any overlapping family, and partial results on invalid input.
    /// This checks the declared identifiers, not the host's real-world split.
    pub fn evaluate(
        &self,
        scope: Scope,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        evaluation_identity: [u8; 32],
        samples: &[Sample],
    ) -> Result<Evaluation, Error> {
        self.validate(scope, registry, policy)?;
        if evaluation_identity == [0; 32]
            || evaluation_identity == self.data_identity
            || samples.is_empty()
        {
            return Err(Error::InvalidInput);
        }
        if samples.len() > self.config.max_groups {
            return Err(Error::BudgetExhausted);
        }
        let mut seen = BTreeSet::new();
        let mut eval = Evaluation {
            observations: samples.len(),
            covered: 0,
            abstained: 0,
            raw_covered_brier_sum_ppm2: 0,
            calibrated_covered_brier_sum_ppm2: 0,
        };
        for sample in samples {
            if sample.family == 0
                || self.families.contains(&sample.family)
                || !seen.insert(sample.family)
            {
                return Err(Error::OverlappingFamily);
            }
            let estimate = self.estimate_inner(sample.score_ppm)?;
            if let Some(estimate) = estimate {
                let target = if sample.correct { PPM } else { 0 };
                let raw = u64::from(sample.score_ppm).abs_diff(target);
                let fitted = u64::from(estimate.probability_ppm).abs_diff(target);
                eval.raw_covered_brier_sum_ppm2 += u128::from(raw) * u128::from(raw);
                eval.calibrated_covered_brier_sum_ppm2 += u128::from(fitted) * u128::from(fitted);
                eval.covered += 1;
            } else {
                eval.abstained += 1;
            }
        }
        Ok(eval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            tenant_identity: [1; 32],
            projection_identity: [2; 32],
            score_model_identity: [3; 32],
        }
    }
    fn admission() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        r.activate(AdvancedQPageVariant::Probabilistic);
        p.permit(AdvancedQPageVariant::Probabilistic);
        (r, p)
    }
    fn config() -> Config {
        Config {
            bins: 4,
            min_local: 2,
            min_pool: 2,
            max_groups: 100,
        }
    }
    fn sample(family: u64, score_ppm: u32, correct: bool) -> Sample {
        Sample {
            family,
            score_ppm,
            correct,
        }
    }
    #[test]
    fn monotonic_pool_with_unobserved_bin_and_revocation() {
        let (r, mut p) = admission();
        let fit = Calibration::fit(
            &r,
            &p,
            scope(),
            [4; 32],
            config(),
            &[
                sample(1, 0, true),
                sample(2, 1, true),
                sample(3, 600_000, false),
                sample(4, 700_000, false),
            ],
        )
        .unwrap();
        assert_eq!(
            fit.estimate(scope(), &r, &p, 0)
                .unwrap()
                .unwrap()
                .probability_ppm,
            500_000
        );
        assert!(fit.estimate(scope(), &r, &p, 300_000).unwrap().is_none());
        assert_eq!(
            fit.estimate(scope(), &r, &p, 600_000)
                .unwrap()
                .unwrap()
                .pooled_count,
            4
        );
        assert!(fit.estimate(scope(), &r, &p, 1_000_000).unwrap().is_none());
        p.revoke(AdvancedQPageVariant::Probabilistic);
        assert_eq!(fit.estimate(scope(), &r, &p, 0), Err(Error::NotAdmitted));
    }
    #[test]
    fn independent_eval_reports_same_covered_cohort_without_retuning() {
        let (r, p) = admission();
        let fit = Calibration::fit(
            &r,
            &p,
            scope(),
            [4; 32],
            config(),
            &[
                sample(1, 0, false),
                sample(2, 10, false),
                sample(3, 900_000, true),
                sample(4, 950_000, true),
            ],
        )
        .unwrap();
        assert_eq!(
            fit.evaluate(scope(), &r, &p, [5; 32], &[sample(1, 0, false)]),
            Err(Error::OverlappingFamily)
        );
        assert_eq!(
            fit.evaluate(scope(), &r, &p, [4; 32], &[sample(5, 0, false)]),
            Err(Error::InvalidInput)
        );
        let result = fit
            .evaluate(
                scope(),
                &r,
                &p,
                [5; 32],
                &[
                    sample(5, 10_000, false),
                    sample(6, 980_000, true),
                    sample(7, 500_000, true),
                ],
            )
            .unwrap();
        assert_eq!((result.covered, result.abstained), (2, 1));
        assert_eq!(result.raw_covered_brier_sum_ppm2, 500_000_000);
        assert_eq!(result.calibrated_covered_brier_sum_ppm2, 0);
        // Same frozen fit can be worse under distribution shift.
        let shift = fit
            .evaluate(
                scope(),
                &r,
                &p,
                [6; 32],
                &[sample(8, 10_000, true), sample(9, 980_000, false)],
            )
            .unwrap();
        assert!(shift.calibrated_covered_brier_sum_ppm2 > shift.raw_covered_brier_sum_ppm2);
    }
    #[test]
    fn pava_matches_exhaustive_monotone_partitions() {
        for n in 1..=6 {
            for code in 0..3_usize.pow(n as u32) {
                let mut x = code;
                let counts: Vec<_> = (0..n)
                    .map(|_| {
                        let c = Count {
                            successes: (x % 3) as u64,
                            total: 2,
                        };
                        x /= 3;
                        c
                    })
                    .collect();
                let actual = isotonic(&counts);
                let mut best = f64::INFINITY;
                let mut optimum = vec![Count::default(); n];
                for boundaries in 0..(1 << (n - 1)) {
                    let mut candidate = vec![Count::default(); n];
                    let mut first = 0;
                    let mut prev = Count::default();
                    let mut valid = true;
                    let mut loss = 0.;
                    for end in 0..n {
                        if end + 1 != n && boundaries & (1 << end) == 0 {
                            continue;
                        }
                        let sum = counts[first..=end].iter().map(|c| c.successes).sum::<u64>();
                        let total = 2 * (end - first + 1) as u64;
                        if prev.total > 0 && prev.successes * total > sum * prev.total {
                            valid = false;
                            break;
                        }
                        let current = Count {
                            successes: sum,
                            total,
                        };
                        prev = current;
                        candidate[first..=end].fill(current);
                        loss += sum as f64 - (sum * sum) as f64 / total as f64;
                        first = end + 1;
                    }
                    if valid && loss < best - 1e-10 {
                        best = loss;
                        optimum = candidate;
                    }
                }
                for (a, o) in actual.iter().zip(optimum) {
                    let a = a.unwrap();
                    assert_eq!(a.successes * o.total, o.successes * a.total);
                }
            }
        }
    }
}
