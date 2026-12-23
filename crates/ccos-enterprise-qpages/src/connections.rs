//! Versioned, dormant expert relationships. This is connection metadata, not
//! executable expert code, neural weights, or a physical residency policy.
//! Every consumer must supply current independently admitted evidence and
//! exact checkpoint/projection identity. An explicit wake preview never edits
//! the model; a publication candidate requires a verified body and receipt.
use crate::policy::{ActivationDecision, VariantPolicy};
use crate::{AdvancedQPageVariant, QPageRegistry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Digest = [u8; 32];
pub const MAX_LINKS: usize = 250_000;
pub const MAX_HISTORY: usize = 1_000_000;
pub const MAX_BODY_BYTES: u32 = 1_048_576;
pub const MAX_CANDIDATES: usize = 4096;
pub const MAX_RETURNED: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant: Digest,
    pub checkpoint: Digest,
    pub projection: Digest,
    pub provider_image: Digest,
    pub provider_generation: u64,
    pub expert_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    Cooperates,
    Supports,
    Objects,
}

/// Stable directed identity, independent of tier, version and residency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub id: u64,
    pub from: u32,
    pub to: u32,
    pub relation: Relation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Active,
    Secondary,
    Tertiary,
    Quaternary,
}

/// The host maps exact current evidence versions and independent families;
/// a model-supplied digest is not a permission or proof of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofPin {
    pub evidence: Digest,
    pub family: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum Transition {
    Initial,
    Corrected { prior_revision: u32 },
    Slept { prior_revision: u32 },
    Woke { prior_revision: u32, cue: Digest },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub key: Key,
    pub revision: u32,
    /// When this version became known, not when it was valid.
    pub recorded_at: u64,
    pub valid_from: u64,
    pub valid_until: Option<u64>,
    pub tier: Tier,
    pub proof: ProofPin,
    pub body_sha256: Digest,
    pub body_bytes: u32,
    /// Host-defined deterministic utility ranking, not a truth score.
    pub priority: u16,
    /// Identifier of an independently verified host/Tutor receipt. This
    /// library checks identity only; it does not authenticate receipts.
    pub approval: Digest,
    pub transition: Transition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub scope: Scope,
    /// Monotonic relationship ledger generation, independent of provider generation.
    pub epoch: u64,
    pub versions: Vec<Version>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_candidates: usize,
    pub max_returned: usize,
    pub max_body_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    pub scope: Scope,
    pub from: u32,
    pub known_at: u64,
    pub valid_at: u64,
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    Active,
    DormantPreview,
    Historical,
}

/// Current authority is independently supplied on every access. Even a
/// historical as-known read never returns a currently withdrawn source.
pub struct Authority<'a> {
    pub scope: Scope,
    pub proofs: &'a BTreeSet<ProofPin>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotAdmitted,
    ScopeMismatch,
    InvalidSnapshot,
    InvalidInput,
    BudgetExhausted,
    NotFound,
    Withdrawn,
    Stale,
    BodyMismatch,
    InvalidTransition,
    ReceiptMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub links: Vec<Version>,
    pub inspected: usize,
    pub body_bytes: u64,
    /// Number of *dormant* metadata entries visited; zero for routine plan.
    pub dormant_inspected: usize,
}

/// A read-only staging ticket. It cannot change a connection or grant access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeTicket {
    scope: Scope,
    epoch: u64,
    previous: Version,
    cue: Digest,
    known_at: u64,
    valid_at: u64,
}
impl WakeTicket {
    pub fn version(&self) -> Version {
        self.previous
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn cue(&self) -> Digest {
        self.cue
    }
}

/// Constructed by a host after checking bytes against a separately verified
/// storage receipt. No arbitrary path, payload, model instruction or code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyReceipt {
    pub sha256: Digest,
    pub bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeApproval {
    pub ticket: WakeTicket,
    pub receipt: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeOutcome {
    Staged(Prepared),
    AlreadyActive(Version),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeCommit {
    pub body: BodyReceipt,
    pub approval: WakeApproval,
    pub recorded_at: u64,
    pub effective_at: u64,
}

/// A checked next snapshot, not an installed state. The durable owner must
/// recheck the expected epoch, scope and evidence before atomic publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    expected_epoch: u64,
    version: Version,
    snapshot: Snapshot,
}
impl Prepared {
    pub fn expected_epoch(&self) -> u64 {
        self.expected_epoch
    }
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    pub fn into_snapshot(self) -> Snapshot {
        self.snapshot
    }
}

/// An index over immutable version metadata. No link body is kept here. The
/// active adjacency never touches the dormant index on an ordinary traversal.
/// The snapshot must be authenticated and checked by the host before loading.
pub struct ConnectionIndex {
    scope: Scope,
    epoch: u64,
    histories: BTreeMap<u64, Vec<Version>>,
    identities: BTreeSet<(u32, u32, Relation)>,
    active: BTreeMap<u32, BTreeSet<u64>>,
    sleeping: BTreeMap<u32, BTreeSet<u64>>,
    all: BTreeMap<u32, BTreeSet<u64>>,
    version_count: usize,
    latest_recorded: u64,
}

fn nonzero(d: Digest) -> bool {
    d != [0; 32]
}
fn check_scope(scope: Scope) -> bool {
    nonzero(scope.tenant)
        && nonzero(scope.checkpoint)
        && nonzero(scope.projection)
        && nonzero(scope.provider_image)
        && scope.expert_count > 0
        && scope.expert_count <= 1_000_000
}
fn require_policy(registry: &QPageRegistry, policy: &VariantPolicy) -> Result<(), Error> {
    policy.validate().map_err(|_| Error::NotAdmitted)?;
    for variant in [
        AdvancedQPageVariant::Hierarchical,
        AdvancedQPageVariant::TemporalWindowed,
    ] {
        if !registry.is_active(variant) || policy.evaluate(variant) != ActivationDecision::Allowed {
            return Err(Error::NotAdmitted);
        }
    }
    Ok(())
}
fn valid(v: Version, scope: Scope) -> bool {
    v.key.id != 0
        && v.key.from < scope.expert_count
        && v.key.to < scope.expert_count
        && v.key.from != v.key.to
        && v.revision > 0
        && v.valid_until.is_none_or(|end| end > v.valid_from)
        && nonzero(v.proof.evidence)
        && nonzero(v.proof.family)
        && nonzero(v.body_sha256)
        && v.body_bytes > 0
        && v.body_bytes <= MAX_BODY_BYTES
        && nonzero(v.approval)
}
fn same_content(a: Version, b: Version) -> bool {
    a.key == b.key
        && a.valid_from == b.valid_from
        && a.valid_until == b.valid_until
        && a.proof == b.proof
        && a.body_sha256 == b.body_sha256
        && a.body_bytes == b.body_bytes
        && a.priority == b.priority
}
fn valid_transition(previous: Option<Version>, v: Version) -> bool {
    let Some(p) = previous else {
        return v.revision == 1 && v.transition == Transition::Initial;
    };
    if p.key != v.key
        || p.revision.checked_add(1) != Some(v.revision)
        || v.recorded_at <= p.recorded_at
    {
        return false;
    }
    match v.transition {
        Transition::Initial => false,
        Transition::Corrected { prior_revision } => {
            prior_revision == p.revision && v.tier == p.tier && !same_content(p, v)
        }
        Transition::Slept { prior_revision } => {
            prior_revision == p.revision && v.tier > p.tier && same_content(p, v)
        }
        Transition::Woke {
            prior_revision,
            cue,
        } => {
            prior_revision == p.revision
                && p.tier != Tier::Active
                && v.tier == Tier::Active
                && same_content(p, v)
                && nonzero(cue)
        }
    }
}
fn eligible(v: Version, q: Query, authority: &Authority<'_>) -> bool {
    v.recorded_at <= q.known_at
        && v.valid_from <= q.valid_at
        && v.valid_until.is_none_or(|end| q.valid_at < end)
        && authority.proofs.contains(&v.proof)
}
fn remove_index(index: &mut BTreeMap<u32, BTreeSet<u64>>, key: Key) {
    if let Some(ids) = index.get_mut(&key.from) {
        ids.remove(&key.id);
        if ids.is_empty() {
            index.remove(&key.from);
        }
    }
}

impl ConnectionIndex {
    pub fn from_snapshot(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        expected_scope: Scope,
        snapshot: Snapshot,
    ) -> Result<Self, Error> {
        require_policy(registry, policy)?;
        if !check_scope(expected_scope) || snapshot.scope != expected_scope {
            return Err(Error::ScopeMismatch);
        }
        if snapshot.schema_version != 1 || snapshot.versions.len() > MAX_HISTORY {
            return Err(Error::InvalidSnapshot);
        }
        let mut out = Self {
            scope: snapshot.scope,
            epoch: snapshot.epoch,
            histories: BTreeMap::new(),
            identities: BTreeSet::new(),
            active: BTreeMap::new(),
            sleeping: BTreeMap::new(),
            all: BTreeMap::new(),
            version_count: 0,
            latest_recorded: 0,
        };
        let mut prior = None;
        for v in snapshot.versions {
            let order = (v.key.id, v.revision);
            if prior.is_some_and(|p| p >= order) || !valid(v, out.scope) {
                return Err(Error::InvalidSnapshot);
            }
            prior = Some(order);
            out.push_verified(v)?;
        }
        if out.epoch < out.version_count as u64 {
            return Err(Error::InvalidSnapshot);
        }
        Ok(out)
    }

    /// Rebuild a private candidate from an authenticated immutable base and
    /// committed versions in publication order. The owner must first verify
    /// the manifest, exact parent/scope, digests and review at publication.
    /// No intermediate index escapes on failure; adjacency is built once.
    pub fn from_committed_versions(
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        expected_scope: Scope,
        base: Snapshot,
        expected_epoch: u64,
        versions: impl ExactSizeIterator<Item = Version>,
    ) -> Result<Self, Error> {
        let count = versions.len();
        if count > MAX_HISTORY.saturating_sub(base.versions.len())
            || base.epoch.checked_add(count as u64) != Some(expected_epoch)
        {
            return Err(Error::InvalidSnapshot);
        }
        let mut candidate = Self::from_snapshot(registry, policy, expected_scope, base)?;
        for version in versions {
            if version.recorded_at <= candidate.latest_recorded {
                return Err(Error::Stale);
            }
            candidate.push_verified(version)?;
            candidate.epoch = candidate.epoch.checked_add(1).ok_or(Error::Stale)?;
        }
        if candidate.epoch != expected_epoch {
            return Err(Error::InvalidSnapshot);
        }
        Ok(candidate)
    }

    /// Staged serializable representation; durable publication and external
    /// digest verification remain the responsibility of the governed host.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            schema_version: 1,
            scope: self.scope,
            epoch: self.epoch,
            versions: self
                .histories
                .values()
                .flat_map(|history| history.iter().copied())
                .collect(),
        }
    }

    fn push_verified(&mut self, v: Version) -> Result<(), Error> {
        if self.version_count >= MAX_HISTORY || !valid(v, self.scope) {
            return Err(Error::InvalidSnapshot);
        }
        let previous = self
            .histories
            .get(&v.key.id)
            .and_then(|h| h.last())
            .copied();
        if !valid_transition(previous, v) {
            return Err(Error::InvalidTransition);
        }
        if previous.is_none() {
            if self.histories.len() >= MAX_LINKS
                || !self
                    .identities
                    .insert((v.key.from, v.key.to, v.key.relation))
            {
                return Err(Error::InvalidSnapshot);
            }
            self.all.entry(v.key.from).or_default().insert(v.key.id);
        }
        if let Some(prev) = previous {
            if prev.tier == Tier::Active {
                remove_index(&mut self.active, prev.key);
            } else {
                remove_index(&mut self.sleeping, prev.key);
            }
        }
        let index = if v.tier == Tier::Active {
            &mut self.active
        } else {
            &mut self.sleeping
        };
        index.entry(v.key.from).or_default().insert(v.key.id);
        self.histories.entry(v.key.id).or_default().push(v);
        self.version_count += 1;
        self.latest_recorded = self.latest_recorded.max(v.recorded_at);
        Ok(())
    }

    fn check(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        q: Query,
        authority: &Authority<'_>,
    ) -> Result<(), Error> {
        require_policy(registry, policy)?;
        if self.scope != q.scope || self.scope != authority.scope {
            return Err(Error::ScopeMismatch);
        }
        if q.from >= self.scope.expert_count
            || q.limits.max_candidates == 0
            || q.limits.max_candidates > MAX_CANDIDATES
            || q.limits.max_returned == 0
            || q.limits.max_returned > MAX_RETURNED
            || q.limits.max_body_bytes == 0
            || q.limits.max_body_bytes > u64::from(MAX_BODY_BYTES) * MAX_RETURNED as u64
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    /// Exact current version check for a bounded, reviewed proposal host.
    /// No history or body scan and no authority change.
    pub fn validate_current_version(
        &self,
        authority: &Authority<'_>,
        epoch: u64,
        version: Version,
    ) -> Result<(), Error> {
        if self.scope != authority.scope {
            return Err(Error::ScopeMismatch);
        }
        if self.epoch != epoch || self.current(version.key.id)? != version {
            return Err(Error::Stale);
        }
        if !authority.proofs.contains(&version.proof) {
            return Err(Error::Withdrawn);
        }
        Ok(())
    }

    /// The current active metadata count, no dormant traversal.
    pub fn active_count(&self) -> usize {
        self.active.values().map(BTreeSet::len).sum()
    }

    fn current(&self, id: u64) -> Result<Version, Error> {
        self.histories
            .get(&id)
            .and_then(|h| h.last())
            .copied()
            .ok_or(Error::NotFound)
    }

    fn plan(
        &self,
        q: Query,
        authority: &Authority<'_>,
        ids: Option<&BTreeSet<u64>>,
        history: bool,
        dormant: bool,
    ) -> Result<Plan, Error> {
        let count = ids.map_or(0, BTreeSet::len);
        if count > q.limits.max_candidates {
            return Err(Error::BudgetExhausted);
        }
        let mut candidates = Vec::with_capacity(count);
        let mut dormant_inspected = 0;
        if let Some(ids) = ids {
            for id in ids {
                let selected = if history {
                    let versions = &self.histories[id];
                    let end = versions.partition_point(|v| v.recorded_at <= q.known_at);
                    end.checked_sub(1).map(|pos| versions[pos])
                } else {
                    Some(self.current(*id)?)
                };
                if let Some(v) = selected {
                    if v.tier != Tier::Active {
                        dormant_inspected += 1;
                    }
                    if eligible(v, q, authority) && (history || dormant == (v.tier != Tier::Active))
                    {
                        candidates.push(v);
                    }
                }
            }
        }
        candidates.sort_unstable_by_key(|v| (v.tier, std::cmp::Reverse(v.priority), v.key.id));
        let mut links = Vec::new();
        let mut body_bytes = 0;
        for v in candidates {
            if links.len() == q.limits.max_returned {
                break;
            }
            let next = body_bytes + u64::from(v.body_bytes);
            if next <= q.limits.max_body_bytes {
                body_bytes = next;
                links.push(v);
            }
        }
        Ok(Plan {
            links,
            inspected: count,
            body_bytes,
            dormant_inspected,
        })
    }

    /// The ordinary current path uses only active adjacency; past queries
    /// are explicitly routed to historical lookup, not silently guessed.
    pub fn active_plan(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        q: Query,
        authority: &Authority<'_>,
    ) -> Result<Plan, Error> {
        self.check(registry, policy, q, authority)?;
        if q.known_at < self.latest_recorded {
            return Err(Error::Stale);
        }
        self.plan(q, authority, self.active.get(&q.from), false, false)
    }
    pub fn dormant_preview(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        q: Query,
        authority: &Authority<'_>,
    ) -> Result<Plan, Error> {
        self.check(registry, policy, q, authority)?;
        if q.known_at < self.latest_recorded {
            return Err(Error::Stale);
        }
        self.plan(q, authority, self.sleeping.get(&q.from), false, true)
    }
    /// A preview for an earlier as-known/effective time, preserving historical
    /// corrections while still honoring current evidence withdrawal.
    pub fn historical_plan(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        q: Query,
        authority: &Authority<'_>,
    ) -> Result<Plan, Error> {
        self.check(registry, policy, q, authority)?;
        self.plan(q, authority, self.all.get(&q.from), true, false)
    }
    pub fn stage_wake(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        q: Query,
        authority: &Authority<'_>,
        link: u64,
        cue: Digest,
    ) -> Result<WakeTicket, Error> {
        if !nonzero(cue) {
            return Err(Error::InvalidInput);
        }
        let plan = self.dormant_preview(registry, policy, q, authority)?;
        let previous = plan
            .links
            .into_iter()
            .find(|v| v.key.id == link)
            .ok_or(Error::NotFound)?;
        Ok(WakeTicket {
            scope: self.scope,
            epoch: self.epoch,
            previous,
            cue,
            known_at: q.known_at,
            valid_at: q.valid_at,
        })
    }

    /// Create a staged next metadata generation. The host must persist it
    /// atomically before making it observable; this function never dispatches
    /// a model, touches a body, changes weights, or grants authorization.
    pub fn stage_publish_wake(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        ticket: WakeTicket,
        commit: WakeCommit,
    ) -> Result<WakeOutcome, Error> {
        let WakeCommit {
            body,
            approval,
            recorded_at,
            effective_at,
        } = commit;
        require_policy(registry, policy)?;
        if ticket.scope != self.scope || authority.scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if approval.ticket != ticket || !nonzero(approval.receipt) {
            return Err(Error::ReceiptMismatch);
        }
        if !authority.proofs.contains(&ticket.previous.proof) {
            return Err(Error::Withdrawn);
        }
        if body.sha256 != ticket.previous.body_sha256 || body.bytes != ticket.previous.body_bytes {
            return Err(Error::BodyMismatch);
        }
        let prior = ticket.previous;
        if recorded_at < ticket.known_at
            || effective_at < ticket.valid_at
            || prior.valid_from > effective_at
            || prior.valid_until.is_some_and(|end| effective_at >= end)
        {
            return Err(Error::Stale);
        }
        let current = self.current(prior.key.id)?;
        let next_revision = prior
            .revision
            .checked_add(1)
            .ok_or(Error::InvalidTransition)?;
        let transition = Transition::Woke {
            prior_revision: prior.revision,
            cue: ticket.cue,
        };
        if current.revision == next_revision
            && current.tier == Tier::Active
            && current.transition == transition
            && same_content(current, prior)
            && current.approval == approval.receipt
        {
            return Ok(WakeOutcome::AlreadyActive(current));
        }
        if ticket.epoch != self.epoch
            || prior != current
            || prior.tier == Tier::Active
            || recorded_at <= self.latest_recorded
        {
            return Err(Error::Stale);
        }
        let v = Version {
            revision: next_revision,
            recorded_at,
            tier: Tier::Active,
            approval: approval.receipt,
            transition,
            ..prior
        };
        Ok(WakeOutcome::Staged(self.prepare_next(registry, policy, v)?))
    }

    /// Host-reviewed creation, sleep or explicit correction. No selection
    /// score by itself can silently delete or mutate an edge.
    pub fn stage_reviewed_version(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        expected_epoch: u64,
        v: Version,
    ) -> Result<Prepared, Error> {
        require_policy(registry, policy)?;
        if authority.scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if expected_epoch != self.epoch || v.recorded_at <= self.latest_recorded {
            return Err(Error::Stale);
        }
        if !authority.proofs.contains(&v.proof) {
            return Err(Error::Withdrawn);
        }
        if matches!(v.transition, Transition::Woke { .. }) {
            return Err(Error::InvalidTransition);
        }
        self.prepare_next(registry, policy, v)
    }

    fn prepare_next(
        &self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        v: Version,
    ) -> Result<Prepared, Error> {
        if self.version_count >= MAX_HISTORY || !valid(v, self.scope) {
            return Err(Error::InvalidSnapshot);
        }
        let previous = self
            .histories
            .get(&v.key.id)
            .and_then(|h| h.last())
            .copied();
        if !valid_transition(previous, v) {
            return Err(Error::InvalidTransition);
        }
        if previous.is_none()
            && (self.histories.len() >= MAX_LINKS
                || self
                    .identities
                    .contains(&(v.key.from, v.key.to, v.key.relation)))
        {
            return Err(Error::InvalidSnapshot);
        }
        let mut snapshot = self.snapshot();
        snapshot.epoch = self.epoch.checked_add(1).ok_or(Error::InvalidTransition)?;
        let pos = snapshot
            .versions
            .partition_point(|old| (old.key.id, old.revision) < (v.key.id, v.revision));
        snapshot.versions.insert(pos, v);
        // Validate the complete candidate without changing this index. The
        // later durable delta format may avoid this bounded full copy.
        // Rechecking here prevents staged objects with invalid index invariants.
        Self::from_snapshot(registry, policy, self.scope, snapshot.clone())?;
        Ok(Prepared {
            expected_epoch: self.epoch,
            version: v,
            snapshot,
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
        provider_generation: 42,
        expert_count: 25_000,
    };
    fn gates() -> (QPageRegistry, VariantPolicy) {
        let mut r = QPageRegistry::default();
        let mut p = VariantPolicy::default();
        for v in [
            AdvancedQPageVariant::Hierarchical,
            AdvancedQPageVariant::TemporalWindowed,
        ] {
            r.activate(v);
            p.permit(v);
        }
        (r, p)
    }
    fn proof(n: u8) -> ProofPin {
        ProofPin {
            evidence: [n; 32],
            family: [n + 50; 32],
        }
    }
    fn v(id: u64, from: u32, to: u32, tier: Tier) -> Version {
        Version {
            key: Key {
                id,
                from,
                to,
                relation: Relation::Cooperates,
            },
            revision: 1,
            recorded_at: 10,
            valid_from: 1,
            valid_until: Some(100),
            tier,
            proof: proof(id as u8 + 10),
            body_sha256: [id as u8 + 20; 32],
            body_bytes: 128,
            priority: 5,
            approval: [90; 32],
            transition: Transition::Initial,
        }
    }
    fn initial() -> Snapshot {
        Snapshot {
            schema_version: 1,
            scope: SCOPE,
            epoch: 4,
            versions: vec![
                v(1, 1, 2, Tier::Active),
                v(2, 1, 3, Tier::Tertiary),
                v(3, 1, 4, Tier::Quaternary),
                v(4, 8, 7, Tier::Secondary),
            ],
        }
    }
    fn proofs() -> BTreeSet<ProofPin> {
        initial().versions.iter().map(|v| v.proof).collect()
    }
    fn q(known_at: u64, valid_at: u64) -> Query {
        Query {
            scope: SCOPE,
            from: 1,
            known_at,
            valid_at,
            limits: Limits {
                max_candidates: 16,
                max_returned: 16,
                max_body_bytes: 4096,
            },
        }
    }
    fn ids(plan: Plan) -> Vec<u64> {
        plan.links.iter().map(|v| v.key.id).collect()
    }
    fn commit(ticket: WakeTicket) -> WakeCommit {
        WakeCommit {
            body: BodyReceipt {
                sha256: ticket.previous.body_sha256,
                bytes: ticket.previous.body_bytes,
            },
            approval: WakeApproval {
                ticket,
                receipt: [99; 32],
            },
            recorded_at: 11,
            effective_at: 11,
        }
    }
    #[test]
    fn active_path_never_scans_dormant_and_rare_cue_replays_same_identity() {
        let (r, p) = gates();
        let allowed = proofs();
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let idx = ConnectionIndex::from_snapshot(&r, &p, SCOPE, initial()).unwrap();
        let routine = idx.active_plan(&r, &p, q(10, 10), &a).unwrap();
        assert_eq!(routine.inspected, 1);
        assert_eq!(routine.dormant_inspected, 0);
        assert_eq!(ids(routine), [1]);
        let d = idx.dormant_preview(&r, &p, q(10, 10), &a).unwrap();
        assert_eq!(d.dormant_inspected, 2);
        assert_eq!(ids(d), [2, 3]);
        let ticket = idx.stage_wake(&r, &p, q(10, 10), &a, 2, [12; 32]).unwrap();
        let prepared = match idx
            .stage_publish_wake(&r, &p, &a, ticket, commit(ticket))
            .unwrap()
        {
            WakeOutcome::Staged(p) => p,
            _ => panic!("expected staged"),
        };
        assert_eq!(prepared.expected_epoch(), 4);
        assert_eq!(prepared.version().key, ticket.version().key);
        assert_eq!(
            ids(idx.active_plan(&r, &p, q(10, 10), &a).unwrap()),
            [1],
            "staging has no effect"
        );
        let encoded = serde_json::to_vec(prepared.snapshot()).unwrap();
        let restored = ConnectionIndex::from_snapshot(
            &r,
            &p,
            SCOPE,
            serde_json::from_slice(&encoded).unwrap(),
        )
        .unwrap();
        assert_eq!(restored.snapshot(), prepared.into_snapshot());
        let active = restored.active_plan(&r, &p, q(11, 11), &a).unwrap();
        assert_eq!(active.dormant_inspected, 0);
        assert_eq!(ids(active), [1, 2]);
        assert_eq!(
            ids(restored.dormant_preview(&r, &p, q(11, 11), &a).unwrap()),
            [3]
        );
        assert!(
            matches!(restored.stage_publish_wake(&r,&p,&a,ticket,commit(ticket)),Ok(WakeOutcome::AlreadyActive(v)) if v.key.id==2)
        );
        assert_eq!(
            restored.snapshot().versions.len(),
            5,
            "idempotent repeat adds no revision"
        );
        let other = Query {
            from: 8,
            ..q(11, 11)
        };
        assert_eq!(
            ids(restored.dormant_preview(&r, &p, other, &a).unwrap()),
            [4]
        );
    }
    #[test]
    fn changed_scope_epoch_evidence_receipt_or_body_rejects_wake() {
        let (r, p) = gates();
        let allowed = proofs();
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let idx = ConnectionIndex::from_snapshot(&r, &p, SCOPE, initial()).unwrap();
        let ticket = idx.stage_wake(&r, &p, q(10, 10), &a, 2, [4; 32]).unwrap();
        let mut altered = commit(ticket);
        altered.body.sha256 = [0; 32];
        assert_eq!(
            idx.stage_publish_wake(&r, &p, &a, ticket, altered),
            Err(Error::BodyMismatch)
        );
        let mut altered = commit(ticket);
        altered.approval.receipt = [0; 32];
        assert_eq!(
            idx.stage_publish_wake(&r, &p, &a, ticket, altered),
            Err(Error::ReceiptMismatch)
        );
        let mut altered = commit(ticket);
        altered.effective_at = 100;
        assert_eq!(
            idx.stage_publish_wake(&r, &p, &a, ticket, altered),
            Err(Error::Stale)
        );
        let mut revoked = allowed.clone();
        revoked.remove(&ticket.version().proof);
        let revoked_a = Authority {
            scope: SCOPE,
            proofs: &revoked,
        };
        assert_eq!(
            idx.stage_publish_wake(&r, &p, &revoked_a, ticket, commit(ticket)),
            Err(Error::Withdrawn)
        );
        let foreign = Scope {
            provider_generation: 43,
            ..SCOPE
        };
        let foreign_a = Authority {
            scope: foreign,
            proofs: &allowed,
        };
        assert_eq!(
            idx.stage_publish_wake(&r, &p, &foreign_a, ticket, commit(ticket)),
            Err(Error::ScopeMismatch)
        );
        let other = Version {
            tier: Tier::Secondary,
            revision: 2,
            recorded_at: 11,
            approval: [91; 32],
            transition: Transition::Slept { prior_revision: 1 },
            ..initial().versions[0]
        };
        let staged = idx.stage_reviewed_version(&r, &p, &a, 4, other).unwrap();
        let changed =
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, staged.into_snapshot()).unwrap();
        assert_eq!(
            changed.stage_publish_wake(&r, &p, &a, ticket, commit(ticket)),
            Err(Error::Stale)
        );
        assert_eq!(idx.snapshot(), initial());
    }
    #[test]
    fn retroactive_correction_never_leaks_into_as_known_or_revives_revoked_proof() {
        let (r, p) = gates();
        let mut allowed = proofs();
        allowed.insert(proof(40));
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let idx = ConnectionIndex::from_snapshot(&r, &p, SCOPE, initial()).unwrap();
        let old = initial().versions[1];
        let corrected = Version {
            revision: 2,
            recorded_at: 20,
            valid_from: 5,
            proof: proof(40),
            body_sha256: [78; 32],
            approval: [92; 32],
            transition: Transition::Corrected { prior_revision: 1 },
            ..old
        };
        let next = idx
            .stage_reviewed_version(&r, &p, &a, 4, corrected)
            .unwrap();
        let next = ConnectionIndex::from_snapshot(&r, &p, SCOPE, next.into_snapshot()).unwrap();
        let find = |plan: Plan| plan.links.into_iter().find(|x| x.key.id == 2);
        assert_eq!(
            find(next.historical_plan(&r, &p, q(19, 6), &a).unwrap()),
            Some(old)
        );
        assert_eq!(
            find(next.historical_plan(&r, &p, q(20, 6), &a).unwrap()),
            Some(corrected)
        );
        assert!(
            find(next.historical_plan(&r, &p, q(20, 4), &a).unwrap()).is_none(),
            "do not silently fall back to obsolete version"
        );
        allowed.remove(&old.proof);
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        assert!(find(next.historical_plan(&r, &p, q(19, 6), &a).unwrap()).is_none());
        assert_eq!(
            find(next.historical_plan(&r, &p, q(20, 6), &a).unwrap()),
            Some(corrected)
        );
    }
    #[test]
    fn policy_default_budget_and_malformed_snapshot_fail_closed() {
        let (r, p) = gates();
        let allowed = proofs();
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        assert!(matches!(
            ConnectionIndex::from_snapshot(&QPageRegistry::default(), &p, SCOPE, initial()),
            Err(Error::NotAdmitted)
        ));
        let idx = ConnectionIndex::from_snapshot(&r, &p, SCOPE, initial()).unwrap();
        let mut q = q(10, 10);
        q.limits.max_candidates = 1;
        assert_eq!(
            idx.dormant_preview(&r, &p, q, &a),
            Err(Error::BudgetExhausted)
        );
        assert_eq!(idx.active_plan(&r, &p, q, &a).unwrap().dormant_inspected, 0);
        let mut invalid = initial();
        invalid.versions[1].key.to = 2;
        assert!(matches!(
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, invalid),
            Err(Error::InvalidSnapshot)
        ));
        let mut invalid = initial();
        invalid.versions[1].revision = 2;
        assert!(matches!(
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, invalid),
            Err(Error::InvalidTransition)
        ));
        let mut invalid = initial();
        invalid.versions.swap(1, 2);
        assert!(matches!(
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, invalid),
            Err(Error::InvalidSnapshot)
        ));
        let mut denied = p.clone();
        denied.revoke(AdvancedQPageVariant::TemporalWindowed);
        assert_eq!(idx.active_plan(&r, &denied, q, &a), Err(Error::NotAdmitted));
    }
    #[test]
    fn contradiction_is_distinct_and_sleep_preserves_identity() {
        let (r, p) = gates();
        let mut allowed = proofs();
        allowed.insert(proof(15));
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let idx = ConnectionIndex::from_snapshot(&r, &p, SCOPE, initial()).unwrap();
        let initial_other = Version {
            key: Key {
                id: 5,
                from: 1,
                to: 2,
                relation: Relation::Objects,
            },
            recorded_at: 11,
            ..v(5, 1, 2, Tier::Active)
        };
        let candidate = idx
            .stage_reviewed_version(&r, &p, &a, 4, initial_other)
            .unwrap();
        let next =
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, candidate.into_snapshot()).unwrap();
        assert_eq!(
            ids(next.active_plan(&r, &p, q(11, 11), &a).unwrap()),
            [1, 5]
        );
        let sleep = Version {
            tier: Tier::Secondary,
            revision: 2,
            recorded_at: 12,
            approval: [93; 32],
            transition: Transition::Slept { prior_revision: 1 },
            ..initial().versions[0]
        };
        let next_candidate = next.stage_reviewed_version(&r, &p, &a, 5, sleep).unwrap();
        let next =
            ConnectionIndex::from_snapshot(&r, &p, SCOPE, next_candidate.into_snapshot()).unwrap();
        assert_eq!(ids(next.active_plan(&r, &p, q(12, 12), &a).unwrap()), [5]);
        assert_eq!(
            ids(next.dormant_preview(&r, &p, q(12, 12), &a).unwrap()),
            [1, 2, 3]
        );
        assert_eq!(next.snapshot().versions.len(), 6);
    }

    #[test]
    fn full_25000_expert_fixture_routine_does_not_visit_20000_dormant_links() {
        // Distinct synthetic connection identities, not trained weights or
        // actual expert bank qualification. Each expert has one outgoing link.
        let (r, p) = gates();
        let mut versions = Vec::with_capacity(25_000);
        for from in 0..SCOPE.expert_count {
            let id = u64::from(from) + 1;
            let mut proof_id = [11; 32];
            proof_id[..8].copy_from_slice(&id.to_le_bytes());
            let mut body = [22; 32];
            body[..8].copy_from_slice(&id.to_le_bytes());
            let tier = match from % 5 {
                0 => Tier::Active,
                1 => Tier::Secondary,
                2 => Tier::Tertiary,
                _ => Tier::Quaternary,
            };
            versions.push(Version {
                key: Key {
                    id,
                    from,
                    to: (from + 1) % SCOPE.expert_count,
                    relation: Relation::Cooperates,
                },
                proof: ProofPin {
                    evidence: proof_id,
                    family: proof_id,
                },
                body_sha256: body,
                ..v(1, 1, 2, tier)
            });
        }
        let allowed = versions.iter().map(|v| v.proof).collect();
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let snapshot = Snapshot {
            schema_version: 1,
            scope: SCOPE,
            epoch: 25_000,
            versions,
        };
        let index = ConnectionIndex::from_snapshot(&r, &p, SCOPE, snapshot).unwrap();
        let mut routine_visits = 0;
        let mut dormant_visits = 0;
        let mut routine_body = 0;
        for from in 0..SCOPE.expert_count {
            let query = Query { from, ..q(10, 10) };
            let ordinary = index.active_plan(&r, &p, query, &a).unwrap();
            assert_eq!(ordinary.dormant_inspected, 0);
            routine_visits += ordinary.inspected;
            routine_body += ordinary.body_bytes;
            if from % 5 == 0 {
                assert_eq!(ids(ordinary), [u64::from(from) + 1]);
            } else {
                assert!(ordinary.links.is_empty());
                let recalled = index.dormant_preview(&r, &p, query, &a).unwrap();
                dormant_visits += recalled.dormant_inspected;
                assert_eq!(ids(recalled), [u64::from(from) + 1]);
            }
        }
        assert_eq!(routine_visits, 5000);
        assert_eq!(dormant_visits, 20_000);
        assert_eq!(routine_body, 640_000);
        assert_eq!(index.snapshot().versions.len(), 25_000);
    }
}
