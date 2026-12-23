//! Private Unix plaintext development relationship store. Dedicated 0700
//! directory, trusted exclusive owner, independently pinned selected head,
//! exact source authority and explicit review. Never an MCP write tool.
use super::connection_journal::{self, Head, PreparedAppend, MAX_BASE_BYTES, MAX_SEGMENT_BYTES};
use ccos_enterprise_qpages::{
    connections::{
        Authority, BodyReceipt, ConnectionIndex, Digest, Prepared, Scope, Snapshot, Version,
        WakeCommit, WakeOutcome, WakeTicket, MAX_BODY_BYTES,
    },
    policy::VariantPolicy,
    QPageRegistry,
};
use sha2::{Digest as HashDigest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
const SELECTOR: &str = "connection-current.json";
const MAX_SELECTOR: usize = 4096;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Journal(connection_journal::Error),
    Connection(ccos_enterprise_qpages::connections::Error),
    Format,
    WrongRoot,
    Locked,
    Stale,
    Poisoned,
    Body,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "connection journal I/O: {e}"),
            Self::Journal(e) => write!(f, "connection journal integrity: {e:?}"),
            Self::Connection(e) => write!(f, "connection transition: {e:?}"),
            other => write!(f, "connection journal: {other:?}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<connection_journal::Error> for Error {
    fn from(e: connection_journal::Error) -> Self {
        Self::Journal(e)
    }
}
impl From<ccos_enterprise_qpages::connections::Error> for Error {
    fn from(e: ccos_enterprise_qpages::connections::Error) -> Self {
        Self::Connection(e)
    }
}

fn hash(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}
fn path_for(root: &Path, kind: &str, digest: Digest) -> PathBuf {
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    root.join(format!("{kind}-{hex}"))
}
fn root_ok(root: &Path) -> Result<(), Error> {
    let m = fs::symlink_metadata(root)?;
    if !root.is_absolute()
        || !m.is_dir()
        || m.file_type().is_symlink()
        || m.permissions().mode() & 0o077 != 0
        || fs::canonicalize(root)? != root
    {
        return Err(Error::WrongRoot);
    }
    Ok(())
}
fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit as u64 {
        return Err(Error::Format);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Format);
    }
    Ok(bytes)
}
fn sync_dir(root: &Path) -> Result<(), Error> {
    File::open(root)?.sync_all()?;
    Ok(())
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn synced_temp(root: &Path, bytes: &[u8]) -> Result<Temp, Error> {
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let path = root.join(format!(".connection-stage-{}-{id}", std::process::id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    let temp = Temp(path);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(temp)
}
fn immutable(root: &Path, path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let temp = synced_temp(root, bytes)?;
    match fs::hard_link(&temp.0, path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if read_file(path, bytes.len())? != bytes {
                return Err(Error::Format);
            }
            File::open(path)?.sync_all()?;
        }
        Err(e) => return Err(e.into()),
    }
    sync_dir(root)
}
fn read_head(root: &Path) -> Result<Head, Error> {
    let bytes = read_file(&root.join(SELECTOR), MAX_SELECTOR)?;
    let head: Head = serde_json::from_slice(&bytes).map_err(|_| Error::Format)?;
    if serde_json::to_vec(&head).map_err(|_| Error::Format)? != bytes {
        return Err(Error::Format);
    }
    Ok(head)
}
fn lock(root: &Path) -> Result<File, Error> {
    root_ok(root)?;
    let path = root.join("connections.lock");
    match fs::symlink_metadata(&path) {
        Ok(m) if !m.is_file() || m.file_type().is_symlink() => return Err(Error::Format),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.try_lock().map_err(|_| Error::Locked)?;
    Ok(file)
}

pub struct Store {
    root: PathBuf,
    _lock: File,
    head: Head,
    index: ConnectionIndex,
    poisoned: bool,
}
impl Store {
    pub fn initialize(
        root: &Path,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        scope: Scope,
        base: Snapshot,
    ) -> Result<Self, Error> {
        let guard = lock(root)?;
        match fs::symlink_metadata(root.join(SELECTOR)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(Error::Stale),
        }
        let bytes = serde_json::to_vec(&base).map_err(|_| Error::Format)?;
        let head = connection_journal::anchor(&bytes, scope)?;
        let index = ConnectionIndex::from_snapshot(registry, policy, scope, base)?;
        immutable(root, &path_for(root, "base", head.base), &bytes)?;
        let selector = serde_json::to_vec(&head).map_err(|_| Error::Format)?;
        immutable(root, &root.join(SELECTOR), &selector)?;
        Ok(Self {
            root: root.to_path_buf(),
            _lock: guard,
            head,
            index,
            poisoned: false,
        })
    }
    pub fn open(
        root: &Path,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        expected: Head,
    ) -> Result<Self, Error> {
        let guard = lock(root)?;
        if read_head(root)? != expected {
            return Err(Error::Stale);
        }
        let base = read_file(&path_for(root, "base", expected.base), MAX_BASE_BYTES)?;
        let index = connection_journal::recover(registry, policy, expected, &base, |d| {
            read_file(&path_for(root, "segment", d), MAX_SEGMENT_BYTES)
                .map_err(|_| connection_journal::Error::Missing)
        })?;
        if read_head(root)? != expected {
            return Err(Error::Stale);
        }
        sync_dir(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            _lock: guard,
            head: expected,
            index,
            poisoned: false,
        })
    }
    pub fn head(&self) -> Result<Head, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(self.head)
    }
    pub fn index(&self) -> Result<&ConnectionIndex, Error> {
        self.head()?;
        Ok(&self.index)
    }
    /// Bounded read-only proposal preview against the selected current index.
    /// The gate only tracks observed cues. A proposal is not an approval and
    /// does not publish, read a body, or change weights or the active graph.
    pub fn preview_dormancy(
        &self,
        gate: &mut ccos_enterprise_qpages::dormancy_policy::Gate,
        authority: &Authority<'_>,
        expected: Head,
        observations: &[ccos_enterprise_qpages::dormancy_policy::Observation],
    ) -> Result<Vec<ccos_enterprise_qpages::dormancy_policy::Proposal>, Error> {
        if self.head()? != expected {
            return Err(Error::Stale);
        }
        if observations.len() > ccos_enterprise_qpages::connections::MAX_CANDIDATES {
            return Err(Error::Format);
        }
        for observation in observations {
            self.index
                .validate_current_version(authority, expected.epoch, observation.version)?;
        }
        gate.propose(
            authority,
            expected.epoch,
            self.index.active_count(),
            observations,
        )
        .map_err(|_| Error::Stale)
    }

    /// Privileged preparation of bounded inert bytes; never execution.
    pub fn put_body(&self, bytes: &[u8]) -> Result<BodyReceipt, Error> {
        self.head()?;
        if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES as usize {
            return Err(Error::Body);
        }
        let sha256 = hash(bytes);
        immutable(&self.root, &path_for(&self.root, "body", sha256), bytes)?;
        Ok(BodyReceipt {
            sha256,
            bytes: bytes.len() as u32,
        })
    }
    fn check_body(&self, v: Version) -> Result<BodyReceipt, Error> {
        if v.body_bytes == 0 || v.body_bytes > MAX_BODY_BYTES {
            return Err(Error::Body);
        }
        let bytes = read_file(
            &path_for(&self.root, "body", v.body_sha256),
            v.body_bytes as usize,
        )?;
        if bytes.len() != v.body_bytes as usize || hash(&bytes) != v.body_sha256 {
            return Err(Error::Body);
        }
        Ok(BodyReceipt {
            sha256: v.body_sha256,
            bytes: v.body_bytes,
        })
    }
    pub fn publish_reviewed(
        &mut self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        expected: Head,
        version: Version,
    ) -> Result<Head, Error> {
        if self.head()? != expected {
            return Err(Error::Stale);
        }
        let staged = self.index.stage_reviewed_version(
            registry,
            policy,
            authority,
            expected.epoch,
            version,
        )?;
        self.check_body(staged.version())?;
        self.commit_transaction(registry, policy, authority, staged, |_| Ok(()))
    }
    pub fn publish_wake(
        &mut self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        expected: Head,
        ticket: WakeTicket,
        mut commit: WakeCommit,
    ) -> Result<Head, Error> {
        if self.head()? != expected {
            return Err(Error::Stale);
        }
        // A stale scope or withdrawn proof must not even open a body.
        if ticket.scope() != expected.scope || authority.scope != expected.scope {
            return Err(ccos_enterprise_qpages::connections::Error::ScopeMismatch.into());
        }
        if !authority.proofs.contains(&ticket.version().proof) {
            return Err(ccos_enterprise_qpages::connections::Error::Withdrawn.into());
        }
        if commit.approval.ticket != ticket {
            return Err(ccos_enterprise_qpages::connections::Error::ReceiptMismatch.into());
        }
        commit.body = self.check_body(ticket.version())?;
        match self
            .index
            .stage_publish_wake(registry, policy, authority, ticket, commit)?
        {
            WakeOutcome::AlreadyActive(_) => Ok(expected),
            WakeOutcome::Staged(prepared) => {
                self.commit_transaction(registry, policy, authority, prepared, |_| Ok(()))
            }
        }
    }
    fn check_selected(&mut self) -> Result<(), Error> {
        match read_head(&self.root) {
            Ok(h) if h == self.head => Ok(()),
            Ok(_) => {
                self.poisoned = true;
                Err(Error::Stale)
            }
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }
    fn commit_transaction(
        &mut self,
        registry: &QPageRegistry,
        policy: &VariantPolicy,
        authority: &Authority<'_>,
        prepared: Prepared,
        mut checkpoint: impl FnMut(bool) -> Result<(), Error>,
    ) -> Result<Head, Error> {
        let PreparedAppend { bytes, next } =
            connection_journal::encode_append(self.head, &prepared, authority)?;
        let replacement = ConnectionIndex::from_snapshot(
            registry,
            policy,
            self.head.scope,
            prepared.into_snapshot(),
        )?;
        self.check_selected()?;
        immutable(
            &self.root,
            &path_for(&self.root, "segment", next.tail),
            &bytes,
        )?;
        let selector = serde_json::to_vec(&next).map_err(|_| Error::Format)?;
        let temp = synced_temp(&self.root, &selector)?;
        checkpoint(false)?;
        self.check_selected()?;
        self.poisoned = true;
        fs::rename(&temp.0, self.root.join(SELECTOR))?;
        checkpoint(true)?;
        sync_dir(&self.root)?;
        self.index = replacement;
        self.head = next;
        self.poisoned = false;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccos_enterprise_qpages::{
        connections::{Key, Limits, ProofPin, Query, Relation, Tier, Transition, WakeApproval},
        AdvancedQPageVariant,
    };
    use std::{collections::BTreeSet, os::unix::fs::DirBuilderExt};
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ccos-e6-store-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    const SCOPE: Scope = Scope {
        tenant: [1; 32],
        checkpoint: [2; 32],
        projection: [3; 32],
        provider_image: [4; 32],
        provider_generation: 42,
        expert_count: 25_000,
    };
    const PROOF: ProofPin = ProofPin {
        evidence: [5; 32],
        family: [6; 32],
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
    fn base() -> Snapshot {
        Snapshot {
            schema_version: 1,
            scope: SCOPE,
            epoch: 0,
            versions: vec![],
        }
    }
    fn version(i: u32, body: BodyReceipt) -> Version {
        Version {
            key: Key {
                id: u64::from(i) + 1,
                from: i,
                to: (i + 1) % 25_000,
                relation: Relation::Cooperates,
            },
            revision: 1,
            recorded_at: u64::from(i) + 1,
            valid_from: 1,
            valid_until: None,
            tier: Tier::Secondary,
            proof: PROOF,
            body_sha256: body.sha256,
            body_bytes: body.bytes,
            priority: 5,
            approval: [8; 32],
            transition: Transition::Initial,
        }
    }
    #[test]
    fn exact_chain_256_commits_reopen_and_reject_corruption() {
        let dir = Dir::new();
        let (r, p) = gates();
        let allowed = BTreeSet::from([PROOF]);
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let mut store = Store::initialize(&dir.0, &r, &p, SCOPE, base()).unwrap();
        let body = store.put_body(b"synthetic inert body").unwrap();
        let initial = store.head().unwrap();
        assert!(Store::open(&dir.0, &r, &p, initial).is_err());
        let mut full_bytes = 0;
        let mut delta_bytes = 0;
        for i in 0..256 {
            let previous = store.head().unwrap();
            let next = store
                .publish_reviewed(&r, &p, &a, previous, version(i, body))
                .unwrap();
            full_bytes += serde_json::to_vec(&store.index().unwrap().snapshot())
                .unwrap()
                .len();
            delta_bytes += fs::metadata(path_for(&dir.0, "segment", next.tail))
                .unwrap()
                .len() as usize;
            if i % 16 == 0 || i == 255 {
                let expected = store.index().unwrap().snapshot();
                drop(store);
                assert!(Store::open(&dir.0, &r, &p, initial).is_err());
                store = Store::open(&dir.0, &r, &p, next).unwrap();
                assert_eq!(store.index().unwrap().snapshot(), expected);
            }
        }
        let head = store.head().unwrap();
        let expected = store.index().unwrap().snapshot();
        let absent = BTreeSet::new();
        assert!(store
            .publish_reviewed(
                &r,
                &p,
                &Authority {
                    scope: SCOPE,
                    proofs: &absent
                },
                head,
                version(256, body)
            )
            .is_err());
        assert_eq!(store.index().unwrap().snapshot(), expected);
        fs::write(
            path_for(&dir.0, "body", body.sha256),
            vec![0; body.bytes as usize],
        )
        .unwrap();
        assert!(store
            .publish_reviewed(&r, &p, &a, head, version(256, body))
            .is_err());
        assert_eq!(store.head().unwrap(), head);
        drop(store);
        let reopened = Store::open(&dir.0, &r, &p, head).unwrap();
        assert_eq!(reopened.index().unwrap().snapshot(), expected);
        drop(reopened);
        let segment = path_for(&dir.0, "segment", head.tail);
        fs::remove_file(segment).unwrap();
        assert!(Store::open(&dir.0, &r, &p, head).is_err());
        println!("E6 256 commits: {full_bytes} logical full bytes vs {delta_bytes} segment bytes");
    }
    #[test]
    fn explicit_wake_identity_and_recovery() {
        let dir = Dir::new();
        let (r, p) = gates();
        let allowed = BTreeSet::from([PROOF]);
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let mut store = Store::initialize(&dir.0, &r, &p, SCOPE, base()).unwrap();
        let body = store.put_body(b"rare dormant body").unwrap();
        let h0 = store.head().unwrap();
        let h1 = store
            .publish_reviewed(&r, &p, &a, h0, version(0, body))
            .unwrap();
        let q = Query {
            scope: SCOPE,
            from: 0,
            known_at: 1,
            valid_at: 1,
            limits: Limits {
                max_candidates: 1,
                max_returned: 1,
                max_body_bytes: 1024,
            },
        };
        assert_eq!(
            store
                .index()
                .unwrap()
                .active_plan(&r, &p, q, &a)
                .unwrap()
                .dormant_inspected,
            0
        );
        let ticket = store
            .index()
            .unwrap()
            .stage_wake(&r, &p, q, &a, 1, [9; 32])
            .unwrap();
        let commit = WakeCommit {
            body,
            approval: WakeApproval {
                ticket,
                receipt: [10; 32],
            },
            recorded_at: 2,
            effective_at: 2,
        };
        let h2 = store.publish_wake(&r, &p, &a, h1, ticket, commit).unwrap();
        assert_eq!(
            store.publish_wake(&r, &p, &a, h2, ticket, commit).unwrap(),
            h2
        );
        let expected = store.index().unwrap().snapshot();
        drop(store);
        let store = Store::open(&dir.0, &r, &p, h2).unwrap();
        assert_eq!(store.index().unwrap().snapshot(), expected);
        assert_eq!(
            store
                .index()
                .unwrap()
                .active_plan(
                    &r,
                    &p,
                    Query {
                        known_at: 2,
                        valid_at: 2,
                        ..q
                    },
                    &a
                )
                .unwrap()
                .links[0]
                .key
                .id,
            1
        );
        assert_eq!(
            store
                .index()
                .unwrap()
                .historical_plan(&r, &p, q, &a)
                .unwrap()
                .links[0]
                .tier,
            Tier::Secondary
        );
        let absent = BTreeSet::new();
        assert!(store
            .index()
            .unwrap()
            .historical_plan(
                &r,
                &p,
                q,
                &Authority {
                    scope: SCOPE,
                    proofs: &absent
                }
            )
            .unwrap()
            .links
            .is_empty());
    }
    #[test]
    fn selector_last_uncertain_publication_requires_reopen() {
        let dir = Dir::new();
        let (r, p) = gates();
        let allowed = BTreeSet::from([PROOF]);
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let mut store = Store::initialize(&dir.0, &r, &p, SCOPE, base()).unwrap();
        let body = store.put_body(b"body").unwrap();
        let before = store.head().unwrap();
        let v = version(0, body);
        let staged = store
            .index
            .stage_reviewed_version(&r, &p, &a, 0, v)
            .unwrap();
        store.check_body(v).unwrap();
        let next = connection_journal::encode_append(before, &staged, &a)
            .unwrap()
            .next;
        assert!(store
            .commit_transaction(&r, &p, &a, staged.clone(), |after| if !after {
                Err(Error::Format)
            } else {
                Ok(())
            })
            .is_err());
        assert_eq!(store.head().unwrap(), before);
        assert_eq!(read_head(&dir.0).unwrap(), before);
        assert_eq!(store.index().unwrap().snapshot(), base());
        drop(store);
        let mut store = Store::open(&dir.0, &r, &p, before).unwrap();
        assert!(store
            .commit_transaction(&r, &p, &a, staged, |after| if after {
                Err(Error::Format)
            } else {
                Ok(())
            })
            .is_err());
        assert!(matches!(store.head(), Err(Error::Poisoned)));
        assert!(matches!(store.index(), Err(Error::Poisoned)));
        assert_eq!(read_head(&dir.0).unwrap(), next);
        drop(store);
        assert!(Store::open(&dir.0, &r, &p, before).is_err());
        let reopened = Store::open(&dir.0, &r, &p, next).unwrap();
        assert_eq!(reopened.index().unwrap().snapshot().versions, vec![v]);
    }
    #[test]
    fn replay_25000_exact_and_dormant_zero_visits() {
        let (r, p) = gates();
        let body = BodyReceipt {
            sha256: [20; 32],
            bytes: 128,
        };
        let versions: Vec<_> = (0..25_000)
            .map(|i| Version {
                tier: if i % 5 == 0 {
                    Tier::Active
                } else {
                    Tier::Quaternary
                },
                ..version(i, body)
            })
            .collect();
        let expected = Snapshot {
            epoch: 25_000,
            versions: versions.clone(),
            ..base()
        };
        let index = ConnectionIndex::from_committed_versions(
            &r,
            &p,
            SCOPE,
            base(),
            25_000,
            versions.into_iter(),
        )
        .unwrap();
        assert_eq!(index.snapshot(), expected);
        let allowed = BTreeSet::from([PROOF]);
        let a = Authority {
            scope: SCOPE,
            proofs: &allowed,
        };
        let mut count = 0;
        for from in 0..25_000 {
            let q = Query {
                scope: SCOPE,
                from,
                known_at: 25_000,
                valid_at: 25_000,
                limits: Limits {
                    max_candidates: 2,
                    max_returned: 2,
                    max_body_bytes: 1024,
                },
            };
            let got = index.active_plan(&r, &p, q, &a).unwrap();
            assert_eq!(got.dormant_inspected, 0);
            count += got.links.len();
        }
        assert_eq!(count, 5000);
    }

    #[test]
    fn actual_owner_proposes_only_exact_current_versions_without_activation() {
        use ccos_enterprise_qpages::dormancy_policy::{Action, Gate, Observation, Policy};
        let dir = Dir::new();
        let (r, p) = gates();
        let proofs = BTreeSet::from([PROOF]);
        let a = Authority {
            scope: SCOPE,
            proofs: &proofs,
        };
        let mut store = Store::initialize(&dir.0, &r, &p, SCOPE, base()).unwrap();
        let body = store.put_body(b"rare").unwrap();
        let initial = store.head().unwrap();
        let v = version(0, body);
        let head = store.publish_reviewed(&r, &p, &a, initial, v).unwrap();
        let mut gate = Gate::new(
            SCOPE,
            head.epoch,
            Policy {
                wake_streak: 2,
                sleep_streak: 2,
                strong_score: 10,
                weak_score: 0,
                active_limit: 32,
                max_observations: 4,
            },
        )
        .unwrap();
        let observation = |tick| Observation {
            tick,
            version: v,
            utility: 10,
            rare_confirmation: None,
        };
        assert!(store
            .preview_dormancy(&mut gate, &a, head, &[observation(1)])
            .unwrap()
            .is_empty());
        let proposals = store
            .preview_dormancy(&mut gate, &a, head, &[observation(2)])
            .unwrap();
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].action, Action::Wake);
        assert_eq!(store.head().unwrap(), head);
        assert_eq!(
            store.index().unwrap().snapshot().versions[0].tier,
            Tier::Secondary
        );
        let changed = Observation {
            version: Version { priority: 6, ..v },
            ..observation(3)
        };
        assert!(store
            .preview_dormancy(&mut gate, &a, head, &[changed])
            .is_err());
    }
}
