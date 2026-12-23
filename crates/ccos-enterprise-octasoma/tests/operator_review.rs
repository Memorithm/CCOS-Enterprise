//! Trust promotion must be explicit, all-or-nothing and durable.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ccos_enterprise_memory::{
    GovernedMemoryProjection, MemoryAssetId, MemoryEvidenceRef, MemoryLineageGraph,
    MemoryLoadoutBinding, MemoryLoadoutPlan, MemorySpace, MemoryTrustMetadata, MemoryUsageMode,
    MemoryValidationState,
};
use ccos_enterprise_octasoma::accepted_write::AcceptedEvidenceWrite;
use ccos_enterprise_octasoma::generation::ProviderGenerationStore;
use ccos_enterprise_octasoma::recovery::RecoveryConfig;
use ccos_enterprise_tenancy::TenantId;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ccos-operator-review-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tenant() -> TenantId {
    TenantId::validated("acme").unwrap()
}
fn id(value: &str) -> MemoryAssetId {
    MemoryAssetId::new(value).unwrap()
}
fn ids(values: &[&str]) -> BTreeSet<MemoryAssetId> {
    values.iter().map(|value| id(value)).collect()
}

/// A brand new, empty store followed by two unverified writes.
fn store(root: &Directory) -> ProviderGenerationStore {
    let authority = GovernedMemoryProjection::new(
        tenant(),
        MemoryLineageGraph::new(),
        BTreeMap::new(),
        MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
            MemorySpace::Tenant,
            100,
            MemoryUsageMode::BootstrapAndOnDemand,
        )
        .unwrap()])
        .unwrap(),
    )
    .unwrap();
    let config = RecoveryConfig {
        dimension: 2,
        simhash_bits: 64,
        per_tenant_capacity: 8,
        seed: 42,
    };
    let store = ProviderGenerationStore::initialize(&root.0, authority, config, &[]).unwrap();
    assert_eq!(store.operator_records().count(), 0);
    let writes = ["one", "two"]
        .into_iter()
        .map(|name| AcceptedEvidenceWrite {
            asset_id: id(name),
            evidence: MemoryEvidenceRef::new(format!("audit:{name}")).unwrap(),
            embedding: vec![1.0, 0.0],
            payload: name.as_bytes().to_vec(),
        })
        .collect();
    let prepared = store.prepare_unverified_evidence_batch(writes).unwrap();
    store.commit_prepared_evidence_batch(prepared).unwrap().0
}

fn trust(store: &ProviderGenerationStore, name: &str) -> MemoryValidationState {
    store
        .operator_records()
        .find(|record| record.asset_id == &id(name))
        .unwrap()
        .trust
}

#[test]
fn promotion_is_selective_and_survives_reopening() {
    let root = Directory::new();
    let store = store(&root);
    let prepared = store
        .prepare_verification(&tenant(), &ids(&["one"]), "review:42")
        .unwrap();
    let (store, receipt) = store.commit_prepared_verification(prepared).unwrap();
    assert_eq!((receipt.promoted, receipt.generation), (1, 2));
    drop(store);

    let reopened = ProviderGenerationStore::open(&root.0, tenant()).unwrap();
    assert_eq!(trust(&reopened, "one"), MemoryValidationState::Verified);
    assert_eq!(trust(&reopened, "two"), MemoryValidationState::Unverified);
    let record = &reopened.governance().trust[&id("one")];
    assert_eq!(
        record.verification_refs().collect::<Vec<_>>(),
        ["review:42"]
    );
    let payloads: Vec<_> = reopened.operator_records().map(|r| r.payload).collect();
    assert_eq!(payloads, [b"one".as_slice(), b"two".as_slice()]);
}

#[test]
fn invalid_requests_change_nothing() {
    let root = Directory::new();
    let store = store(&root);
    let other = TenantId::validated("other").unwrap();
    assert!(store
        .prepare_verification(&other, &ids(&["one"]), "review:1")
        .is_err());
    for (selection, reference) in [
        (ids(&[]), "review:1"),
        (ids(&["one", "missing"]), "review:1"),
        (ids(&["one"]), "  "),
        (ids(&["one"]), "line\nbreak"),
    ] {
        assert!(store
            .prepare_verification(&tenant(), &selection, reference)
            .is_err());
    }
    assert_eq!(store.generation(), 1);
    assert_eq!(trust(&store, "one"), MemoryValidationState::Unverified);
}

#[test]
fn quarantined_and_purged_assets_are_never_promoted() {
    let root = Directory::new();
    let store = store(&root);
    let mut authority = store.governance().clone();
    authority.trust.insert(
        id("two"),
        MemoryTrustMetadata::new(MemoryValidationState::Quarantined, 1, 1, 0, []).unwrap(),
    );
    let config = store.config();
    let records: Vec<_> = store
        .operator_records()
        .map(|r| ccos_enterprise_octasoma::recovery::RecoveryRecord {
            asset_id: r.asset_id.clone(),
            embedding: vec![1.0, 0.0],
            payload: r.payload.to_vec(),
            forgotten: false,
        })
        .collect();
    let store = store.advance(authority, config, &records).unwrap();
    assert!(store
        .prepare_verification(&tenant(), &ids(&["two"]), "review:1")
        .is_err());

    let purge = store.prepare_purge(&tenant(), id("one")).unwrap();
    let (store, _) = store.commit_prepared_purge(purge).unwrap();
    assert!(store.operator_records().next().unwrap().purged);
    assert!(store
        .prepare_verification(&tenant(), &ids(&["one"]), "review:1")
        .is_err());
}

#[test]
fn a_stale_preparation_is_refused() {
    let root = Directory::new();
    let store = store(&root);
    let stale = store
        .prepare_verification(&tenant(), &ids(&["one"]), "review:1")
        .unwrap();
    let fresh = store
        .prepare_verification(&tenant(), &ids(&["two"]), "review:2")
        .unwrap();
    let (store, _) = store.commit_prepared_verification(fresh).unwrap();
    assert!(store.commit_prepared_verification(stale).is_err());
}
