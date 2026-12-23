use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ccos_enterprise_memory::{
    BudgetedMemoryRecall, GovernedMemoryProjection, GovernedRecallTrustPolicy,
    MemoryAssetDescriptor, MemoryAssetId, MemoryEvidenceRef, MemoryLineage, MemoryLineageGraph,
    MemoryLoadoutBinding, MemoryLoadoutPlan, MemoryRecallBudget, MemorySpace, MemoryStratum,
    MemoryTrustMetadata, MemoryUsageMode, MemoryValidationState,
};
use ccos_enterprise_octasoma::accepted_write::{
    AcceptedEvidenceWrite, AcceptedEvidenceWriteError, EvidenceGenerationReceipt,
};
use ccos_enterprise_octasoma::generation::ProviderGenerationStore;
use ccos_enterprise_octasoma::recovery::{RecoveryConfig, RecoveryRecord};
use ccos_enterprise_tenancy::{TenantId, TenantScope};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ccos-accepted-evidence-{}-{}",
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
fn evidence(value: &str) -> MemoryEvidenceRef {
    MemoryEvidenceRef::new(value).unwrap()
}
fn config() -> RecoveryConfig {
    RecoveryConfig {
        dimension: 2,
        simhash_bits: 64,
        per_tenant_capacity: 8,
        seed: 42,
    }
}

fn initial_projection() -> GovernedMemoryProjection {
    let mut graph = MemoryLineageGraph::new();
    graph
        .register(
            MemoryAssetDescriptor::new(
                id("verified-root"),
                MemorySpace::Tenant,
                MemoryStratum::Evidence,
                MemoryLineage::root([evidence("audit:verified-root")]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    GovernedMemoryProjection::new(
        tenant(),
        graph,
        BTreeMap::from([(
            id("verified-root"),
            MemoryTrustMetadata::new(
                MemoryValidationState::Verified,
                1,
                1,
                0,
                ["proof:verified-root".to_string()],
            )
            .unwrap(),
        )]),
        MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
            MemorySpace::Tenant,
            100,
            MemoryUsageMode::BootstrapAndOnDemand,
        )
        .unwrap()])
        .unwrap(),
    )
    .unwrap()
}

fn initial_records() -> Vec<RecoveryRecord> {
    vec![RecoveryRecord {
        asset_id: id("verified-root"),
        embedding: vec![1.0, 0.0],
        payload: b"verified old evidence".to_vec(),
        forgotten: false,
    }]
}

fn write(asset: &str, payload: &[u8], embedding: [f32; 2]) -> AcceptedEvidenceWrite {
    AcceptedEvidenceWrite {
        asset_id: id(asset),
        evidence: evidence(&format!("audit:{asset}")),
        embedding: embedding.to_vec(),
        payload: payload.to_vec(),
    }
}

#[test]
fn accepted_evidence_advances_generation_but_stays_out_of_verified_context() {
    let dir = Directory::new();
    let store = ProviderGenerationStore::initialize(
        &dir.0,
        initial_projection(),
        config(),
        &initial_records(),
    )
    .unwrap();
    assert_eq!(store.generation(), 0);

    let prepared = store
        .prepare_unverified_evidence(write(
            "fresh-unverified",
            b"new direct evidence",
            [0.0, 1.0],
        ))
        .unwrap();
    assert_eq!(
        store.generation(),
        0,
        "preparation must be side-effect free"
    );

    let (store, receipt) = store.commit_prepared_evidence(prepared).unwrap();
    assert_eq!(store.generation(), 1);
    assert_eq!(receipt.generation, 1);
    assert_eq!(receipt.asset_id, id("fresh-unverified"));
    assert!(store.matches_evidence_receipt(&receipt));
    assert_eq!(store.recovered().stored_records(), 2);

    let descriptor = store
        .governance()
        .graph
        .descriptor(&id("fresh-unverified"))
        .unwrap();
    assert_eq!(descriptor.space, MemorySpace::Tenant);
    assert_eq!(descriptor.stratum, MemoryStratum::Evidence);
    assert!(descriptor.lineage.parents().next().is_none());
    assert_eq!(
        descriptor.lineage.evidence().next().unwrap().as_str(),
        "audit:fresh-unverified"
    );
    assert_eq!(
        store.governance().trust[&id("fresh-unverified")].state(),
        MemoryValidationState::Unverified
    );

    let loadout = store
        .governance()
        .loadout
        .bootstrap_loadout()
        .unwrap()
        .unwrap();
    let recalled = store
        .recovered()
        .recall(
            store.governance(),
            TenantScope::new(
                tenant(),
                BudgetedMemoryRecall {
                    embedding: &[0.0, 1.0],
                    loadout: &loadout,
                    budget: MemoryRecallBudget::new(8, 8, 4096).unwrap(),
                },
            ),
            GovernedRecallTrustPolicy::VerifiedOnly,
        )
        .unwrap();
    assert!(recalled
        .iter()
        .all(|observation| observation.asset_id != id("fresh-unverified")));

    let wrong = EvidenceGenerationReceipt {
        generation: 2,
        asset_id: receipt.asset_id.clone(),
        image_digest: receipt.image_digest,
    };
    assert!(!store.matches_evidence_receipt(&wrong));
}

#[test]
fn duplicate_asset_is_refused_before_any_generation_side_effect() {
    let dir = Directory::new();
    let store = ProviderGenerationStore::initialize(
        &dir.0,
        initial_projection(),
        config(),
        &initial_records(),
    )
    .unwrap();
    let error = store
        .prepare_unverified_evidence(write("verified-root", b"duplicate", [1.0, 0.0]))
        .unwrap_err();
    assert!(matches!(
        error,
        AcceptedEvidenceWriteError::DuplicateAsset(ref asset)
            if asset == &id("verified-root")
    ));
    assert_eq!(store.generation(), 0);
    assert_eq!(store.recovered().stored_records(), 1);
}

#[test]
fn prepared_population_is_bound_to_its_base_generation_and_digest() {
    let dir = Directory::new();
    let store = ProviderGenerationStore::initialize(
        &dir.0,
        initial_projection(),
        config(),
        &initial_records(),
    )
    .unwrap();
    let stale = store
        .prepare_unverified_evidence(write("stale", b"stale", [0.0, 1.0]))
        .unwrap();
    let current = store
        .prepare_unverified_evidence(write("current", b"current", [0.5, 0.5]))
        .unwrap();
    let (store, _) = store.commit_prepared_evidence(current).unwrap();
    assert_eq!(store.generation(), 1);
    assert!(matches!(
        store.commit_prepared_evidence(stale),
        Err(AcceptedEvidenceWriteError::StalePreparation)
    ));
}

#[test]
fn deterministic_preparation_errors_leave_the_owner_and_artifacts_unchanged() {
    use ccos_enterprise_octasoma::generation::{
        GOVERNANCE_GENERATIONS_DIR, PROVIDER_GENERATIONS_DIR, PROVIDER_SELECTOR_FILE,
    };
    let dir = Directory::new();
    let mut limited = config();
    limited.per_tenant_capacity = 2;
    let store = ProviderGenerationStore::initialize(
        &dir.0,
        initial_projection(),
        limited,
        &initial_records(),
    )
    .unwrap();
    let snapshot = || {
        let mut files = BTreeMap::new();
        for subdir in [GOVERNANCE_GENERATIONS_DIR, PROVIDER_GENERATIONS_DIR] {
            for entry in fs::read_dir(dir.0.join(subdir)).unwrap() {
                let path = entry.unwrap().path();
                files.insert(path.clone(), fs::read(path).unwrap());
            }
        }
        let selector = dir.0.join(PROVIDER_SELECTOR_FILE);
        files.insert(selector.clone(), fs::read(selector).unwrap());
        files
    };
    let before = snapshot();
    let mut wrong_width = write("wrong-width", b"evidence", [1.0, 0.0]);
    wrong_width.embedding.pop();
    let too_large = vec![0; 16 * 1024 * 1024];
    for invalid in [
        wrong_width,
        write("non-finite", b"evidence", [f32::NAN, 1.0]),
        write("oversize", &too_large, [1.0, 0.0]),
    ] {
        assert!(matches!(
            store.prepare_unverified_evidence(invalid),
            Err(AcceptedEvidenceWriteError::Generation(_))
        ));
        assert_eq!(store.generation(), 0);
        assert_eq!(store.recovered().stored_records(), 1);
        assert_eq!(snapshot(), before);
    }
    let prepared = store
        .prepare_unverified_evidence(write("valid", b"valid", [0.0, 1.0]))
        .unwrap();
    assert_eq!(snapshot(), before);
    let (store, receipt) = store.commit_prepared_evidence(prepared).unwrap();
    assert!(store.matches_evidence_receipt(&receipt));
    let before = snapshot();
    assert!(matches!(
        store.prepare_unverified_evidence(write("full", b"full", [1.0, 0.0])),
        Err(AcceptedEvidenceWriteError::Generation(_))
    ));
    assert_eq!(store.generation(), 1);
    assert_eq!(snapshot(), before);
    assert!(store.matches_evidence_receipt(&receipt));
}

#[test]
fn bounded_batch_preserves_single_write_authority_and_order() {
    use ccos_enterprise_octasoma::accepted_write::MAX_EVIDENCE_BATCH;
    let a = Directory::new();
    let b = Directory::new();
    let batch = ProviderGenerationStore::initialize(
        &a.0,
        initial_projection(),
        config(),
        &initial_records(),
    )
    .unwrap();
    let mut sequential = ProviderGenerationStore::initialize(
        &b.0,
        initial_projection(),
        config(),
        &initial_records(),
    )
    .unwrap();
    let before =
        fs::read(a.0.join(ccos_enterprise_octasoma::generation::PROVIDER_SELECTOR_FILE)).unwrap();
    let writes = vec![
        write("batch-a", b"entry A", [1.0, 0.0]),
        write("batch-b", b"entry B", [0.0, 1.0]),
    ];
    assert!(matches!(
        batch.prepare_unverified_evidence_batch(vec![]),
        Err(AcceptedEvidenceWriteError::InvalidBatchSize)
    ));
    assert!(matches!(
        batch.prepare_unverified_evidence_batch(vec![writes[0].clone(); MAX_EVIDENCE_BATCH + 1]),
        Err(AcceptedEvidenceWriteError::InvalidBatchSize)
    ));
    assert!(matches!(
        batch.prepare_unverified_evidence_batch(vec![writes[0].clone(), writes[0].clone()]),
        Err(AcceptedEvidenceWriteError::DuplicateAsset(_))
    ));
    assert!(matches!(
        batch.prepare_unverified_evidence_batch(vec![
            writes[0].clone(),
            write("empty", b"", [1.0, 0.0])
        ]),
        Err(AcceptedEvidenceWriteError::EmptyPayload)
    ));
    assert_eq!(
        fs::read(a.0.join(ccos_enterprise_octasoma::generation::PROVIDER_SELECTOR_FILE)).unwrap(),
        before
    );
    let prep = batch
        .prepare_unverified_evidence_batch(writes.clone())
        .unwrap();
    assert_eq!(
        fs::read(a.0.join(ccos_enterprise_octasoma::generation::PROVIDER_SELECTOR_FILE)).unwrap(),
        before
    );
    let (batch, receipts) = batch.commit_prepared_evidence_batch(prep).unwrap();
    for row in writes {
        let prep = sequential.prepare_unverified_evidence(row).unwrap();
        sequential = sequential.commit_prepared_evidence(prep).unwrap().0;
    }
    assert_eq!(batch.generation(), 1);
    assert_eq!(sequential.generation(), 2);
    assert_eq!(batch.governance(), sequential.governance());
    assert_eq!(batch.recovered().digest(), sequential.recovered().digest());
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].asset_id, id("batch-a"));
    assert_eq!(receipts[1].asset_id, id("batch-b"));
    assert!(receipts.iter().all(|r| batch.matches_evidence_receipt(r)));
    assert!(batch.matches_evidence_batch_receipts(&receipts));
    assert!(!batch.matches_evidence_batch_receipts(&[]));
    assert!(!batch.matches_evidence_batch_receipts(&[receipts[0].clone(), receipts[0].clone()]));
    let mut invalid = receipts.clone();
    invalid[1].image_digest[0] ^= 1;
    assert!(!batch.matches_evidence_batch_receipts(&invalid));
    invalid[1] = receipts[1].clone();
    invalid[1].asset_id = id("verified-root");
    assert!(!batch.matches_evidence_batch_receipts(&invalid));
    assert!(!sequential.matches_evidence_batch_receipts(&receipts));
    drop(batch);
    let reopened = ProviderGenerationStore::open(&a.0, tenant()).unwrap();
    assert!(reopened.matches_evidence_batch_receipts(&receipts));
    assert_eq!(
        reopened.recovered().digest(),
        sequential.recovered().digest()
    );
}
