//! A write cut at any point must neither appear nor block the next write.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ccos_enterprise_memory::{
    GovernedMemoryProjection, MemoryAssetId, MemoryEvidenceRef, MemoryLineageGraph,
    MemoryLoadoutBinding, MemoryLoadoutPlan, MemorySpace, MemoryUsageMode,
};
use ccos_enterprise_octasoma::accepted_write::AcceptedEvidenceWrite;
use ccos_enterprise_octasoma::generation::{
    ProviderGenerationStore, GOVERNANCE_GENERATIONS_DIR, PROVIDER_GENERATIONS_DIR,
    PROVIDER_SELECTOR_FILE,
};
use ccos_enterprise_octasoma::recovery::RecoveryConfig;
use ccos_enterprise_tenancy::TenantId;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ccos-interrupted-write-{}-{}",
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

fn write(store: ProviderGenerationStore, name: &str) -> Result<ProviderGenerationStore, String> {
    let prepared = store
        .prepare_unverified_evidence(AcceptedEvidenceWrite {
            asset_id: MemoryAssetId::new(name).unwrap(),
            evidence: MemoryEvidenceRef::new(format!("audit:{name}")).unwrap(),
            embedding: vec![1.0, 0.0],
            payload: name.as_bytes().to_vec(),
        })
        .map_err(|error| error.to_string())?;
    store
        .commit_prepared_evidence(prepared)
        .map(|(store, _)| store)
        .map_err(|error| error.to_string())
}

fn names(store: &ProviderGenerationStore) -> Vec<String> {
    store
        .operator_records()
        .map(|record| record.asset_id.as_str().to_owned())
        .collect()
}

fn artifacts(root: &Path) -> [PathBuf; 2] {
    let name = format!("generation-{:020}", 2);
    [
        root.join(PROVIDER_GENERATIONS_DIR)
            .join(format!("{name}.json")),
        root.join(GOVERNANCE_GENERATIONS_DIR)
            .join(format!("{name}.governance.json")),
    ]
}

/// A store at generation 1 with everything the write of generation 2 creates,
/// except the final selector replacement.
fn cut_before_selection() -> (Directory, [Vec<u8>; 2]) {
    let root = Directory::new();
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
    let store = write(store, "kept").unwrap();
    let selector = root.0.join(PROVIDER_SELECTOR_FILE);
    let selected = fs::read(&selector).unwrap();
    drop(write(store, "interrupted").unwrap());
    fs::write(&selector, selected).unwrap();
    let bytes = artifacts(&root.0).map(|path| fs::read(path).unwrap());
    (root, bytes)
}

#[test]
fn an_interrupted_write_is_discarded_and_never_blocks_the_next_one() {
    let (root, complete) = cut_before_selection();
    let paths = artifacts(&root.0);
    let half = |bytes: &Vec<u8>| bytes[..bytes.len() / 2].to_vec();
    let states: [[Option<Vec<u8>>; 2]; 5] = [
        [Some(complete[0].clone()), Some(complete[1].clone())],
        [Some(half(&complete[0])), Some(complete[1].clone())],
        [None, Some(complete[1].clone())],
        [None, Some(half(&complete[1]))],
        [None, Some(Vec::new())],
    ];
    for state in states {
        for (path, bytes) in paths.iter().zip(&state) {
            let _ = fs::remove_file(path);
            if let Some(bytes) = bytes {
                fs::write(path, bytes).unwrap();
            }
        }
        let expected = state.iter().flatten().count() + 1;
        let stale = root.0.join(".provider-current-4242-7.tmp");
        fs::write(&stale, b"partial").unwrap();

        // Without the cleanup, a different write is refused for good.
        let store = ProviderGenerationStore::open(&root.0, tenant()).unwrap();
        assert_eq!(names(&store), ["kept"]);
        assert!(write(store, "next").is_err());

        let store = ProviderGenerationStore::open(&root.0, tenant()).unwrap();
        assert_eq!(store.discard_interrupted_writes().unwrap(), expected);
        assert_eq!(store.discard_interrupted_writes().unwrap(), 0);
        assert!(!stale.exists());
        let selector = root.0.join(PROVIDER_SELECTOR_FILE);
        let selected = fs::read(&selector).unwrap();
        let store = write(store, "next").unwrap();
        assert_eq!(names(&store), ["kept", "next"]);
        drop(store);
        fs::write(&selector, selected).unwrap();
    }
}

#[test]
fn unrelated_files_and_selected_generations_are_never_removed() {
    let (root, _) = cut_before_selection();
    let unrelated = root
        .0
        .join(PROVIDER_GENERATIONS_DIR)
        .join("generation-9.json");
    fs::write(&unrelated, b"not ours").unwrap();
    let store = ProviderGenerationStore::open(&root.0, tenant()).unwrap();
    assert_eq!(store.discard_interrupted_writes().unwrap(), 2);
    assert!(unrelated.exists());
    drop(store);
    let store = ProviderGenerationStore::open(&root.0, tenant()).unwrap();
    assert_eq!(names(&store), ["kept"]);
}
