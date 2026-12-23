use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use ccos_enterprise_auth::{issue_identity_token, IdentityClaims, IDENTITY_TOKEN_VERSION};
use ccos_enterprise_ingest::doc_index::lexical_only_memory;
use ccos_enterprise_mcp::{
    recall_governed_documents, DocumentRanker, DocumentRankingMode, DocumentRecallError,
    ServedDocumentMemory, ServedIndexMut,
};
use ccos_enterprise_memory::{
    GovernedMemoryProjection, MemoryAssetDescriptor, MemoryAssetId, MemoryEvidenceRef,
    MemoryLineage, MemoryLineageGraph, MemoryLoadoutBinding, MemoryLoadoutPlan, MemorySpace,
    MemoryStratum, MemoryTrustMetadata, MemoryUsageMode, MemoryValidationState,
};
use ccos_enterprise_memory::{GovernedRecallTrustPolicy, MemoryContextBudget};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_provider_adapter::recovery::{RecoveryConfig, RecoveryRecord};
use ccos_enterprise_tenancy::TenantId;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ccos-served-docrecall-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn id(value: &str) -> MemoryAssetId {
    MemoryAssetId::new(value).unwrap()
}

fn authority() -> GovernedMemoryProjection {
    let mut graph = MemoryLineageGraph::new();
    for name in ["active", "quarantined", "invalidated"] {
        graph
            .register(
                MemoryAssetDescriptor::new(
                    id(name),
                    MemorySpace::Tenant,
                    MemoryStratum::Evidence,
                    MemoryLineage::root([MemoryEvidenceRef::new(format!("audit:{name}")).unwrap()])
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
    }
    graph
        .register(
            MemoryAssetDescriptor::new(
                id("offloadout"),
                MemorySpace::Project("p1".into()),
                MemoryStratum::Evidence,
                MemoryLineage::root([MemoryEvidenceRef::new("audit:offloadout").unwrap()]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    graph.invalidate(&id("invalidated")).unwrap();
    let verified = |name: &str| {
        (
            id(name),
            MemoryTrustMetadata::new(
                MemoryValidationState::Verified,
                1,
                1,
                0,
                [format!("proof:{name}")],
            )
            .unwrap(),
        )
    };
    let quarantined = (
        id("quarantined"),
        MemoryTrustMetadata::new(
            MemoryValidationState::Quarantined,
            1,
            1,
            1,
            ["proof:quarantine".to_string()],
        )
        .unwrap(),
    );
    GovernedMemoryProjection::new(
        TenantId::validated("acme").unwrap(),
        graph,
        BTreeMap::from([
            verified("active"),
            quarantined,
            verified("invalidated"),
            verified("offloadout"),
        ]),
        MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
            MemorySpace::Tenant,
            100,
            MemoryUsageMode::Bootstrap,
        )
        .unwrap()])
        .unwrap(),
    )
    .unwrap()
}

fn text(name: &str) -> String {
    format!("quarterly revenue report {name}")
}

fn records() -> Vec<RecoveryRecord> {
    ["active", "quarantined", "invalidated", "offloadout"]
        .into_iter()
        .map(|name| RecoveryRecord {
            asset_id: id(name),
            embedding: vec![1.0, 0.0],
            payload: text(name).into_bytes(),
            forgotten: false,
        })
        .collect()
}

struct ServerProcess {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl ServerProcess {
    fn spawn(state: &Path, provider: &Path, token: &str, public_key: &[u8; 32]) -> Self {
        Self::spawn_with_evidence(state, provider, token, public_key, None)
    }

    fn spawn_with_evidence(
        state: &Path,
        provider: &Path,
        token: &str,
        public_key: &[u8; 32],
        roots: Option<(&Path, &Path)>,
    ) -> Self {
        Self::spawn_with_env(state, provider, token, public_key, roots, &[])
    }

    fn command(
        state: &Path,
        provider: &Path,
        token: &str,
        public_key: &[u8; 32],
        extra: &[(&str, &str)],
    ) -> Command {
        let binary = env!("CARGO_BIN_EXE_ccos-enterprise-mcp-server");
        let public_hex: String = public_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut command = Command::new(binary);
        command
            .env_remove("CCOS_ENTERPRISE_ENVELOPE_CONFIG")
            .env_remove("CCOS_ENTERPRISE_EVIDENCE_KNOWLEDGE_ROOT")
            .env_remove("CCOS_ENTERPRISE_SOURCE_BLOBS_ROOT")
            .env_remove("CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_CATALOG")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_CATALOG_SHA256")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_CHECKPOINT_SHA256")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_EXPERT_COUNT")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_JOURNAL_ROOT")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_JOURNAL_HEAD")
            .env_remove("CCOS_ENTERPRISE_SEGMENTED_PROVIDER")
            .env_remove("CCOS_ENTERPRISE_SHARD_MANIFEST")
            .env_remove("CCOS_ENTERPRISE_SHARD_MANIFEST_SHA256");
        for name in [
            "CCOS_ENTERPRISE_DOCUMENT_RANKING",
            "CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR",
            "CCOS_ENTERPRISE_DOCUMENT_ENCODER_LABEL",
            "CCOS_ENTERPRISE_DOCUMENT_FUSED_ALPHA",
            "CCOS_ENTERPRISE_DOCUMENT_FUSED_POOL",
        ] {
            command.env_remove(name);
        }
        for (name, value) in extra {
            command.env(name, value);
        }
        command
            .env("CCOS_ENTERPRISE_AUDIENCE", "docrecall-test")
            .env("CCOS_ENTERPRISE_ISSUER_KID", "test-key")
            .env("CCOS_ENTERPRISE_ISSUER_PUBLIC_KEY_HEX", public_hex)
            .env("CCOS_ENTERPRISE_IDENTITY_TOKEN", token)
            .env("CCOS_ENTERPRISE_TENANT", "acme")
            .env("CCOS_ENTERPRISE_MODEL", "deepseek-harness")
            .env("CCOS_ENTERPRISE_TOKEN_BUDGET", "1000")
            .env("CCOS_ENTERPRISE_CALL_COST_TOKENS", "1")
            .env("CCOS_ENTERPRISE_STATE_DIR", state)
            .env("CCOS_ENTERPRISE_GOVERNED_MEMORY_ROOT", provider);
        command
    }

    fn spawn_with_env(
        state: &Path,
        provider: &Path,
        token: &str,
        public_key: &[u8; 32],
        roots: Option<(&Path, &Path)>,
        extra: &[(&str, &str)],
    ) -> Self {
        let mut command = Self::command(state, provider, token, public_key, extra);
        if let Some((knowledge, blobs)) = roots {
            command
                .env("CCOS_ENTERPRISE_EVIDENCE_KNOWLEDGE_ROOT", knowledge)
                .env("CCOS_ENTERPRISE_SOURCE_BLOBS_ROOT", blobs);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }

    fn request(&mut self, value: Value) -> Value {
        writeln!(self.input, "{value}").unwrap();
        self.input.flush().unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert!(
            !line.is_empty(),
            "server exited before producing a response"
        );
        serde_json::from_str(&line).unwrap()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let status = self.child.wait().unwrap();
        assert!(
            !status.success(),
            "kill is expected to terminate the test server"
        );
    }
}

fn call(id: u64, tenant: &str, request_id: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "memory.document_recall",
            "arguments": arguments,
            "_meta": { "ccos": {
                "tenant_id": tenant,
                "actor_id": "alice",
                "agent_id": "agent-1",
                "host": "deepseek-harness",
                "dsh_profile": "test",
                "dsh_session_id": "session-1",
                "request_id": request_id,
                "trace_id": "0123456789abcdef0123456789abcdef",
                "model": "deepseek-harness",
                "turn_id": "turn-1",
                "step_id": format!("step-{id}"),
                "execution_attempt_id": format!("attempt-{id}")
            }}
        }
    })
}

fn query() -> Value {
    json!({ "query": "quarterly revenue report", "k": 8 })
}

fn config() -> RecoveryConfig {
    RecoveryConfig {
        dimension: 2,
        simhash_bits: 64,
        per_tenant_capacity: 8,
        seed: 42,
    }
}

fn token() -> (String, [u8; 32]) {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = IdentityClaims {
        version: IDENTITY_TOKEN_VERSION,
        jti: "docrecall-e2e".into(),
        org: "memorithm".into(),
        actor: "alice".into(),
        audience: "docrecall-test".into(),
        issued_at: now,
        expires_at: now + 600,
        not_before: None,
    };
    (
        issue_identity_token(&[9u8; 32], "test-key", &claims).unwrap(),
        signing.verifying_key().to_bytes(),
    )
}

/// Only the verified, active, loadout-bound asset may surface; nothing else leaks.
fn assert_recall(response: &Value) {
    assert!(response.get("error").is_none(), "{response}");
    let structured = &response["result"]["structuredContent"];
    assert_eq!(structured["tool"], "memory.document_recall");
    assert_eq!(structured["trust_policy"], "verified_only");
    assert_eq!(structured["ranking"], "lexical_bm25");
    assert_eq!(structured["tenant"], "acme");
    assert_eq!(structured["generation"], 0);
    let items = structured["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{structured}");
    assert_eq!(items[0]["asset_id"], "active");
    assert_eq!(items[0]["space"], "tenant");
    assert_eq!(items[0]["text"], text("active"));
    let raw = response.to_string();
    for hidden in ["quarantined", "invalidated", "offloadout"] {
        assert!(!raw.contains(&text(hidden)), "leaked {hidden}: {raw}");
    }
}

#[test]
fn rebuild_from_governed_assets_then_recall_is_admitted_and_tenant_scoped() {
    let root = Directory::new();
    let provider = root.0.join("provider");
    let store =
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap();
    let mut memory = lexical_only_memory();
    let report = store
        .recovered()
        .rebuild_document_index(&mut memory)
        .unwrap();
    // active + quarantined are indexed (trust is enforced at admission, not at indexing);
    // the invalidated asset and the asset outside the loadout never enter the index.
    assert_eq!(report.indexed, 2);
    assert_eq!(report.skipped_inactive, 1);
    assert_eq!(report.skipped_out_of_loadout, 1);
    let acme = TenantId::validated("acme").unwrap();
    let budget = MemoryContextBudget::new(8, 4096).unwrap();
    let assembly = recall_governed_documents(
        &mut memory,
        &acme,
        store.governance(),
        GovernedRecallTrustPolicy::VerifiedOnly,
        "quarterly revenue report",
        8,
        budget,
    )
    .unwrap();
    let ids: Vec<_> = assembly
        .chunks()
        .iter()
        .map(|c| c.asset_id.as_str().to_string())
        .collect();
    assert_eq!(ids, ["active"]);
    let globex = TenantId::validated("globex").unwrap();
    assert!(matches!(
        recall_governed_documents(
            &mut memory,
            &globex,
            store.governance(),
            GovernedRecallTrustPolicy::VerifiedOnly,
            "quarterly revenue report",
            8,
            budget,
        ),
        Err(DocumentRecallError::RecallAdmission(_))
    ));
}

#[test]
fn real_stdio_serves_document_recall_journaled_and_rebuilt_after_restart() {
    let root = Directory::new();
    let provider = root.0.join("provider");
    let state = root.0.join("server");
    drop(
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap(),
    );
    let (token, public) = token();

    let mut first = ServerProcess::spawn(&state, &provider, &token, &public);
    let listed = first.request(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}));
    assert!(listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == "memory.document_recall"));
    assert_recall(&first.request(call(2, "acme", "doc-1", query())));

    // Durable effect witness + execution journal, same model as memory.context.
    let effect: Value = serde_json::from_slice(
        &std::fs::read(state.join(".enterprise").join("effect.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(effect["tool"], "memory.document_recall");
    assert_eq!(effect["request_id"], "doc-1");
    let mut journaled = false;
    for entry in walk(&state.join(".execution")) {
        let bytes = std::fs::read(entry).unwrap();
        if String::from_utf8_lossy(&bytes).contains("memory.document_recall") {
            journaled = true;
        }
    }
    assert!(journaled, "execution journal has no document_recall event");

    // Client cannot widen scope: unknown arguments (tenant/space) are rejected.
    let widened = first.request(call(
        3,
        "acme",
        "doc-2",
        json!({"query":"quarterly","space":"project:p1"}),
    ));
    assert_eq!(widened["error"]["code"], -32602, "{widened}");
    // Cross-tenant claims are refused before any memory access.
    let foreign = first.request(call(4, "globex", "doc-3", query()));
    assert_eq!(foreign["error"]["code"], -32001, "{foreign}");
    // Replay of the same request id is suppressed, not re-executed.
    let replay = first.request(call(5, "acme", "doc-1", query()));
    assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
    first.stop();

    // A fresh OS process rebuilds the index from the governed assets at boot.
    let mut second = ServerProcess::spawn(&state, &provider, &token, &public);
    assert_recall(&second.request(call(6, "acme", "doc-4", query())));
    second.stop();
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

// ── Encoder injection (dense / fused) ──────────────────────────────────────────────────────

/// Test-only "semantic" encoder: maps synonyms to the same axis so dense recall can match a
/// query with no lexical overlap. Not a model, not a quality claim.
struct ConceptEncoder;
impl ccos_core::retrieval::Encoder for ConceptEncoder {
    fn embedding_dim(&self) -> usize {
        3
    }
    fn encode(&mut self, text: &str) -> Vec<f32> {
        let mut v = vec![0.0f32; 3];
        for w in text.to_lowercase().split_whitespace() {
            match w {
                "revenue" | "earnings" | "income" => v[0] += 1.0,
                "report" | "filing" => v[1] += 1.0,
                _ => v[2] += 0.1,
            }
        }
        v
    }
}

fn ranker(mode: DocumentRankingMode) -> DocumentRanker {
    DocumentRanker::with_encoder(mode, Box::new(ConceptEncoder), "concept-test").unwrap()
}

fn recalled(
    memory: &mut ccos_enterprise_mcp::ServedDocumentMemory,
    store: &ProviderGenerationStore,
    tenant: &str,
    q: &str,
) -> Result<Vec<String>, DocumentRecallError> {
    memory
        .recall(
            &TenantId::validated(tenant).unwrap(),
            store.governance(),
            GovernedRecallTrustPolicy::VerifiedOnly,
            q,
            8,
            MemoryContextBudget::new(8, 4096).unwrap(),
        )
        .map(|a| {
            a.chunks()
                .iter()
                .map(|c| c.asset_id.as_str().to_string())
                .collect()
        })
}

fn rebuilt(store: &ProviderGenerationStore, ranker: &DocumentRanker) -> ServedDocumentMemory {
    let mut memory = ranker.empty_memory();
    let report = match memory.index_mut() {
        ServedIndexMut::Lexical(m) => store.recovered().rebuild_document_index(m),
        ServedIndexMut::Encoded(m) => store.recovered().rebuild_document_index(m),
    }
    .unwrap();
    assert_eq!(report.indexed, 2);
    assert_eq!(report.skipped_inactive, 1);
    assert_eq!(report.skipped_out_of_loadout, 1);
    memory
}

#[test]
fn default_ranker_is_lexical_and_matches_shipped_behaviour() {
    let root = Directory::new();
    let store = ProviderGenerationStore::initialize(
        root.0.join("provider"),
        authority(),
        config(),
        &records(),
    )
    .unwrap();
    let mut served = rebuilt(&store, &DocumentRanker::default());
    let mut shipped = lexical_only_memory();
    store
        .recovered()
        .rebuild_document_index(&mut shipped)
        .unwrap();
    let budget = MemoryContextBudget::new(8, 4096).unwrap();
    let acme = TenantId::validated("acme").unwrap();
    for q in ["quarterly revenue report", "earnings filing", "active"] {
        let a = served
            .recall(
                &acme,
                store.governance(),
                GovernedRecallTrustPolicy::VerifiedOnly,
                q,
                8,
                budget,
            )
            .unwrap();
        let b = recall_governed_documents(
            &mut shipped,
            &acme,
            store.governance(),
            GovernedRecallTrustPolicy::VerifiedOnly,
            q,
            8,
            budget,
        )
        .unwrap();
        let ids = |x: &ccos_enterprise_memory::GovernedMemoryContextAssembly| {
            x.chunks()
                .iter()
                .map(|c| (c.asset_id.as_str().to_string(), c.similarity))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&a), ids(&b), "{q}");
    }
    // No lexical overlap => nothing under BM25.
    assert_eq!(
        recalled(&mut served, &store, "acme", "earnings filing").unwrap(),
        Vec::<String>::new()
    );
    let mut r = json!({"structuredContent": {}});
    served.annotate(&mut r);
    assert_eq!(r["structuredContent"], json!({"ranking": "lexical_bm25"}));
}

#[test]
fn injected_encoder_serves_dense_and_fused_through_governed_admission() {
    let root = Directory::new();
    let store = ProviderGenerationStore::initialize(
        root.0.join("provider"),
        authority(),
        config(),
        &records(),
    )
    .unwrap();
    for mode in [
        DocumentRankingMode::Dense,
        DocumentRankingMode::Fused {
            alpha: 0.5,
            pool: 100,
        },
    ] {
        let mut memory = rebuilt(&store, &ranker(mode));
        // Synonym query with zero lexical overlap reaches the asset through the encoder, and
        // the quarantined asset (indexed, same vector) is still dropped by admit_governed_recall.
        assert_eq!(
            recalled(&mut memory, &store, "acme", "earnings filing").unwrap(),
            ["active"],
            "{mode:?}"
        );
        // Tenant isolation: another tenant never reaches the index.
        assert!(matches!(
            recalled(&mut memory, &store, "globex", "earnings filing"),
            Err(DocumentRecallError::RecallAdmission(_))
        ));
        let mut r = json!({"structuredContent": {}});
        memory.annotate(&mut r);
        assert_eq!(r["structuredContent"]["ranking"], mode.label());
        assert_eq!(r["structuredContent"]["ranking_encoder"], "concept-test");
        match mode {
            DocumentRankingMode::Fused { .. } => {
                assert_eq!(r["structuredContent"]["ranking_alpha"], 0.5);
                assert_eq!(r["structuredContent"]["ranking_pool"], 100);
            }
            _ => assert!(r["structuredContent"].get("ranking_alpha").is_none()),
        }
    }
}

#[test]
fn stdio_boot_refuses_dense_or_fused_without_an_encoder() {
    let root = Directory::new();
    let provider = root.0.join("provider");
    drop(
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap(),
    );
    let (token, public) = token();
    for extra in [
        &[("CCOS_ENTERPRISE_DOCUMENT_RANKING", "fused")][..],
        &[("CCOS_ENTERPRISE_DOCUMENT_RANKING", "dense")][..],
        &[("CCOS_ENTERPRISE_DOCUMENT_RANKING", "bm25")][..],
        &[("CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR", "/nonexistent")][..],
        &[
            ("CCOS_ENTERPRISE_DOCUMENT_RANKING", "fused"),
            (
                "CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR",
                "/nonexistent/minilm",
            ),
        ][..],
    ] {
        let output =
            ServerProcess::command(&root.0.join("server"), &provider, &token, &public, extra)
                .stdin(Stdio::null())
                .output()
                .unwrap();
        assert!(!output.status.success(), "{extra:?} booted");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("DOCUMENT") || stderr.contains("encoder") || stderr.contains("ranking"),
            "{extra:?}: {stderr}"
        );
    }
}

/// Optional, not run in CI: real pinned all-MiniLM-L6-v2 on CPU through the stdio server.
/// `CCOS_TEST_MINILM_DIR=/path/to/all-MiniLM-L6-v2 cargo test -p ccos-enterprise-mcp -- --ignored`
#[test]
#[ignore = "needs a local MiniLM directory (CCOS_TEST_MINILM_DIR)"]
fn real_stdio_serves_fused_minilm_when_configured() {
    let dir = std::env::var("CCOS_TEST_MINILM_DIR").expect("CCOS_TEST_MINILM_DIR");
    let root = Directory::new();
    let provider = root.0.join("provider");
    let state = root.0.join("server");
    drop(
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap(),
    );
    let (token, public) = token();
    let mut server = ServerProcess::spawn_with_env(
        &state,
        &provider,
        &token,
        &public,
        None,
        &[
            ("CCOS_ENTERPRISE_DOCUMENT_RANKING", "fused"),
            ("CCOS_ENTERPRISE_DOCUMENT_ENCODER_DIR", &dir),
            ("CCOS_ENTERPRISE_DOCUMENT_ENCODER_LABEL", "all-MiniLM-L6-v2"),
        ],
    );
    let response = server.request(call(1, "acme", "doc-m1", query()));
    let structured = &response["result"]["structuredContent"];
    assert_eq!(structured["ranking"], "fused", "{response}");
    assert_eq!(structured["ranking_alpha"], 0.5);
    assert_eq!(structured["ranking_encoder"], "all-MiniLM-L6-v2");
    let items = structured["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["asset_id"], "active");
    server.stop();
}

#[test]
fn lexical_generation_append_reuses_exact_prefix_but_invalidation_forces_rebuild() {
    let root = Directory::new();
    let mut population = records();
    let store = ProviderGenerationStore::initialize(
        root.0.join("provider"),
        authority(),
        config(),
        &population,
    )
    .unwrap();
    let mut index = lexical_only_memory();
    store
        .recovered()
        .rebuild_document_index(&mut index)
        .unwrap();
    let acme = TenantId::validated("acme").unwrap();
    let budget = MemoryContextBudget::new(8, 4096).unwrap();
    // Warm the actual lexical index before the generation transition.
    let _ = recall_governed_documents(
        &mut index,
        &acme,
        store.governance(),
        GovernedRecallTrustPolicy::VerifiedOnly,
        "quarterly",
        8,
        budget,
    )
    .unwrap();

    let mut next = authority();
    let appended = id("append");
    next.graph
        .register(
            MemoryAssetDescriptor::new(
                appended.clone(),
                MemorySpace::Tenant,
                MemoryStratum::Evidence,
                MemoryLineage::root([MemoryEvidenceRef::new("audit:append").unwrap()]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    next.trust.insert(
        appended.clone(),
        MemoryTrustMetadata::new(
            MemoryValidationState::Verified,
            1,
            1,
            0,
            ["proof:append".to_string()],
        )
        .unwrap(),
    );
    population.push(RecoveryRecord {
        asset_id: appended,
        embedding: vec![1.0, 0.0],
        payload: text("append").into_bytes(),
        forgotten: false,
    });
    let store = store.advance(next.clone(), config(), &population).unwrap();
    assert!(store
        .recovered()
        .try_extend_document_index(&mut index)
        .unwrap());
    let mut fresh = lexical_only_memory();
    store
        .recovered()
        .rebuild_document_index(&mut fresh)
        .unwrap();
    for q in ["quarterly revenue report", "active", "append", "unmatched"] {
        let a = recall_governed_documents(
            &mut index,
            &acme,
            store.governance(),
            GovernedRecallTrustPolicy::VerifiedOnly,
            q,
            8,
            budget,
        )
        .unwrap();
        let b = recall_governed_documents(
            &mut fresh,
            &acme,
            store.governance(),
            GovernedRecallTrustPolicy::VerifiedOnly,
            q,
            8,
            budget,
        )
        .unwrap();
        assert_eq!(
            ccos_enterprise_mcp::document_recall_result(&a),
            ccos_enterprise_mcp::document_recall_result(&b)
        );
    }
    next.graph.invalidate(&id("active")).unwrap();
    let store = store.advance(next, config(), &population).unwrap();
    // A formerly indexed row is no longer admitted. The optimized path refuses,
    // leaving a fresh generation rebuild as the only usable index.
    assert!(!store
        .recovered()
        .try_extend_document_index(&mut index)
        .unwrap());
    let mut fresh = lexical_only_memory();
    store
        .recovered()
        .rebuild_document_index(&mut fresh)
        .unwrap();
    let a = recall_governed_documents(
        &mut fresh,
        &acme,
        store.governance(),
        GovernedRecallTrustPolicy::VerifiedOnly,
        "quarterly",
        8,
        budget,
    )
    .unwrap();
    assert!(a.chunks().iter().all(|c| c.asset_id != id("active")));
}

#[test]
fn served_lexical_index_extends_once_after_accepted_write_and_restarts_exactly() {
    use std::io::Read;
    let root = Directory::new();
    let provider = root.0.join("provider");
    let state = root.0.join("server");
    drop(
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap(),
    );
    let (token, public) = token();
    let mut server = ServerProcess::spawn(&state, &provider, &token, &public);
    assert_recall(&server.request(call(1, "acme", "warm-old", query())));

    let mut write = call(
        2,
        "acme",
        "append-new",
        json!({
            "asset_id":"new-unverified",
            "evidence_ref":"audit:new-unverified",
            "embedding":[1.0,0.0],
            "payload_bytes":"quarterly revenue report new-unverified".as_bytes()
        }),
    );
    write["params"]["name"] = json!("memory.evidence.write");
    let accepted = server.request(write);
    assert_eq!(
        accepted["result"]["structuredContent"]["generation"], 1,
        "{accepted}"
    );

    let first = server.request(call(3, "acme", "read-new", query()));
    let structured = &first["result"]["structuredContent"];
    assert_eq!(structured["generation"], 1, "{first}");
    assert_eq!(structured["trust_policy"], "verified_only");
    let items = structured["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["asset_id"], "active");
    assert!(!first.to_string().contains("new-unverified"));
    let warm = server.request(call(4, "acme", "warm-new", query()));
    assert_eq!(warm["result"]["structuredContent"], *structured);
    // Inspect only this child process's stderr, after stopping it. Bounded
    // calls generate a handful of lines, no background reader or live service.
    server.child.kill().unwrap();
    let _ = server.child.wait().unwrap();
    let mut trace = String::new();
    server
        .child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut trace)
        .unwrap();
    assert_eq!(
        trace
            .matches("governed document index rebuilt (generation 0,")
            .count(),
        1,
        "{trace}"
    );
    assert_eq!(
        trace
            .matches("governed lexical document index extended (generation 1)")
            .count(),
        1,
        "{trace}"
    );
    assert!(
        !trace.contains("governed document index rebuilt (generation 1,"),
        "{trace}"
    );

    let mut restarted = ServerProcess::spawn(&state, &provider, &token, &public);
    let read = restarted.request(call(5, "acme", "after-restart-new", query()));
    assert_eq!(read["result"]["structuredContent"], *structured);
    restarted.stop();
}

#[test]
fn actual_served_result_json_limit_counts_complete_result_without_truncating() {
    let root = Directory::new();
    let provider = root.0.join("provider");
    let store =
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap();
    drop(store);
    let state = root.0.join("server");
    let (token, public) = token();
    let mut server = ServerProcess::spawn(&state, &provider, &token, &public);
    let baseline = server.request(call(1, "acme", "json-budget-base", query()));
    assert_recall(&baseline);
    let bytes = serde_json::to_vec(&baseline["result"]).unwrap().len();
    let mut same = query();
    same["result_max_json_bytes"] = json!(bytes);
    let exact = server.request(call(2, "acme", "json-budget-exact", same));
    assert_recall(&exact);
    assert_eq!(exact["result"], baseline["result"]);
    let mut small = query();
    small["result_max_json_bytes"] = json!(bytes - 1);
    let denied = server.request(call(3, "acme", "json-budget-small", small));
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert!(denied["result"].get("structuredContent").is_none());
    assert!(!denied.to_string().contains(&text("active")));
    let next = server.request(call(4, "acme", "json-budget-next", query()));
    assert_recall(&next);
    assert_eq!(next["result"], baseline["result"]);
    server.stop();
}

#[test]
fn operator_provisioned_cost_bounded_route_is_opt_in_and_preserves_verified_output() {
    const TOOL: &str = "memory.document_recall_cost_bounded";
    let root = Directory::new();
    let provider = root.0.join("provider");
    let store =
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap();
    drop(store);
    let (token, public) = token();
    let disabled_state = root.0.join("disabled");
    let mut disabled = ServerProcess::spawn(&disabled_state, &provider, &token, &public);
    let mut special = call(
        1,
        "acme",
        "cost-off",
        json!({"query":"quarterly revenue report","k":8,"result_max_json_bytes":10000}),
    );
    special["params"]["name"] = json!(TOOL);
    let denied = disabled.request(special);
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    disabled.stop();

    let state = root.0.join("enabled");
    let env = [("CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED", "1")];
    let mut server = ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env);
    let listed =
        server.request(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}));
    assert!(listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == TOOL));
    let baseline = server.request(call(2, "acme", "cost-base", query()));
    assert_recall(&baseline);
    let mut special = call(
        3,
        "acme",
        "cost-on",
        json!({"query":"quarterly revenue report","k":8,"result_max_json_bytes":10000}),
    );
    special["params"]["name"] = json!(TOOL);
    let result = server.request(special);
    assert!(result.get("error").is_none(), "{result}");
    assert_eq!(result["result"]["structuredContent"]["tool"], TOOL);
    assert_eq!(
        result["result"]["structuredContent"]["qpage_variant"],
        "cost_bounded"
    );
    assert_eq!(
        result["result"]["structuredContent"]["items"],
        baseline["result"]["structuredContent"]["items"]
    );
    assert_eq!(
        result["result"]["structuredContent"]["generation"],
        baseline["result"]["structuredContent"]["generation"]
    );
    assert_eq!(
        result["result"]["structuredContent"]["qpage_deferred_items"],
        0
    );
    // Bind model-local IDs to independently pinned authority and text bytes.
    // The test drives the real stdio result into the A8-compatible rank
    // consumer; it does not execute the SML reader or claim answer parity.
    use ccos_enterprise_mcp::sml_a8_result::{LocalDocument, ResultBinding, Route};
    use sha2::{Digest, Sha256};
    let projection: [u8; 32] = Sha256::digest(
        ccos_enterprise_memory::encode_governed_memory_projection(&authority()).unwrap(),
    )
    .into();
    let mapping = vec![LocalDocument {
        asset_id: "active".into(),
        local_id: 7,
        text_sha256: Sha256::digest(text("active").as_bytes()).into(),
    }];
    let ordinary = ResultBinding::new(
        "acme".into(),
        projection,
        0,
        Route::Ordinary,
        10000,
        mapping.clone(),
    )
    .unwrap();
    let bounded = ResultBinding::new(
        "acme".into(),
        projection,
        0,
        Route::CostBounded,
        10000,
        mapping,
    )
    .unwrap();
    let a = ordinary
        .a8_lines(&serde_json::to_vec(&baseline["result"]).unwrap())
        .unwrap();
    let b = bounded
        .a8_lines(&serde_json::to_vec(&result["result"]).unwrap())
        .unwrap();
    assert_eq!(a, b);
    let score = baseline["result"]["structuredContent"]["items"][0]["score"]
        .as_f64()
        .unwrap();
    assert_eq!(b, format!("7 {score}\n.\n"));

    let mut too_small = call(
        4,
        "acme",
        "cost-small",
        json!({"query":"quarterly revenue report","k":8,"result_max_json_bytes":1}),
    );
    too_small["params"]["name"] = json!(TOOL);
    let denied = server.request(too_small);
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert!(!denied.to_string().contains(&text("active")));
    server.stop();
    let mut restarted =
        ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env);
    let mut again = call(
        5,
        "acme",
        "cost-restart",
        json!({"query":"quarterly revenue report","k":8,"result_max_json_bytes":10000}),
    );
    again["params"]["name"] = json!(TOOL);
    let restored = restarted.request(again);
    assert_eq!(restored["result"], result["result"]);
    restarted.stop();
}

/// Measures the real served CCOS route on a bounded synthetic population.
/// No generator, tokenizer, physical SSD, or real retrieval superiority claim.
#[test]
fn e4_paired_qpage_stdio_population_and_restart() {
    use std::time::Instant;
    const COUNT: usize = 1024;
    const CAP: usize = 8192;
    const TOOL: &str = "memory.document_recall_cost_bounded";
    let root = Directory::new();
    let provider = root.0.join("provider");
    let state = root.0.join("server");
    let mut graph = MemoryLineageGraph::new();
    let mut trust = BTreeMap::new();
    let mut population = Vec::new();
    for i in 0..COUNT {
        let asset = id(&format!("asset-{i:04}"));
        graph
            .register(
                MemoryAssetDescriptor::new(
                    asset.clone(),
                    MemorySpace::Tenant,
                    MemoryStratum::Evidence,
                    MemoryLineage::root([MemoryEvidenceRef::new(format!(
                        "audit:synthetic-{i:04}"
                    ))
                    .unwrap()])
                    .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let verified = i % 8 != 0;
        let validation = if verified {
            MemoryValidationState::Verified
        } else {
            MemoryValidationState::Quarantined
        };
        trust.insert(
            asset.clone(),
            MemoryTrustMetadata::new(
                validation,
                1,
                1,
                u32::from(!verified),
                [format!("proof:synthetic-{i:04}")],
            )
            .unwrap(),
        );
        let group = i / 128;
        let payload = format!(
            "sector{group:02} fictional maintenance observation {i:04}: {}",
            "diagnostic observation / mesure contrôlée \"A\". ".repeat(4 + i % 17)
        );
        population.push(RecoveryRecord {
            asset_id: asset,
            embedding: vec![1.0, 0.0],
            payload: payload.into_bytes(),
            forgotten: false,
        });
    }
    let authority = GovernedMemoryProjection::new(
        TenantId::validated("acme").unwrap(),
        graph,
        trust,
        MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
            MemorySpace::Tenant,
            100,
            MemoryUsageMode::Bootstrap,
        )
        .unwrap()])
        .unwrap(),
    )
    .unwrap();
    let started = Instant::now();
    drop(
        ProviderGenerationStore::initialize(
            &provider,
            authority,
            RecoveryConfig {
                dimension: 2,
                simhash_bits: 64,
                per_tenant_capacity: COUNT,
                seed: 42,
            },
            &population,
        )
        .unwrap(),
    );
    let provision_ns = started.elapsed().as_nanos() as u64;
    let (token, public) = token();
    let env = [("CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED", "1")];
    let mut prior = BTreeMap::new();
    let mut ordinary_ns = Vec::new();
    let mut bounded_ns = Vec::new();
    let mut boot_ns = Vec::new();
    let mut returned = 0usize;
    let mut deferred = 0usize;
    let mut original_bytes = 0usize;
    let mut packed_bytes = 0usize;
    let mut rid = 0u64;
    for restart in 0..3 {
        let boot = Instant::now();
        let mut server =
            ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env);
        let listed =
            server.request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
        assert!(listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == TOOL));
        boot_ns.push(boot.elapsed().as_nanos() as u64);
        for group in 0..8 {
            let args = json!({"query":format!("sector{group:02}"),"k":64,"context_max_items":64,"context_max_payload_bytes":262144});
            // Alternate order between arms to avoid always giving one the warmed index.
            let mut pair = BTreeMap::new();
            for cost in if (restart + group) % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                rid += 1;
                let mut request = call(rid, "acme", &format!("e4-{rid}"), args.clone());
                if cost {
                    request["params"]["name"] = json!(TOOL);
                    request["params"]["arguments"]["result_max_json_bytes"] = json!(CAP);
                }
                let tick = Instant::now();
                let response = server.request(request);
                let elapsed = tick.elapsed().as_nanos() as u64;
                assert_eq!(response["id"], rid);
                assert!(response.get("error").is_none());
                assert_ne!(response["result"]["isError"], true);
                if cost {
                    bounded_ns.push(elapsed);
                } else {
                    ordinary_ns.push(elapsed);
                }
                pair.insert(cost, response["result"].clone());
            }
            let ordinary = &pair[&false];
            let bounded = &pair[&true];
            let all = ordinary["structuredContent"]["items"].as_array().unwrap();
            let some = bounded["structuredContent"]["items"].as_array().unwrap();
            assert!(all.len() > some.len() && !some.is_empty());
            let raw = serde_json::to_vec(bounded).unwrap();
            assert!(raw.len() <= CAP);
            assert_eq!(
                bounded["structuredContent"]["qpage_result_json_bytes"],
                raw.len()
            );
            assert_eq!(
                bounded["structuredContent"]["qpage_deferred_items"],
                all.len() - some.len()
            );
            assert_eq!(
                ordinary["structuredContent"]["projection_sha256"],
                bounded["structuredContent"]["projection_sha256"]
            );
            let mut cursor = 0;
            for item in some {
                let offset = all[cursor..]
                    .iter()
                    .position(|original| original == item)
                    .expect("bounded result must be exact subsequence");
                cursor += offset + 1;
            }
            for item in all {
                let idx: usize = item["asset_id"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("asset-")
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!(idx / 128, group);
                assert_ne!(idx % 8, 0, "quarantined result escaped");
            }
            returned += some.len();
            deferred += all.len() - some.len();
            original_bytes += serde_json::to_vec(ordinary).unwrap().len();
            packed_bytes += raw.len();
            if restart == 0 {
                prior.insert(group, pair);
            } else {
                assert_eq!(prior[&group], pair);
            }
        }
        server.stop();
    }
    ordinary_ns.sort_unstable();
    bounded_ns.sort_unstable();
    let p95 = |xs: &[u64]| xs[(xs.len() * 95).div_ceil(100) - 1];
    println!(
        "\nE4_QPAGE_STDIO_SYNTHETIC {}",
        json!({
            "population": COUNT, "paired_queries": ordinary_ns.len(), "restarts": 3,
            "provision_ns": provision_ns, "spawn_to_tool_list_ns": boot_ns,
            "ordinary_latency_ns_sorted": ordinary_ns, "bounded_latency_ns_sorted": bounded_ns,
            "ordinary_p95_ns": p95(&ordinary_ns), "bounded_p95_ns": p95(&bounded_ns),
            "ordinary_result_json_bytes_total": original_bytes, "bounded_result_json_bytes_total": packed_bytes,
            "retained_items": returned, "deferred_items": deferred, "result_json_cap": CAP,
            "scope": "synthetic_real_served_route_not_rag_or_model_quality"
        })
    );
}

#[test]
fn governed_connection_routes_are_opt_in_and_keep_exact_generation_and_source_authority() {
    use ccos_enterprise_mcp::governed_advanced_qpages::{
        CAUSAL_TOOL, HIERARCHICAL_TOOL, TEMPORAL_TOOL,
    };
    use ccos_enterprise_mcp::governed_connections::{
        source_proof_pin, ACTIVE_CONNECTIONS_TOOL, DORMANT_CONNECTIONS_TOOL,
        HISTORICAL_CONNECTIONS_TOOL,
    };
    use ccos_enterprise_qpages::connections::{
        Key, Relation, Scope, Snapshot, Tier, Transition, Version,
    };
    use ccos_enterprise_runtime::Deployment;
    use sha2::{Digest, Sha256};
    let root = Directory::new();
    let provider = root.0.join("provider");
    let mut projection = authority();
    projection.loadout = MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
        MemorySpace::Tenant,
        100,
        MemoryUsageMode::BootstrapAndOnDemand,
    )
    .unwrap()])
    .unwrap();
    let store =
        ProviderGenerationStore::initialize(&provider, projection.clone(), config(), &records())
            .unwrap();
    let checkpoint = [7u8; 32];
    let scope = Scope {
        tenant: Deployment::connection_tenant_digest(store.tenant()),
        checkpoint,
        projection: Sha256::digest(
            ccos_enterprise_memory::encode_governed_memory_projection(store.governance()).unwrap(),
        )
        .into(),
        provider_image: store.recovered().digest(),
        provider_generation: store.generation(),
        expert_count: 25_000,
    };
    let sha = |name: &str| -> [u8; 32] { Sha256::digest(text(name).as_bytes()).into() };
    let source = |name: &str, family: u8| json!({"asset_id":name,"payload_sha256":sha(name),"family":vec![family;32]});
    let link = |id: u64, to: u32, tier: Tier, name: &str, family: u8| Version {
        key: Key {
            id,
            from: 1,
            to,
            relation: Relation::Cooperates,
        },
        revision: 1,
        recorded_at: 10,
        valid_from: 1,
        valid_until: Some(100),
        tier,
        proof: source_proof_pin(name, sha(name), [family; 32]),
        body_sha256: Sha256::digest([20u8; 128]).into(),
        body_bytes: 128,
        priority: 5,
        approval: [90; 32],
        transition: Transition::Initial,
    };
    let mut snapshot = Snapshot {
        schema_version: 1,
        scope,
        epoch: 4,
        versions: vec![
            link(1, 2, Tier::Active, "active", 31),
            link(2, 3, Tier::Secondary, "active", 31),
            link(3, 4, Tier::Tertiary, "quarantined", 32),
            link(4, 5, Tier::Quaternary, "offloadout", 33),
        ],
    };
    let active_proof = source_proof_pin("active", sha("active"), [31; 32]);
    let excluded_proof = source_proof_pin("quarantined", sha("quarantined"), [32; 32]);
    let offloadout_proof = source_proof_pin("offloadout", sha("offloadout"), [33; 32]);
    let temporal = |id, recorded_from, recorded_until: Option<i64>, proof| json!({"id":id,"claim":1,"valid_from":0,"valid_until":null,"recorded_from":recorded_from,"recorded_until":recorded_until,"proof":proof});
    let edge = |id, source, target, relation, proof| json!({"id":id,"source":source,"target":target,"relation":relation,"cost":1,"proof":proof});
    let advanced = json!({"temporal":[temporal(101,0,Some(20),active_proof),temporal(102,20,None,active_proof),temporal(103,20,None,active_proof),temporal(104,0,None,excluded_proof)],"events":[{"id":1,"time":1},{"id":2,"time":2},{"id":3,"time":3}],"edges":[edge(201,1,2,"observed_support",active_proof),edge(202,2,3,"observed_support",active_proof),edge(203,1,3,"observed_objection",active_proof),edge(204,1,3,"hypothetical",active_proof),edge(205,1,3,"observed_support",excluded_proof)],"hierarchy":[{"id":301,"group":1,"proof":active_proof},{"id":302,"group":1,"proof":excluded_proof},{"id":303,"group":1,"proof":offloadout_proof}]});
    let bytes=serde_json::to_vec(&json!({"schema_version":1,"snapshot":snapshot,"sources":[source("active",31),source("quarantined",32),source("offloadout",33)],"advanced":advanced})).unwrap();
    let catalog_path = root.0.join("connections.json");
    std::fs::write(&catalog_path, &bytes).unwrap();
    let catalog_hash: [u8; 32] = Sha256::digest(&bytes).into();
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let catalog_hash = hex(catalog_hash);
    let checkpoint_hash = hex(checkpoint);
    drop(store);
    let (token, public) = token();
    let arguments = json!({"from":1,"known_at":10,"valid_at":10,"max_candidates":8,"max_returned":8,"max_body_bytes":4096,"result_max_json_bytes":16384});
    let request = |rid: u64, tool: &str| {
        let mut msg = call(
            rid,
            "acme",
            &format!("connections-{rid}"),
            arguments.clone(),
        );
        msg["params"]["name"] = json!(tool);
        msg
    };
    let state_off = root.0.join("off");
    let mut off = ServerProcess::spawn(&state_off, &provider, &token, &public);
    let listed = off.request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
    assert!(!listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == ACTIVE_CONNECTIONS_TOOL));
    assert_eq!(
        off.request(request(1, ACTIVE_CONNECTIONS_TOOL))["result"]["isError"],
        true
    );
    off.stop();
    let state = root.0.join("enabled");
    let env = [
        (
            "CCOS_ENTERPRISE_CONNECTION_CATALOG",
            catalog_path.to_str().unwrap(),
        ),
        (
            "CCOS_ENTERPRISE_CONNECTION_CATALOG_SHA256",
            catalog_hash.as_str(),
        ),
        (
            "CCOS_ENTERPRISE_CONNECTION_CHECKPOINT_SHA256",
            checkpoint_hash.as_str(),
        ),
        ("CCOS_ENTERPRISE_CONNECTION_EXPERT_COUNT", "25000"),
        ("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE", "development"),
    ];
    let mut server = ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env);
    let listed =
        server.request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
    for tool in [
        ACTIVE_CONNECTIONS_TOOL,
        DORMANT_CONNECTIONS_TOOL,
        HISTORICAL_CONNECTIONS_TOOL,
        TEMPORAL_TOOL,
        CAUSAL_TOOL,
        HIERARCHICAL_TOOL,
    ] {
        assert!(listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == tool));
    }
    let ordinary = server.request(request(2, ACTIVE_CONNECTIONS_TOOL));
    let dormant = server.request(request(3, DORMANT_CONNECTIONS_TOOL));
    let historical = server.request(request(4, HISTORICAL_CONNECTIONS_TOOL));
    let extract_ids = |v: &Value| -> Vec<u64> {
        assert_ne!(v["result"]["isError"], true, "{v}");
        assert_eq!(v["result"]["structuredContent"]["actual_body_reads"], 0);
        assert_eq!(
            v["result"]["structuredContent"]["publication"],
            "preview_only"
        );
        v["result"]["structuredContent"]["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["key"]["id"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(extract_ids(&ordinary), [1]);
    assert_eq!(extract_ids(&dormant), [2]);
    assert_eq!(extract_ids(&historical), [1, 2]);
    let advanced_request = |rid: u64, tool: &str, args: Value| {
        let mut msg = call(rid, "acme", &format!("qpage-{rid}"), args);
        msg["params"]["name"] = json!(tool);
        msg
    };
    let before = server.request(advanced_request(
        101,
        TEMPORAL_TOOL,
        json!({"valid_at":1,"known_at":19,"max_matches":16,"result_max_json_bytes":16384}),
    ));
    let after = server.request(advanced_request(
        102,
        TEMPORAL_TOOL,
        json!({"valid_at":1,"known_at":20,"max_matches":16,"result_max_json_bytes":16384}),
    ));
    assert_eq!(
        before["result"]["structuredContent"]["plan"]["hits"][0]["id"],
        101
    );
    assert_eq!(
        before["result"]["structuredContent"]["plan"]["hits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        after["result"]["structuredContent"]["plan"]["hits"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        after["result"]["structuredContent"]["plan"]["multiple_records"],
        json!([1])
    );
    let causal=server.request(advanced_request(103,CAUSAL_TOOL,json!({"source":1,"target":3,"max_hops":3,"max_examined_edges":32,"max_states":32,"result_max_json_bytes":16384})));
    assert_eq!(
        causal["result"]["structuredContent"]["plan"]["support"]["edges"][0]["id"],
        201
    );
    assert_eq!(
        causal["result"]["structuredContent"]["plan"]["support"]["edges"][1]["id"],
        202
    );
    assert_eq!(
        causal["result"]["structuredContent"]["plan"]["objection"]["edges"][0]["id"],
        203
    );
    let hierarchical=server.request(advanced_request(104,HIERARCHICAL_TOOL,json!({"query":"quarterly active","k":8,"max_nodes":32,"max_leaves":32,"result_max_json_bytes":16384})));
    assert_eq!(
        hierarchical["result"]["structuredContent"]["plan"]["hits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        hierarchical["result"]["structuredContent"]["plan"]["hits"][0]["id"],
        301
    );
    assert_eq!(
        hierarchical["result"]["structuredContent"]["plan"]["hits"][0]["score"],
        2
    );
    let mut foreign = request(5, ACTIVE_CONNECTIONS_TOOL);
    foreign["params"]["_meta"]["ccos"]["tenant_id"] = json!("globex");
    let denied = server.request(foreign);
    assert!(denied.get("error").is_some() || denied["result"]["isError"] == true);
    let mut small = request(6, DORMANT_CONNECTIONS_TOOL);
    small["params"]["arguments"]["result_max_json_bytes"] = json!(1);
    assert_eq!(server.request(small)["result"]["isError"], true);
    server.stop();
    let mut restart = ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env);
    let repeated = restart.request(request(7, DORMANT_CONNECTIONS_TOOL));
    assert_eq!(dormant["result"], repeated["result"]);
    restart.stop();
    let population = records();
    #[cfg(unix)]
    let mut population = population;
    #[cfg(unix)]
    {
        use ccos_enterprise_mcp::connection_store::Store;
        use ccos_enterprise_qpages::{
            connections::{Authority, Limits, Query, WakeApproval, WakeCommit},
            policy::VariantPolicy,
            AdvancedQPageVariant, QPageRegistry,
        };
        use std::{collections::BTreeSet, os::unix::fs::DirBuilderExt};
        // Explicit privileged fixture. The runtime cannot publish a link or
        // supply its own selector; only the operator owns this directory.
        let journal_path = root.0.join("connection-journal");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&journal_path)
            .unwrap();
        let journal_path = std::fs::canonicalize(journal_path).unwrap();
        let mut registry = QPageRegistry::default();
        let mut policy = VariantPolicy::default();
        for variant in [
            AdvancedQPageVariant::Hierarchical,
            AdvancedQPageVariant::TemporalWindowed,
        ] {
            registry.activate(variant);
            policy.permit(variant);
        }
        let proofs = BTreeSet::from([active_proof]);
        let auth = Authority {
            scope,
            proofs: &proofs,
        };
        let mut journal =
            Store::initialize(&journal_path, &registry, &policy, scope, snapshot.clone()).unwrap();
        let old_head = journal.head().unwrap();
        let body = journal.put_body(&[20u8; 128]).unwrap();
        let query = Query {
            scope,
            from: 1,
            known_at: 10,
            valid_at: 10,
            limits: Limits {
                max_candidates: 8,
                max_returned: 8,
                max_body_bytes: 4096,
            },
        };
        let ticket = journal
            .index()
            .unwrap()
            .stage_wake(&registry, &policy, query, &auth, 2, [91; 32])
            .unwrap();
        let commit = WakeCommit {
            body,
            approval: WakeApproval {
                ticket,
                receipt: [92; 32],
            },
            recorded_at: 11,
            effective_at: 11,
        };
        let head = journal
            .publish_wake(&registry, &policy, &auth, old_head, ticket, commit)
            .unwrap();
        let mut recovered_snapshot = journal.index().unwrap().snapshot();
        drop(journal);
        let head_json = serde_json::to_string(&head).unwrap();
        let old_json = serde_json::to_string(&old_head).unwrap();
        let mut enabled = env.to_vec();
        enabled.extend([
            (
                "CCOS_ENTERPRISE_CONNECTION_JOURNAL_ROOT",
                journal_path.to_str().unwrap(),
            ),
            (
                "CCOS_ENTERPRISE_CONNECTION_JOURNAL_HEAD",
                head_json.as_str(),
            ),
            ("CCOS_ENTERPRISE_SEGMENTED_PROVIDER", "1"),
        ]);
        let mut current_request = request(301, ACTIVE_CONNECTIONS_TOOL);
        current_request["params"]["arguments"]["known_at"] = json!(11);
        current_request["params"]["arguments"]["valid_at"] = json!(11);
        let mut with_journal =
            ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &enabled);
        let resumed = with_journal.request(current_request);
        assert_eq!(extract_ids(&resumed), [1, 2]);
        assert_eq!(resumed["result"]["structuredContent"]["journal_epoch"], 5);
        assert_eq!(
            resumed["result"]["structuredContent"]["journal_tail_sha256"],
            json!(head.tail)
        );
        let old = with_journal.request(request(302, HISTORICAL_CONNECTIONS_TOOL));
        assert_eq!(extract_ids(&old), [1, 2]);
        assert_eq!(
            old["result"]["structuredContent"]["links"][1]["tier"],
            "secondary"
        );
        with_journal.stop();
        let mut stale = enabled.clone();
        stale.last_mut().unwrap().1 = old_json.as_str();
        assert!(
            !ServerProcess::command(&state, &provider, &token, &public, &stale)
                .output()
                .unwrap()
                .status
                .success()
        );
        let mut reopened =
            ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &enabled);
        let mut current_request = request(303, ACTIVE_CONNECTIONS_TOOL);
        current_request["params"]["arguments"]["known_at"] = json!(11);
        current_request["params"]["arguments"]["valid_at"] = json!(11);
        assert_eq!(
            reopened.request(current_request)["result"],
            resumed["result"]
        );
        // A benign provider write invalidates the old pairing immediately,
        // even though the source that justified the relationship still exists.
        let mut write = call(
            304,
            "acme",
            "e6-unrelated",
            json!({
                "asset_id":"e6-unrelated","evidence_ref":"audit:e6-unrelated",
                "embedding":[1.0,0.0],"payload_bytes":b"unrelated auxiliary observation".as_slice()
            }),
        );
        write["params"]["name"] = json!("memory.evidence.write");
        let accepted = reopened.request(write);
        let selector: Value =
            serde_json::from_slice(&std::fs::read(provider.join("provider-current.json")).unwrap())
                .unwrap();
        assert_eq!(selector["version"], 3);
        assert_eq!(
            selector["append_chain"]["segments"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            accepted["result"]["structuredContent"]["generation"], 1,
            "{accepted}"
        );
        let mut after_append = request(305, ACTIVE_CONNECTIONS_TOOL);
        after_append["params"]["arguments"]["known_at"] = json!(11);
        after_append["params"]["arguments"]["valid_at"] = json!(11);
        assert_eq!(reopened.request(after_append)["result"]["isError"], true);
        reopened.stop();
        let mut stale = enabled.clone();
        stale.last_mut().unwrap().1 = old_json.as_str();
        assert!(
            !ServerProcess::command(&state, &provider, &token, &public, &stale)
                .output()
                .unwrap()
                .status
                .success()
        );
        let provider_now =
            ProviderGenerationStore::open(&provider, TenantId::validated("acme").unwrap()).unwrap();
        projection = provider_now.governance().clone();
        population.push(RecoveryRecord {
            asset_id: id("e6-unrelated"),
            embedding: vec![1.0, 0.0],
            payload: b"unrelated auxiliary observation".to_vec(),
            forgotten: false,
        });
        let new_scope = Scope {
            provider_generation: provider_now.generation(),
            provider_image: provider_now.recovered().digest(),
            projection: Sha256::digest(
                ccos_enterprise_memory::encode_governed_memory_projection(
                    provider_now.governance(),
                )
                .unwrap(),
            )
            .into(),
            ..scope
        };
        drop(provider_now);
        recovered_snapshot.scope = new_scope;
        let new_catalog=serde_json::to_vec(&json!({"schema_version":1,"snapshot":recovered_snapshot,"sources":[source("active",31),source("quarantined",32),source("offloadout",33)],"advanced":advanced})).unwrap();
        let new_catalog_path = root.0.join("connections-rebound.json");
        std::fs::write(&new_catalog_path, &new_catalog).unwrap();
        let new_catalog_hash = hex(Sha256::digest(&new_catalog).into());
        let new_journal_path = root.0.join("connection-journal-rebound");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&new_journal_path)
            .unwrap();
        let new_journal_path = std::fs::canonicalize(new_journal_path).unwrap();
        let mut new_journal = Store::initialize(
            &new_journal_path,
            &registry,
            &policy,
            new_scope,
            recovered_snapshot,
        )
        .unwrap();
        let new_head = new_journal.head().unwrap();
        let new_authority = Authority {
            scope: new_scope,
            proofs: &proofs,
        };
        new_journal.put_body(&[20u8; 128]).unwrap();
        assert!(new_journal
            .publish_wake(&registry, &policy, &new_authority, new_head, ticket, commit)
            .is_err());
        let lost_proof = BTreeSet::new();
        assert!(new_journal
            .publish_wake(
                &registry,
                &policy,
                &Authority {
                    scope: new_scope,
                    proofs: &lost_proof
                },
                new_head,
                ticket,
                commit
            )
            .is_err());
        drop(new_journal);
        let new_json = serde_json::to_string(&new_head).unwrap();
        let mut new_env = enabled;
        new_env[0].1 = new_catalog_path.to_str().unwrap();
        new_env[1].1 = new_catalog_hash.as_str();
        new_env[5].1 = new_journal_path.to_str().unwrap();
        new_env[6].1 = new_json.as_str();
        let mut now =
            ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &new_env);
        let mut q = request(306, ACTIVE_CONNECTIONS_TOOL);
        q["params"]["arguments"]["known_at"] = json!(11);
        q["params"]["arguments"]["valid_at"] = json!(11);
        let result = now.request(q);
        assert_eq!(extract_ids(&result), [1, 2]);
        assert_eq!(
            result["result"]["structuredContent"]["provider_generation"],
            1
        );
        assert_eq!(result["result"]["structuredContent"]["journal_epoch"], 5);
        now.stop();
        // Corrupt the current pinned base, not an already-stale provider pair.
        let base = std::fs::read_dir(&new_journal_path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("base-")
            })
            .unwrap();
        std::fs::remove_file(base).unwrap();
        assert!(
            !ServerProcess::command(&state, &provider, &token, &public, &new_env)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    // Advancing the actual provider invalidates the operator-pinned catalog.
    let store =
        ProviderGenerationStore::open(&provider, TenantId::validated("acme").unwrap()).unwrap();
    let mut newer = projection;
    newer.graph.invalidate(&id("active")).unwrap();
    let newer_store = store.advance(newer, config(), &population).unwrap();
    snapshot.scope.provider_generation = newer_store.generation();
    snapshot.scope.provider_image = newer_store.recovered().digest();
    snapshot.scope.projection = Sha256::digest(
        ccos_enterprise_memory::encode_governed_memory_projection(newer_store.governance())
            .unwrap(),
    )
    .into();
    drop(newer_store);
    let failed = ServerProcess::command(&state, &provider, &token, &public, &env)
        .output()
        .unwrap();
    assert!(
        !failed.status.success(),
        "stale connection manifest must refuse startup"
    );
    // Explicit operator re-pinning preserves link identity/history but the
    // currently invalidated evidence cannot appear, even in an as-known read.
    let rebound=serde_json::to_vec(&json!({"schema_version":1,"snapshot":snapshot,"sources":[source("active",31),source("quarantined",32),source("offloadout",33)],"advanced":advanced})).unwrap();
    std::fs::write(&catalog_path, &rebound).unwrap();
    let rebound_hash = hex(Sha256::digest(&rebound).into());
    let mut env_rebound = env;
    env_rebound[1].1 = rebound_hash.as_str();
    let mut current =
        ServerProcess::spawn_with_env(&state, &provider, &token, &public, None, &env_rebound);
    for (rid, tool) in [
        (8, ACTIVE_CONNECTIONS_TOOL),
        (9, DORMANT_CONNECTIONS_TOOL),
        (10, HISTORICAL_CONNECTIONS_TOOL),
    ] {
        assert!(extract_ids(&current.request(request(rid, tool))).is_empty());
    }
    let listed =
        current.request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
    for tool in [TEMPORAL_TOOL, CAUSAL_TOOL, HIERARCHICAL_TOOL] {
        assert!(!listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == tool));
    }
    current.stop();
}

#[test]
fn segmented_provider_append_matches_logical_image_and_existing_purge_compacts_chain() {
    use ccos_enterprise_provider_adapter::recovery::RecoveryImage;
    let root = Directory::new();
    let provider = root.0.join("provider");
    let mut projection = authority();
    let mut population = records();
    let mut store =
        ProviderGenerationStore::initialize(&provider, projection.clone(), config(), &population)
            .unwrap();
    store.enable_segmented_append().unwrap();
    for i in 0..3 {
        let name = format!("segmented-{i}");
        let asset = id(&name);
        projection
            .graph
            .register(
                MemoryAssetDescriptor::new(
                    asset.clone(),
                    MemorySpace::Tenant,
                    MemoryStratum::Evidence,
                    MemoryLineage::root([MemoryEvidenceRef::new(format!("audit:{name}")).unwrap()])
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        projection
            .trust
            .insert(asset.clone(), MemoryTrustMetadata::unverified(1));
        population.push(RecoveryRecord {
            asset_id: asset,
            embedding: vec![1.0, -0.0],
            payload: vec![b'C' + i as u8; 4096],
            forgotten: false,
        });
        let oracle = RecoveryImage::capture(&projection, config(), &population).unwrap();
        store = store
            .advance(projection.clone(), config(), &population)
            .unwrap();
        assert_eq!(store.recovered().digest(), oracle.digest());
        let selector: Value =
            serde_json::from_slice(&std::fs::read(provider.join("provider-current.json")).unwrap())
                .unwrap();
        assert_eq!(selector["version"], 3);
        assert_eq!(
            selector["append_chain"]["segments"]
                .as_array()
                .unwrap()
                .len(),
            i + 1
        );
        let delta = std::fs::read(
            provider
                .join("provider-generations")
                .join(selector["image_file"].as_str().unwrap()),
        )
        .unwrap();
        assert!(delta.len() < oracle.as_bytes().len());
    }
    let final_digest = store.recovered().digest();
    let selector: Value =
        serde_json::from_slice(&std::fs::read(provider.join("provider-current.json")).unwrap())
            .unwrap();
    let delta_path = provider
        .join("provider-generations")
        .join(selector["image_file"].as_str().unwrap());
    drop(store);
    let exact = std::fs::read(&delta_path).unwrap();
    let mut changed = exact.clone();
    changed[0] ^= 1;
    std::fs::write(&delta_path, changed).unwrap();
    let tenant = TenantId::validated("acme").unwrap();
    assert!(ProviderGenerationStore::open(&provider, tenant.clone()).is_err());
    std::fs::write(&delta_path, exact).unwrap();
    let mut store = ProviderGenerationStore::open(&provider, tenant.clone()).unwrap();
    assert_eq!(store.recovered().digest(), final_digest);
    store.enable_segmented_append().unwrap();
    let purge = store.prepare_purge(&tenant, id("segmented-1")).unwrap();
    let (store, receipt) = store.commit_prepared_purge(purge).unwrap();
    assert!(store.matches_purge_receipt(&receipt));
    let selector: Value =
        serde_json::from_slice(&std::fs::read(provider.join("provider-current.json")).unwrap())
            .unwrap();
    assert_eq!(selector["version"], 2);
    assert!(selector.get("append_chain").is_none());
    assert_eq!(
        std::fs::read_dir(provider.join("provider-generations"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_dir(provider.join("governance-generations"))
            .unwrap()
            .count(),
        1
    );
    let digest = store.recovered().digest();
    drop(store);
    let reopened = ProviderGenerationStore::open(&provider, tenant).unwrap();
    assert_eq!(reopened.recovered().digest(), digest);
}

#[test]
fn a8_worker_fixed_roster_reaches_actual_governed_read_and_matches_off_on() {
    use sha2::{Digest, Sha256};
    let root = Directory::new();
    let provider = root.0.join("provider");
    let store =
        ProviderGenerationStore::initialize(&provider, authority(), config(), &records()).unwrap();
    let projection: [u8; 32] = Sha256::digest(
        ccos_enterprise_memory::encode_governed_memory_projection(store.governance()).unwrap(),
    )
    .into();
    drop(store);
    let server_exe = Path::new(env!("CARGO_BIN_EXE_ccos-enterprise-mcp-server"));
    let worker_exe = env!("CARGO_BIN_EXE_ccos-sml-a8-worker");
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let server_hash = hex(Sha256::digest(std::fs::read(server_exe).unwrap()).into());
    let (token, public) = token();
    for (arm, cost) in [(0, false), (1, true)] {
        let args = if cost {
            json!({"query":"quarterly active","k":16,"context_max_items":16,"context_max_payload_bytes":1048576,"result_max_json_bytes":16384})
        } else {
            json!({"query":"quarterly active","k":16,"context_max_items":16,"context_max_payload_bytes":1048576})
        };
        let env = [("CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED", "1")];
        let mut baseline = ServerProcess::spawn_with_env(
            &root.0.join(format!("base-{arm}")),
            &provider,
            &token,
            &public,
            None,
            &env,
        );
        let mut req = call(1, "acme", "reference", args);
        if cost {
            req["params"]["name"] = json!(
                ccos_enterprise_mcp::governed_qpage_result::GOVERNED_COST_BOUNDED_RECALL_TOOL
            );
        }
        let result = baseline.request(req);
        assert_ne!(result["result"]["isError"], true, "{result}");
        let score = result["result"]["structuredContent"]["items"][0]["score"]
            .as_f64()
            .unwrap();
        baseline.stop();
        let manifest=serde_json::to_vec(&json!({"schema_version":1,"tenant":"acme","actor":"alice","agent":"agent-1","host":"deepseek-harness","profile":"test","session":format!("a8-fixture-{arm}"),"model":"deepseek-harness","generation":0,"projection":projection,"cost_bounded":cost,"max_result_bytes":16384,"documents":[{"asset_id":"active","local_id":7,"text":text("active")}]})).unwrap();
        let manifest_path = root.0.join(format!("manifest-{arm}.json"));
        std::fs::write(&manifest_path, &manifest).unwrap();
        let manifest_hash = hex(Sha256::digest(&manifest).into());
        let build_command = |state: &Path| {
            let configured = ServerProcess::command(state, &provider, &token, &public, &env);
            let mut worker = Command::new(worker_exe);
            for (name, value) in configured.get_envs() {
                if let Some(value) = value {
                    worker.env(name, value);
                } else {
                    worker.env_remove(name);
                }
            }
            worker
                .env("CCOS_SML_A8_MANIFEST", &manifest_path)
                .env("CCOS_SML_A8_MANIFEST_SHA256", &manifest_hash)
                .env("CCOS_SML_A8_SERVER_SHA256", &server_hash)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            worker
        };
        let mut worker = build_command(&root.0.join(format!("worker-{arm}")))
            .spawn()
            .unwrap();
        worker
            .stdin
            .take()
            .unwrap()
            .write_all(b"1\t4\tquarterly active\nactive 7 4 1\nquarterly 7 4 1\n\n")
            .unwrap();
        let output = worker.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).unwrap();
        assert_eq!(got, format!("7 {score}\n.\n"));
        let mut mismatch = build_command(&root.0.join(format!("mismatch-{arm}")))
            .spawn()
            .unwrap();
        mismatch
            .stdin
            .take()
            .unwrap()
            .write_all(b"1\t4\tquarterly active\nquarterly 7 4 1\n\n")
            .unwrap();
        let output = mismatch.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "partial ranks emitted");
    }
}

fn shard_projection(
    documents: &[(String, String)],
    quarantined: Option<&str>,
) -> (GovernedMemoryProjection, Vec<RecoveryRecord>) {
    let mut graph = MemoryLineageGraph::new();
    let mut trust = BTreeMap::new();
    let mut rows = Vec::new();
    for (name, body) in documents {
        let asset = id(name);
        graph
            .register(
                MemoryAssetDescriptor::new(
                    asset.clone(),
                    MemorySpace::Tenant,
                    MemoryStratum::Evidence,
                    MemoryLineage::root([MemoryEvidenceRef::new(format!("audit:{name}")).unwrap()])
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let state = if quarantined == Some(name.as_str()) {
            MemoryValidationState::Quarantined
        } else {
            MemoryValidationState::Verified
        };
        trust.insert(
            asset.clone(),
            MemoryTrustMetadata::new(state, 1, 1, 0, [format!("proof:{name}")]).unwrap(),
        );
        rows.push(RecoveryRecord {
            asset_id: asset,
            embedding: vec![1.0, 0.0],
            payload: body.as_bytes().to_vec(),
            forgotten: false,
        });
    }
    let tenant = TenantId::validated("acme").unwrap();
    let loadout = MemoryLoadoutPlan::new([MemoryLoadoutBinding::new(
        MemorySpace::Tenant,
        100,
        MemoryUsageMode::Bootstrap,
    )
    .unwrap()])
    .unwrap();
    (
        GovernedMemoryProjection::new(tenant, graph, trust, loadout).unwrap(),
        rows,
    )
}
fn shard_manifest(
    primary: &ProviderGenerationStore,
    extra: &ProviderGenerationStore,
    max_units: usize,
) -> Vec<u8> {
    use ccos_enterprise_mcp::governed_sharded_recall::{merge_projections, ShardPin};
    use sha2::{Digest, Sha256};
    let union =
        merge_projections(primary.tenant(), [primary.governance(), extra.governance()]).unwrap();
    let union_hash: [u8; 32] =
        Sha256::digest(ccos_enterprise_memory::encode_governed_memory_projection(&union).unwrap())
            .into();
    let pin = |s: &ProviderGenerationStore| {
        let p = ShardPin::from_store(s).unwrap();
        json!({"generation":p.generation,"image_sha256":p.image_sha256,"projection_sha256":p.projection_sha256})
    };
    serde_json::to_vec(&json!({"schema_version":1,"tenant":"acme","checkpoint_sha256":vec![11u8;32],"primary_label":"primary","primary":pin(primary),"extras":[{"label":"extra","root":extra.root(),"pin":pin(extra)}],"union_projection_sha256":union_hash,"max_documents":131072,"max_utf8_bytes":67108864,"max_accounting_units":max_units})).unwrap()
}
fn shard_query(rid: u64, term: &str) -> Value {
    let mut v = call(
        rid,
        "acme",
        &format!("shard-{rid}"),
        json!({"query":term,"k":8,"context_max_items":8,"context_max_payload_bytes":65536,"result_max_json_bytes":131072}),
    );
    v["params"]["name"] = json!(ccos_enterprise_mcp::governed_sharded_recall::SHARDED_TOOL);
    v
}
#[test]
fn sharded_recall_uses_global_verified_index_and_current_exact_sources() {
    use ccos_enterprise_mcp::governed_sharded_recall::{merge_projections, SHARDED_TOOL};
    use sha2::{Digest, Sha256};
    let root = Directory::new();
    let primary_path = root.0.join("primary");
    let extra_path = root.0.join("extra");
    let (a, ar) = shard_projection(
        &[
            ("a".into(), "maintenance pump vibration".into()),
            ("b".into(), "maintenance sensor report".into()),
        ],
        None,
    );
    let (b, br) = shard_projection(
        &[
            ("c".into(), "maintenance pump vibration report".into()),
            ("d".into(), "maintenance valve inspection".into()),
        ],
        None,
    );
    let primary =
        ProviderGenerationStore::initialize(&primary_path, a.clone(), config(), &ar).unwrap();
    let extra = ProviderGenerationStore::initialize(&extra_path, b.clone(), config(), &br).unwrap();
    let manifest = shard_manifest(&primary, &extra, 1000);
    let manifest_path = root.0.join("shards.json");
    std::fs::write(&manifest_path, &manifest).unwrap();
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let hash = hex(Sha256::digest(&manifest).into());
    let union =
        merge_projections(primary.tenant(), [primary.governance(), extra.governance()]).unwrap();
    let all: Vec<_> = ar.iter().chain(&br).cloned().collect();
    drop(primary);
    drop(extra);
    let baseline_path = root.0.join("baseline");
    drop(ProviderGenerationStore::initialize(&baseline_path, union, config(), &all).unwrap());
    let (token, public) = token();
    let mut baseline = ServerProcess::spawn(
        &root.0.join("baseline-state"),
        &baseline_path,
        &token,
        &public,
    );
    let mut q = shard_query(1, "maintenance pump");
    q["params"]["name"] = json!("memory.document_recall");
    let reference = baseline.request(q);
    assert_ne!(reference["result"]["isError"], true, "{reference}");
    baseline.stop();
    let mut off = ServerProcess::spawn(&root.0.join("off-state"), &primary_path, &token, &public);
    assert_eq!(
        off.request(shard_query(1, "pump"))["result"]["isError"],
        true
    );
    off.stop();
    let state = root.0.join("shard-state");
    let env = [
        (
            "CCOS_ENTERPRISE_SHARD_MANIFEST",
            manifest_path.to_str().unwrap(),
        ),
        ("CCOS_ENTERPRISE_SHARD_MANIFEST_SHA256", hash.as_str()),
        ("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE", "development"),
    ];
    let mut served =
        ServerProcess::spawn_with_env(&state, &primary_path, &token, &public, None, &env);
    // A child spawn is not a readiness barrier. Wait for a response proving
    // startup acquired the extra provider owner before checking exclusivity.
    let tools = served.request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
    assert!(tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["name"] == SHARDED_TOOL));
    assert!(
        ProviderGenerationStore::open(&extra_path, TenantId::validated("acme").unwrap()).is_err()
    );
    let actual = served.request(shard_query(2, "maintenance pump"));
    assert_ne!(actual["result"]["isError"], true, "{actual}");
    let expected = reference["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    let got = actual["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(got.len(), expected.len());
    for (x, y) in got.iter().zip(expected) {
        for key in [
            "asset_id",
            "score",
            "text",
            "payload_sha256",
            "projection_sha256",
            "evidence",
        ] {
            assert_eq!(x[key], y[key], "key {key}");
        }
        assert!(x["source_shard"] == "primary" || x["source_shard"] == "extra");
    }
    assert_eq!(
        actual["result"]["structuredContent"]["indexed_documents"],
        4
    );
    let mut foreign = shard_query(3, "pump");
    foreign["params"]["_meta"]["ccos"]["tenant_id"] = json!("globex");
    let denied = served.request(foreign);
    assert!(denied.get("error").is_some() || denied["result"]["isError"] == true);
    let mut small = shard_query(4, "pump");
    small["params"]["arguments"]["result_max_json_bytes"] = json!(1);
    assert_eq!(served.request(small)["result"]["isError"], true);
    let mut write = call(
        5,
        "acme",
        "shard-benign",
        json!({"asset_id":"unrelated","evidence_ref":"audit:unrelated","embedding":[1.0,0.0],"payload_bytes":b"new unrelated".as_slice()}),
    );
    write["params"]["name"] = json!("memory.evidence.write");
    assert_eq!(
        served.request(write)["result"]["structuredContent"]["generation"],
        1
    );
    assert_eq!(
        served.request(shard_query(6, "pump"))["result"]["isError"],
        true
    );
    served.stop();
    assert!(
        !ServerProcess::command(&state, &primary_path, &token, &public, &env)
            .output()
            .unwrap()
            .status
            .success()
    );
    // Re-pin after the ordinary write. An invalidation in the extra shard is
    // retained in the merged authority and excluded before ranking.
    let primary =
        ProviderGenerationStore::open(&primary_path, TenantId::validated("acme").unwrap()).unwrap();
    let extra =
        ProviderGenerationStore::open(&extra_path, TenantId::validated("acme").unwrap()).unwrap();
    let mut withdrawn = b;
    withdrawn.graph.invalidate(&id("c")).unwrap();
    let extra = extra.advance(withdrawn, config(), &br).unwrap();
    let new_manifest = shard_manifest(&primary, &extra, 1000);
    let new_hash = hex(Sha256::digest(&new_manifest).into());
    std::fs::write(&manifest_path, &new_manifest).unwrap();
    drop(primary);
    drop(extra);
    let mut new_env = env;
    new_env[1].1 = new_hash.as_str();
    let mut current =
        ServerProcess::spawn_with_env(&state, &primary_path, &token, &public, None, &new_env);
    let result = current.request(shard_query(7, "maintenance pump"));
    assert_ne!(result["result"]["isError"], true);
    let ids: Vec<_> = result["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["asset_id"].as_str().unwrap())
        .collect();
    assert!(!ids.contains(&"c") && !ids.contains(&"unrelated"));
    assert_eq!(
        result["result"]["structuredContent"]["indexed_documents"],
        3
    );
    current.stop();
}
