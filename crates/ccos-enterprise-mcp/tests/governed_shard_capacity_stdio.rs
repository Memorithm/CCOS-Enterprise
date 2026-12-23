//! Bounded synthetic large-index qualification through actual provider and
//! authenticated stdio. Not a real linguistic corpus or model-context test.
use ccos_enterprise_auth::{issue_identity_token, IdentityClaims, IDENTITY_TOKEN_VERSION};
use ccos_enterprise_mcp::governed_sharded_recall::{
    merge_projections, sml_accounting_units, ShardPin, SHARDED_TOOL,
};
use ccos_enterprise_memory::{
    encode_governed_memory_projection, GovernedMemoryProjection, MemoryAssetDescriptor,
    MemoryAssetId, MemoryEvidenceRef, MemoryLineage, MemoryLineageGraph, MemoryLoadoutBinding,
    MemoryLoadoutPlan, MemorySpace, MemoryStratum, MemoryTrustMetadata, MemoryUsageMode,
    MemoryValidationState,
};
use ccos_enterprise_provider_adapter::{
    generation::ProviderGenerationStore,
    recovery::{RecoveryConfig, RecoveryRecord},
};
use ccos_enterprise_tenancy::TenantId;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn page(i: u64) -> String {
    let problem = [
        "vibration",
        "temperature",
        "pressure",
        "leak",
        "wear",
        "alignment",
        "voltage",
        "noise",
    ];
    let parts = [
        "motor", "pump", "bearing", "sensor", "joint", "valve", "relay", "shaft",
    ];
    let (a, b) = (problem[(i % 8) as usize], parts[((i / 8) % 8) as usize]);
    let shift = i % 3 + 1;
    if i % 2 == 0 {
        format!("Dossier cas{i:010} : atelier zone {} poste {shift}. Une anomalie {a} concerne le composant {b}. Le technicien relève un écart après le changement de lot. La coïncidence ne démontre pas la cause. Il consigne le témoin, vérifie la mesure avec un second instrument, isole une hypothèse et compare le résultat avant et après intervention. Le responsable exige un compte rendu, une date de contrôle, le retour arrière et une contre-épreuve indépendante avant validation. AMDEC et PDCA.",i%97)
    } else {
        format!("Case cas{i:010}: line {} shift {shift}. The technician reports {a} on the {b} after a change of batch. The observation alone does not establish a root cause. Isolate a hypothesis and record the control measurement, then compare the outcome with a second calibrated instrument before and after the planned action. The supervisor requests a report, review date, rollback procedure and independent confirmation before closing the case. FMEA and PDCA.",i%97)
    }
}
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn build_shard(root: &Path, from: u64, to: u64) -> ProviderGenerationStore {
    let mut graph = MemoryLineageGraph::new();
    let mut trust = BTreeMap::new();
    let mut records = Vec::new();
    for i in from..to {
        let name = format!("cas{i:010}");
        let id = MemoryAssetId::new(name.clone()).unwrap();
        graph
            .register(
                MemoryAssetDescriptor::new(
                    id.clone(),
                    MemorySpace::Tenant,
                    MemoryStratum::Evidence,
                    MemoryLineage::root([MemoryEvidenceRef::new(format!("audit:{name}")).unwrap()])
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        trust.insert(
            id.clone(),
            MemoryTrustMetadata::new(
                MemoryValidationState::Verified,
                1,
                1,
                0,
                [format!("proof:{name}")],
            )
            .unwrap(),
        );
        records.push(RecoveryRecord {
            asset_id: id,
            embedding: vec![1.0, (i % 1024) as f32 / 1024.0],
            payload: page(i).into_bytes(),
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
    let projection = GovernedMemoryProjection::new(tenant, graph, trust, loadout).unwrap();
    let config = RecoveryConfig {
        dimension: 2,
        simhash_bits: 64,
        per_tenant_capacity: records.len() + 1,
        seed: 42,
    };
    ProviderGenerationStore::initialize(root, projection, config, &records).unwrap()
}
fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "explicit bounded synthetic eight-million-accounting-unit hosted qualification"]
fn e7_real_served_8m_index_capacity() {
    assert_eq!(
        std::env::var("CCOS_E7_LARGE_SHARD_BENCH").as_deref(),
        Ok("1")
    );
    let root = std::env::temp_dir().join(format!("ccos-e7-large-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let root = Dir(std::fs::canonicalize(root).unwrap());
    let mut count = 0u64;
    let mut units = 0usize;
    let mut bytes = 0usize;
    while units < 8_000_000 {
        let text = page(count);
        assert!(text.chars().count() <= 512);
        units += sml_accounting_units(&text);
        bytes += text.len();
        count += 1;
    }
    assert!(bytes > 16 * 1024 * 1024);
    let half = count / 2;
    let primary_path = root.0.join("primary");
    let extra_path = root.0.join("extra");
    let start = Instant::now();
    let primary = build_shard(&primary_path, 0, half);
    let extra = build_shard(&extra_path, half, count);
    let provision_ms = start.elapsed().as_millis();
    let union =
        merge_projections(primary.tenant(), [primary.governance(), extra.governance()]).unwrap();
    let union_hash: [u8; 32] =
        Sha256::digest(encode_governed_memory_projection(&union).unwrap()).into();
    let pin = |s: &ProviderGenerationStore| {
        let p = ShardPin::from_store(s).unwrap();
        json!({"generation":p.generation,"image_sha256":p.image_sha256,"projection_sha256":p.projection_sha256})
    };
    let manifest=serde_json::to_vec(&json!({"schema_version":1,"tenant":"acme","checkpoint_sha256":vec![11u8;32],"primary_label":"primary","primary":pin(&primary),"extras":[{"label":"extra","root":extra.root(),"pin":pin(&extra)}],"union_projection_sha256":union_hash,"max_documents":count,"max_utf8_bytes":bytes,"max_accounting_units":units})).unwrap();
    let manifest_path = root.0.join("shards.json");
    std::fs::write(&manifest_path, &manifest).unwrap();
    drop(union);
    drop(primary);
    drop(extra);
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = issue_identity_token(
        &[9u8; 32],
        "test-key",
        &IdentityClaims {
            version: IDENTITY_TOKEN_VERSION,
            jti: "e7-qualification".into(),
            org: "memorithm".into(),
            actor: "alice".into(),
            audience: "e7-local".into(),
            issued_at: now,
            expires_at: now + 600,
            not_before: None,
        },
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_ccos-enterprise-mcp-server");
    let started = Instant::now();
    let mut child = ChildGuard(
        Command::new(binary)
            .env("CCOS_ENTERPRISE_AUDIENCE", "e7-local")
            .env("CCOS_ENTERPRISE_ISSUER_KID", "test-key")
            .env(
                "CCOS_ENTERPRISE_ISSUER_PUBLIC_KEY_HEX",
                hex(key.verifying_key().to_bytes()),
            )
            .env("CCOS_ENTERPRISE_IDENTITY_TOKEN", token)
            .env("CCOS_ENTERPRISE_TENANT", "acme")
            .env("CCOS_ENTERPRISE_MODEL", "deepseek-harness")
            .env("CCOS_ENTERPRISE_TOKEN_BUDGET", "1000")
            .env("CCOS_ENTERPRISE_CALL_COST_TOKENS", "1")
            .env("CCOS_ENTERPRISE_STATE_DIR", root.0.join("state"))
            .env("CCOS_ENTERPRISE_GOVERNED_MEMORY_ROOT", &primary_path)
            .env("CCOS_ENTERPRISE_DATA_AT_REST_PROFILE", "development")
            .env_remove("CCOS_ENTERPRISE_ENVELOPE_CONFIG")
            .env_remove("CCOS_ENTERPRISE_CONNECTION_CATALOG")
            .env("CCOS_ENTERPRISE_SHARD_MANIFEST", &manifest_path)
            .env(
                "CCOS_ENTERPRISE_SHARD_MANIFEST_SHA256",
                hex(Sha256::digest(&manifest).into()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    let mut input = child.0.stdin.take().unwrap();
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut request = |v: Value| {
        writeln!(input, "{v}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert_ne!(output.read_line(&mut line).unwrap(), 0);
        serde_json::from_str::<Value>(&line).unwrap()
    };
    let list = request(json!({"jsonrpc":"2.0","id":0,"method":"tools/list","params":null}));
    assert!(list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == SHARDED_TOOL));
    let startup_ms = started.elapsed().as_millis();
    let mut times = Vec::new();
    for j in 0..24u64 {
        let target = if j % 2 == 0 {
            (j * 7919) % half
        } else {
            half + (j * 7919) % (count - half)
        };
        let name = format!("cas{target:010}");
        let id = j + 1;
        let now = Instant::now();
        let reply = request(
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":SHARDED_TOOL,"arguments":{"query":name,"k":1,"context_max_items":1,"context_max_payload_bytes":4096,"result_max_json_bytes":16384},"_meta":{"ccos":{"tenant_id":"acme","actor_id":"alice","agent_id":"agent-1","host":"deepseek-harness","dsh_profile":"test","dsh_session_id":"e7","request_id":format!("e7-{id}"),"trace_id":"0123456789abcdef0123456789abcdef","model":"deepseek-harness","turn_id":format!("turn-{id}"),"step_id":format!("step-{id}"),"execution_attempt_id":format!("attempt-{id}")}}}}),
        );
        times.push(now.elapsed().as_micros());
        assert_ne!(reply["result"]["isError"], true, "{reply}");
        let body = &reply["result"]["structuredContent"];
        assert_eq!(body["indexed_sml_accounting_units"], units);
        assert_eq!(body["indexed_utf8_bytes"], bytes);
        assert_eq!(body["indexed_documents"], count);
        assert_eq!(body["items"][0]["asset_id"], name);
        assert_eq!(
            body["items"][0]["source_shard"],
            if target < half { "primary" } else { "extra" }
        );
        assert_eq!(body["items"][0]["source_provider_generation"], 0);
        assert!(body["payload_bytes"].as_u64().unwrap() <= 4096);
    }
    times.sort_unstable();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let memory = |k: &str| {
        status
            .lines()
            .find(|line| line.starts_with(k))
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or_default()
    };
    println!(
        "E7_SHARDED_STDIO_SYNTHETIC {}",
        json!({"indexed_sml_accounting_units":units,"indexed_utf8_bytes":bytes,"pages":count,"unique_identity_hits":24,"queries":24,"p50_us":times[times.len()/2],"p95_us":times[(times.len()*95).div_ceil(100)-1],"provider_provision_ms":provision_ms,"spawn_to_tools_ms":startup_ms,"child_rss_kib":memory("VmRSS:"),"child_hwm_kib":memory("VmHWM:"),"max_selected_payload_bytes":4096,"scope":"synthetic served same-tenant lexical index; not active model context or RAG superiority"})
    );
}
