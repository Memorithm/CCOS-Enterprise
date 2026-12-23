//! Installation, client configuration, diagnosis and key rotation.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use ccos_enterprise_memory::{
    GovernedMemoryProjection, MemoryLineageGraph, MemoryLoadoutBinding, MemoryLoadoutPlan,
    MemorySpace, MemoryUsageMode, MemoryValidationState,
};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_provider_adapter::recovery::RecoveryConfig;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;

use crate::archive::disk_usage;
use crate::args::Args;
use crate::bridge::{probe, server_binary};
use crate::documents::{EMBEDDING_DIMENSION, MAX_TOTAL_BYTES};
use crate::home::{
    create_layout, replace, seed_path, sync_dir, write_new, Config, Home, CONFIG_FILE,
    CONFIG_SCHEMA,
};
use crate::identity::new_seed;

/// Large enough never to interrupt an ordinary installation. The server treats
/// the limit as fixed for the life of the tenant.
const DEFAULT_TOKEN_BUDGET: u64 = 1_000_000_000;
const TOKEN_LIFETIME_SECS: u64 = 12 * 60 * 60;
const MODEL: &str = "mcp-client";
/// Bounded by the store: 131,072 vectors of 64 `f32` fill its 32 MiB limit.
const DOCUMENT_CAPACITY: usize = 131_072;

pub fn init(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let requested = args.home()?;
    let tenant = args.required("tenant")?.to_owned();
    let token_budget = match args.get("token-budget") {
        None => DEFAULT_TOKEN_BUDGET,
        Some(value) => value
            .parse()
            .map_err(|_| "--token-budget must be a positive integer".to_string())?,
    };
    let (seed, issuer_kid) = new_seed();
    let config = Config {
        schema: CONFIG_SCHEMA.into(),
        org: args.required("org")?.to_owned(),
        actor: args.required("actor")?.to_owned(),
        audience: args
            .get("audience")
            .map_or_else(|| format!("ccos-enterprise-{tenant}"), str::to_owned),
        tenant,
        issuer_kid,
        model: MODEL.into(),
        token_budget,
        call_cost_tokens: 1,
        token_lifetime_secs: TOKEN_LIFETIME_SECS,
        server_options: BTreeMap::new(),
    };
    config.validate()?;
    server_binary()?;

    let root = create_layout(&requested)?;
    write_new(&seed_path(&root), seed.as_bytes())?;
    initialize_provider(&root.join(crate::home::PROVIDER_DIR), &config)?;
    // Written last: an interrupted `init` leaves no usable, half-made home.
    write_new(&root.join(CONFIG_FILE), &config.encode()?)?;
    sync_dir(&root)?;

    let home = Home::open(&root)?;
    // The first server start creates the durable governance state.
    let tools = probe(&home)?;
    println!(
        "Deployment ready in {} ({tools} tools).\n\
         Next: `ccos-enterprise documents import`, then `ccos-enterprise client-config`.\n\
         Back up this directory with `ccos-enterprise backup`, and keep it private: whoever can \
         read it can act as {}/{}.",
        root.display(),
        config.tenant,
        config.actor
    );
    Ok(())
}

fn initialize_provider(root: &Path, config: &Config) -> Result<(), String> {
    let failed =
        |error: &dyn std::fmt::Display| format!("cannot create the document store: {error}");
    let binding = MemoryLoadoutBinding::new(
        MemorySpace::Tenant,
        100,
        MemoryUsageMode::BootstrapAndOnDemand,
    )
    .map_err(|error| failed(&error))?;
    let authority = GovernedMemoryProjection::new(
        config.tenant_id()?,
        MemoryLineageGraph::new(),
        BTreeMap::new(),
        MemoryLoadoutPlan::new([binding]).map_err(|error| failed(&error))?,
    )
    .map_err(|error| failed(&error))?;
    let recovery = RecoveryConfig {
        dimension: EMBEDDING_DIMENSION,
        simhash_bits: 64,
        per_tenant_capacity: DOCUMENT_CAPACITY,
        seed: OsRng.next_u64(),
    };
    ProviderGenerationStore::initialize(root, authority, recovery, &[])
        .map(drop)
        .map_err(|error| failed(&error))
}

pub fn client_config(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    // No lock: this must work while a client is already connected.
    let (root, config) = Home::read_config(&args.home()?)?;
    let program =
        std::env::current_exe().map_err(|error| format!("cannot locate this program: {error}"))?;
    let (Some(program), Some(home)) = (program.to_str(), root.to_str()) else {
        return Err("the installation path is not valid UTF-8".into());
    };
    let entry = json!({"mcpServers": {
        format!("ccos-{}", config.tenant): {
            "command": program, "args": ["serve", "--home", home]
        }
    }});
    let text = serde_json::to_string_pretty(&entry)
        .map_err(|error| format!("cannot encode the client configuration: {error}"))?;
    println!("{text}");
    Ok(())
}

pub fn doctor(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    println!("ccos-enterprise {}", env!("CARGO_PKG_VERSION"));
    println!("ok  server program: {}", server_binary()?.display());
    let home = Home::open(&args.home()?)?;
    let config = &home.config;
    println!(
        "ok  home: {} (organisation {}, tenant {}, actor {})",
        home.root.display(),
        config.org,
        config.tenant,
        config.actor
    );
    home.seed()?;
    println!("ok  signing key is private");
    let mode = fs::metadata(&home.root)
        .map_err(|error| format!("cannot inspect the home: {error}"))?
        .mode();
    if mode & 0o077 == 0 {
        println!("ok  home is private");
    } else {
        println!(
            "WARN home is accessible to other users: chmod 700 {}",
            home.root.display()
        );
    }

    let store = home.open_provider()?;
    let (mut passages, mut verified, mut bytes) = (0, 0, 0);
    for record in store.operator_records().filter(|record| !record.purged) {
        passages += 1;
        bytes += record.payload.len();
        verified += usize::from(record.trust == MemoryValidationState::Verified);
    }
    println!(
        "ok  documents: {passages} passage(s), {verified} verified, {bytes} of {MAX_TOTAL_BYTES} \
         bytes used, generation {}",
        store.generation()
    );
    drop(store);
    println!("ok  disk: {} bytes", disk_usage(&home.root)?);

    println!("ok  server started and listed {} tools", probe(&home)?);
    println!("Data in this home is not encrypted by CCOS: use an encrypted disk.");
    Ok(())
}

pub fn rotate_key(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let home = Home::open(&args.home()?)?;
    let (seed, issuer_kid) = new_seed();
    let mut config = home.config.clone();
    config.issuer_kid = issuer_kid.clone();
    let encoded = config.encode()?;
    // The public key is derived from the seed at every start, so either order
    // of these two replacements leaves a home that works.
    replace(&seed_path(&home.root), seed.as_bytes())?;
    replace(&home.root.join(CONFIG_FILE), &encoded)?;
    home.journal("rotate-key", "completed", json!({"issuer_kid": issuer_kid}))?;
    println!("New signing key {issuer_kid} in use; tokens signed by the old key are refused.");
    Ok(())
}
