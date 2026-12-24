//! Real stdio execution seam for the Enterprise-local `memory.context` tool.
//!
//! This child module intentionally reuses the parent server's authenticated
//! identity, `Deployment::admit`, execution journal, effect marker and durable
//! governance settlement. It owns no independent authorization state.

use super::*;
use ccos_enterprise_mcp::corpus_tools::CorpusCall;
use ccos_enterprise_mcp::governed_advanced_qpages::{
    advanced_kind, advanced_variant, parse_advanced_arguments, AdvancedArguments,
};
use ccos_enterprise_mcp::governed_connections::{
    connection_mode, parse_connection_arguments, ConnectionArguments,
};
use ccos_enterprise_mcp::governed_context_tool::ResultJsonLimit;
use ccos_enterprise_mcp::governed_qpage_result::{
    pack_governed_cost_bounded_result, GOVERNED_COST_BOUNDED_RECALL_TOOL,
};
use ccos_enterprise_mcp::{
    parse_document_recall_arguments, DocumentRanker, DocumentRecallArguments, ServedDocumentMemory,
    ServedIndexMut, GOVERNED_CONTEXT_TOOL, GOVERNED_DOCUMENT_RECALL_TOOL,
};
use ccos_enterprise_memory::{
    attest_governed_context, BudgetedMemoryRecall, GovernedRecallTrustPolicy, MemoryContextBudget,
    MemoryRecallBudget, MemorySpace, MemoryValidationState,
};
use ccos_enterprise_provider_adapter::generation::ProviderGenerationStore;
use ccos_enterprise_qpages::connections::ReadMode;
use ccos_enterprise_qpages::AdvancedQPageVariant;
use ccos_enterprise_tenancy::{TenantId, TenantScope};

struct GovernedContextArguments {
    embedding: Vec<f32>,
    recall_budget: MemoryRecallBudget,
    context_budget: MemoryContextBudget,
    result_json_limit: Option<ResultJsonLimit>,
}

/// Validated arguments for one of the governed read tools sharing this seam.
enum GovernedRead {
    Corpus(CorpusCall),
    Context(GovernedContextArguments),
    DocumentRecall(DocumentRecallArguments),
    Sharded(DocumentRecallArguments),
    Connections(ReadMode, ConnectionArguments),
    Advanced(AdvancedArguments),
}

/// Document index derived from one provider generation: lexical-only (BM25) by default, dense or
/// fused when the operator injected a CPU encoder at boot (see [`DocumentRanker`]).
///
/// Never persisted on its own: rebuilt from verified governed assets at boot. After a
/// generation change, lexical reuse requires an exact ordered prefix of the new projection;
/// otherwise the full index is rebuilt.
pub(super) struct DocumentIndex {
    generation: u64,
    memory: ServedDocumentMemory,
}

impl DocumentIndex {
    pub(super) fn rebuild(
        store: &ProviderGenerationStore,
        ranker: &DocumentRanker,
    ) -> Result<Self, String> {
        let mut memory = ranker.empty_memory();
        let recovered = store.recovered();
        let report = match memory.index_mut() {
            ServedIndexMut::Lexical(m) => recovered.rebuild_document_index(m),
            ServedIndexMut::Encoded(m) => recovered.rebuild_document_index(m),
        }
        .map_err(|error| format!("cannot rebuild governed document index: {error}"))?;
        eprintln!(
            "ccos-enterprise-mcp: governed document index rebuilt (generation {}, {} indexed, ranking {})",
            store.generation(),
            report.indexed,
            ranker.mode().label()
        );
        Ok(Self {
            generation: store.generation(),
            memory,
        })
    }
}

impl Server {
    pub(super) fn call_governed_context(
        &mut self,
        identity: &ccos_enterprise_auth::AuthenticatedActor,
        request: &GatewayRequest,
        meta: &Meta,
        arguments: &Value,
    ) -> Result<Value, (i64, String)> {
        let cost_bounded = request.tool == GOVERNED_COST_BOUNDED_RECALL_TOOL;
        let connection = connection_mode(&request.tool);
        let advanced = advanced_kind(&request.tool);
        let sharded = request.tool == SHARDED_TOOL;
        let parsed = if is_corpus_tool(&request.tool) {
            GovernedRead::Corpus(
                CorpusCall::parse(&request.tool, arguments).map_err(|error| (-32602, error))?,
            )
        } else if sharded {
            GovernedRead::Sharded(
                parse_document_recall_arguments(arguments).map_err(|e| (-32602, e.to_string()))?,
            )
        } else if let Some(kind) = advanced {
            GovernedRead::Advanced(
                parse_advanced_arguments(kind, arguments).map_err(|error| (-32602, error))?,
            )
        } else if let Some(mode) = connection {
            GovernedRead::Connections(
                mode,
                parse_connection_arguments(arguments).map_err(|error| (-32602, error))?,
            )
        } else if request.tool == GOVERNED_DOCUMENT_RECALL_TOOL || cost_bounded {
            GovernedRead::DocumentRecall(
                parse_document_recall_arguments(arguments)
                    .map_err(|error| (-32602, error.to_string()))?,
            )
        } else {
            GovernedRead::Context(parse_arguments(arguments).map_err(|error| (-32602, error))?)
        };
        if (cost_bounded || sharded)
            && !matches!(&parsed, GovernedRead::DocumentRecall(args) | GovernedRead::Sharded(args) if args.result_json_limit.is_some())
        {
            return Err((
                -32602,
                "cost bounded document recall requires result_max_json_bytes".into(),
            ));
        }
        let checkpoint = DeploymentCheckpoint::capture(self.front_door.deployment());
        let execution = DispatchExecution::new(
            meta.turn_id.clone(),
            meta.step_id.clone(),
            meta.execution_attempt_id.clone(),
        );
        let mut forwarded = false;

        let response = match self.front_door.deployment_mut().admit(Call {
            actor: identity,
            request,
            model: &meta.model,
            cost_tokens: self.config.call_cost_tokens,
            variant: if sharded {
                Some(AdvancedQPageVariant::MultiTenantFederated)
            } else if let Some(kind) = advanced {
                Some(advanced_variant(kind))
            } else if connection.is_some() {
                Some(AdvancedQPageVariant::Hierarchical)
            } else {
                cost_bounded.then_some(AdvancedQPageVariant::CostBounded)
            },
            justification: None,
        }) {
            Outcome::Forwarded => {
                forwarded = true;
                let input_sha256 = successful_output_sha256(arguments).map_err(|error| {
                    let reason = format!("cannot hash governed-context input: {error}");
                    self.poisoned = Some(reason);
                    (
                        -32000,
                        "Enterprise governed-context input is not durable".to_string(),
                    )
                })?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolRequested {
                        turn_id: execution.turn_id.clone(),
                        step_id: execution.step_id.clone(),
                        call_id: execution.call_id.clone(),
                        tool: request.tool.clone(),
                        input_sha256,
                    },
                )?;
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolStarted {
                        call_id: execution.call_id.clone(),
                    },
                )?;

                // This is a read-only provider operation, but the durable effect
                // witness closes the same crash window as `memory.skills`: once
                // a response is physically produced, startup can settle the
                // admitted request without repeating an ambiguous operation.
                let mut effect = EffectRecord::from_request(
                    request,
                    meta,
                    self.config.call_cost_tokens,
                    arguments,
                );
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise governed-context settlement state is not durable".to_string(),
                    ));
                }

                let result = match &parsed {
                    GovernedRead::Corpus(call) => self.read_corpus(request, call),
                    GovernedRead::Context(parsed) => self.read_governed_context(request, parsed),
                    GovernedRead::DocumentRecall(parsed) => {
                        self.read_governed_documents(request, parsed)
                    }
                    GovernedRead::Connections(mode, parsed) => {
                        self.read_governed_connections(request, *mode, *parsed)
                    }
                    GovernedRead::Advanced(parsed) => self.read_governed_advanced(request, parsed),
                    GovernedRead::Sharded(parsed) => self.read_governed_sharded(request, parsed),
                };
                let (success, output_sha256) = match &result {
                    Ok(value) => (
                        true,
                        successful_output_sha256(value).map_err(|error| {
                            let reason = format!("cannot hash governed-context output: {error}");
                            self.poisoned = Some(reason);
                            (
                                -32000,
                                "Enterprise governed-context output is not durable".to_string(),
                            )
                        })?,
                    ),
                    Err(error) => (false, failed_output_sha256(error)),
                };
                effect.state = if success {
                    EffectState::Succeeded
                } else {
                    EffectState::Failed
                };
                effect.output_sha256 = Some(output_sha256.clone());
                if let Err(error) = write_effect(&effect_path(&self.config.state_dir), &effect) {
                    self.poisoned = Some(error.clone());
                    return Err((
                        -32000,
                        "Enterprise governed-context outcome is not durable".to_string(),
                    ));
                }
                self.append_skill_execution_event(
                    &request.tenant,
                    execution::ExecutionEvent::ToolFinished {
                        call_id: execution.call_id.clone(),
                        success,
                        output_sha256,
                    },
                )?;

                match result {
                    Ok(value) => value,
                    Err(error) => {
                        let restored = checkpoint.restore(self.front_door.deployment()).map_err(
                            |restore_error| {
                                self.poisoned = Some(restore_error.clone());
                                (-32000, "Enterprise admission rollback failed".to_string())
                            },
                        )?;
                        *self.front_door.deployment_mut() = restored;
                        if let Err(settle_error) = self
                            .front_door
                            .backend_mut()
                            .inner_mut()
                            .settle_marker(&request.request_id)
                        {
                            self.poisoned = Some(settle_error.clone());
                            return Err((
                                -32000,
                                "Enterprise failed governed-context outcome could not be settled"
                                    .to_string(),
                            ));
                        }
                        eprintln!(
                            "ccos-enterprise-mcp: admitted governed context failed without external side effect: {error}"
                        );
                        return Ok(tool_error("CCOS Enterprise governed context failed"));
                    }
                }
            }
            Outcome::Replayed => json!({
                "content": [{ "type": "text", "text": "CCOS Enterprise replay suppressed" }],
                "structuredContent": { "replayed": true }
            }),
            Outcome::Refused(refusal) => {
                eprintln!("ccos-enterprise-mcp: governed context refused: {refusal:?}");
                tool_error("CCOS Enterprise request refused")
            }
        };

        if let Err(error) = persist_deployment(&mut self.store, self.front_door.deployment()) {
            self.poisoned = Some(error.clone());
            eprintln!(
                "ccos-enterprise-mcp: durable governed-context governance commit failed: {error}"
            );
            return Err((
                -32000,
                "Enterprise governance state is not durable".to_string(),
            ));
        }
        if forwarded {
            if let Err(error) = self
                .front_door
                .backend_mut()
                .inner_mut()
                .settle_marker(&request.request_id)
            {
                self.poisoned = Some(error.clone());
                eprintln!(
                    "ccos-enterprise-mcp: governed-context settlement marker failed: {error}"
                );
                return Err((
                    -32000,
                    "Enterprise governed-context settlement is not durable".to_string(),
                ));
            }
        }
        Ok(response)
    }

    fn read_corpus(&self, request: &GatewayRequest, call: &CorpusCall) -> Result<Value, String> {
        let corpus = self.corpus.as_ref().ok_or("corpus unavailable")?;
        call.answer(corpus, &request.request_id)
            .map_err(|error| error.to_string())
    }

    fn read_governed_sharded(
        &mut self,
        request: &GatewayRequest,
        parsed: &DocumentRecallArguments,
    ) -> Result<Value, String> {
        let tenant = TenantId::validated(&request.tenant).ok_or("invalid shard tenant")?;
        let primary = self
            .governed_memory
            .as_ref()
            .ok_or("primary shard unavailable")?;
        let shards = self
            .sharded_recall
            .as_mut()
            .ok_or("shard set unavailable")?;
        shards.recall(self.front_door.deployment(), primary, &tenant, parsed)
    }

    fn read_governed_connections(
        &self,
        request: &GatewayRequest,
        mode: ReadMode,
        args: ConnectionArguments,
    ) -> Result<Value, String> {
        let tenant = TenantId::validated(&request.tenant).ok_or("invalid connection tenant")?;
        let store = self
            .governed_memory
            .as_ref()
            .ok_or("connection provider unavailable")?;
        let catalog = self
            .connection_catalog
            .as_ref()
            .ok_or("connection catalog unavailable")?;
        catalog.plan(self.front_door.deployment(), store, &tenant, mode, args)
    }

    fn read_governed_advanced(
        &self,
        request: &GatewayRequest,
        args: &AdvancedArguments,
    ) -> Result<Value, String> {
        let tenant = TenantId::validated(&request.tenant).ok_or("invalid advanced QPage tenant")?;
        let store = self
            .governed_memory
            .as_ref()
            .ok_or("advanced QPage provider unavailable")?;
        let catalog = self
            .connection_catalog
            .as_ref()
            .ok_or("advanced QPage catalog unavailable")?;
        catalog.plan_advanced(self.front_door.deployment(), store, &tenant, args)
    }

    fn read_governed_context(
        &self,
        request: &GatewayRequest,
        parsed: &GovernedContextArguments,
    ) -> Result<Value, String> {
        let store = self
            .governed_memory
            .as_ref()
            .ok_or_else(|| "governed provider generation is unavailable".to_string())?;
        if store.tenant().as_str() != request.tenant {
            return Err("governed provider tenant differs from admitted request".into());
        }
        if parsed.embedding.len() != store.config().dimension {
            return Err(format!(
                "embedding dimension mismatch: expected {}, found {}",
                store.config().dimension,
                parsed.embedding.len()
            ));
        }

        let authority = store.governance();
        let loadout = authority
            .loadout
            .bootstrap_loadout()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "governed memory has no bootstrap-enabled loadout".to_string())?;
        let tenant = TenantId::validated(&request.tenant)
            .ok_or_else(|| "admitted tenant is not canonical".to_string())?;
        let observations = store
            .recovered()
            .recall_current(
                TenantScope::new(
                    tenant,
                    BudgetedMemoryRecall {
                        embedding: &parsed.embedding,
                        loadout: &loadout,
                        budget: parsed.recall_budget,
                    },
                ),
                GovernedRecallTrustPolicy::VerifiedOnly,
            )
            .map_err(|error| error.to_string())?;
        let assembly = store
            .recovered()
            .assemble_current(observations, parsed.context_budget)
            .map_err(|error| error.to_string())?;
        let attestations = attest_governed_context(&assembly);
        if assembly.len() != attestations.len() {
            return Err("governed context attestation cardinality mismatch".into());
        }
        let cited = self
            .evidence
            .as_ref()
            .map(|evidence| {
                evidence.cite(
                    &assembly,
                    authority,
                    parsed
                        .context_budget
                        .max_payload_bytes()
                        .saturating_sub(assembly.payload_bytes()),
                )
            })
            .transpose()?;
        let citation_bytes = cited.as_ref().map_or(0, |c| c.quote_bytes());
        let items: Vec<Value> = assembly
            .chunks()
            .iter()
            .zip(attestations.iter())
            .enumerate()
            .map(|(index, (chunk, attestation))| {
                let citations: Vec<Value> = cited.as_ref().map(|context| context.items()[index].citations().iter().map(|c| json!({
                    "memory_evidence_ref": c.reference().as_str(),
                    "evidence_id": c.evidence_id().as_str(),
                    "source_id": c.source_id().as_str(),
                    "source_locator": c.source_locator(),
                    "source_content_hash": c.content_hash(),
                    "byte_start": c.span().start,
                    "byte_end": c.span().end,
                    "quote_bytes": c.quote_bytes(),
                    "quote_sha256": c.quote_hash()
                })).collect()).unwrap_or_default();
                json!({
                    "asset_id": chunk.asset_id.as_str(),
                    "space": memory_space_label(&chunk.space),
                    "similarity": chunk.similarity,
                    "payload_bytes": &chunk.payload,
                    "payload_sha256": attestation.payload_sha256,
                    "tenant": attestation.tenant.as_str(),
                    "projection_version": attestation.projection_version,
                    "projection_sha256": attestation.projection_sha256,
                    "asset_state": "active",
                    "trust_state": validation_state_label(attestation.trust_state),
                    "parents": attestation.parents.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
                    "evidence": attestation.evidence.iter().map(|evidence| evidence.as_str()).collect::<Vec<_>>(),
                    "citations": citations
                })
            })
            .collect();
        let result = json!({
            "content": [{
                "type": "text",
                "text": format!(
                    "CCOS Enterprise supplied {} eligible governed context item(s)",
                    items.len()
                )
            }],
            "structuredContent": {
                "tool": GOVERNED_CONTEXT_TOOL,
                "generation": store.generation(),
                "trust_policy": "verified_only",
                "payload_bytes": assembly.payload_bytes(),
                "citation_bytes": citation_bytes,
                "total_context_bytes": assembly.payload_bytes() + citation_bytes,
                "citation_status": if cited.is_some() { "content_hash_and_byte_span_verified" } else { "unresolved" },
                "tenant": assembly.tenant().as_str(),
                "projection_version": assembly.projection_version(),
                "projection_sha256": assembly.projection_sha256_hex(),
                "items": items
            }
        });
        if let Some(limit) = parsed.result_json_limit {
            limit.check(&result)?;
        }
        Ok(result)
    }
}

impl Server {
    fn read_governed_documents(
        &mut self,
        request: &GatewayRequest,
        parsed: &DocumentRecallArguments,
    ) -> Result<Value, String> {
        let store = self
            .governed_memory
            .as_ref()
            .ok_or_else(|| "governed provider generation is unavailable".to_string())?;
        // Tenant equality precedes any index access.
        if store.tenant().as_str() != request.tenant {
            return Err("governed provider tenant differs from admitted request".into());
        }
        let tenant = TenantId::validated(&request.tenant)
            .ok_or_else(|| "admitted tenant is not canonical".to_string())?;
        if self
            .document_index
            .as_ref()
            .is_none_or(|index| index.generation != store.generation())
        {
            // Reuse only a lexical index whose entire per-partition prefix matches
            // the newly recovered authoritative input. A rollback, deletion, edit,
            // reordering or loadout change that breaks a prefix goes through rebuild.
            let extension = match self.document_index.as_mut() {
                Some(index) if index.generation < store.generation() => {
                    match index.memory.index_mut() {
                        ServedIndexMut::Lexical(memory) => {
                            store.recovered().try_extend_document_index(memory)
                        }
                        ServedIndexMut::Encoded(_) => Ok(false),
                    }
                }
                _ => Ok(false),
            };
            match extension {
                Ok(true) => {
                    let index = self
                        .document_index
                        .as_mut()
                        .ok_or_else(|| "extended index is missing".to_string())?;
                    index.generation = store.generation();
                    eprintln!(
                        "ccos-enterprise-mcp: governed lexical document index extended (generation {})",
                        store.generation()
                    );
                }
                Ok(false) => {
                    self.document_index =
                        Some(DocumentIndex::rebuild(store, &self.config.document_ranker)?);
                }
                Err(_) => {
                    // An extension error can leave the derived index partially
                    // updated. Never serve or reuse it. Rebuild under the same
                    // currently acknowledged authority, failing closed on error.
                    self.document_index = None;
                    self.document_index =
                        Some(DocumentIndex::rebuild(store, &self.config.document_ranker)?);
                }
            }
        }
        let index = self
            .document_index
            .as_mut()
            .ok_or_else(|| "governed document index is unavailable".to_string())?;
        let assembly = index
            .memory
            .recall(
                &tenant,
                store.governance(),
                GovernedRecallTrustPolicy::VerifiedOnly,
                &parsed.query,
                parsed.k,
                parsed.context_budget,
            )
            .map_err(|error| error.to_string())?;
        let mut result = ccos_enterprise_mcp::document_recall_result(&assembly);
        result["structuredContent"]["generation"] = json!(store.generation());
        index.memory.annotate(&mut result);
        if request.tool == GOVERNED_COST_BOUNDED_RECALL_TOOL {
            return pack_governed_cost_bounded_result(
                self.front_door.deployment(),
                &tenant,
                result,
                parsed
                    .result_json_limit
                    .ok_or("missing cost bounded limit")?,
            );
        }
        if let Some(limit) = parsed.result_json_limit {
            limit.check(&result)?;
        }
        Ok(result)
    }
}

fn parse_arguments(arguments: &Value) -> Result<GovernedContextArguments, String> {
    let object = arguments
        .as_object()
        .ok_or_else(|| "memory.context arguments must be an object".to_string())?;
    const ALLOWED: &[&str] = &[
        "embedding",
        "recall_max_items",
        "recall_max_shortlist",
        "recall_max_payload_bytes",
        "context_max_items",
        "context_max_payload_bytes",
        "result_max_json_bytes",
    ];
    if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
        return Err("memory.context contains an unknown argument".into());
    }
    let values = object
        .get("embedding")
        .and_then(Value::as_array)
        .ok_or_else(|| "memory.context embedding must be an array".to_string())?;
    if values.is_empty() || values.len() > 8192 {
        return Err("memory.context embedding length is outside 1..=8192".into());
    }
    let mut embedding = Vec::with_capacity(values.len());
    for value in values {
        let numeric = value
            .as_f64()
            .ok_or_else(|| "memory.context embedding contains a non-number".to_string())?;
        let narrowed = numeric as f32;
        if !numeric.is_finite() || !narrowed.is_finite() {
            return Err("memory.context embedding contains a non-finite f32".into());
        }
        embedding.push(narrowed);
    }
    let get = |name: &str, default: usize| -> Result<usize, String> {
        match object.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| format!("memory.context {name} must be a non-negative integer")),
        }
    };
    let recall_items = get("recall_max_items", 32)?;
    let recall_shortlist = get("recall_max_shortlist", recall_items.max(128))?;
    let recall_payload = get("recall_max_payload_bytes", 1024 * 1024)?;
    let context_items = get("context_max_items", 16)?;
    let context_payload = get("context_max_payload_bytes", 512 * 1024)?;
    Ok(GovernedContextArguments {
        embedding,
        recall_budget: MemoryRecallBudget::new(recall_items, recall_shortlist, recall_payload)
            .map_err(|error| error.to_string())?,
        result_json_limit: ResultJsonLimit::parse(object.get("result_max_json_bytes"))?,
        context_budget: MemoryContextBudget::new(context_items, context_payload)
            .map_err(|error| error.to_string())?,
    })
}

fn memory_space_label(space: &MemorySpace) -> String {
    match space {
        MemorySpace::Tenant => "tenant".into(),
        MemorySpace::Project(id) => format!("project:{id}"),
        MemorySpace::Team(id) => format!("team:{id}"),
        MemorySpace::Agent(id) => format!("agent:{id}"),
    }
}

fn validation_state_label(state: MemoryValidationState) -> &'static str {
    match state {
        MemoryValidationState::Unverified => "unverified",
        MemoryValidationState::Corroborated => "corroborated",
        MemoryValidationState::Verified => "verified",
        MemoryValidationState::Disputed => "disputed",
        MemoryValidationState::Quarantined => "quarantined",
    }
}
