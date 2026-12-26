# E3 — Governed CostBounded document postselection

## Explicit activation and durable authority

Ordinary `memory.document_recall` remains unchanged unless an explicit
`result_max_json_bytes` is requested. That optional hard ceiling, also
available for `memory.context`, counts the complete compact MCP result value
with metadata and citations, excluding the JSON-RPC envelope and newline.
It rejects an oversized result; it is not a token counter and does not
replace the existing item/payload/recall budgets.

The separate `memory.document_recall_cost_bounded` tool uses the existing
memory.read permission and the fixed CostBounded Q-Page variant. The tool
name is carried by the admission journal and durable effect marker; recovery
uses the same fixed variant instead of re-admitting without the variant.
It is never a route to raw Core calls or another tenant. The host can opt
in when **creating a fresh governed deployment** with
`CCOS_ENTERPRISE_BOOTSTRAP_COST_BOUNDED=1`; the existing governed policy
permit/activation journal is used. Setting that flag on an existing tenant
does not grant a variant. The restored policy must already permit and
activate it or the process refuses to start. An absent flag leaves the
route hidden/disabled. No existing deployment configuration is changed.
Do not downgrade to older code with an unresolved effect marker.

For the opt-in tool, supply the existing document query arguments and a
mandatory `result_max_json_bytes` (1..32 MiB). The selected governed
documents have already passed the same verified-only admission and projection
check as ordinary document recall. The CostBounded planner can only omit
whole result items in ranked order, preserving text, scores, identities,
hashes and provenance. This is postselection on the admitted shortlist:
it does not improve the ranker or fetch additional candidates. It reserves
one separator byte per candidate and a conservative envelope/digit reserve,
records selected-item serialized bytes and the envelope reserve, and
self-measures the exact final result including its receipt. The final limit
is checked again. Evidence budget, MCP JSON bytes, actual language-model
input tokens, and reserved output tokens are separate measurements.

## SML-Genius consumer contract

The pinned SML-GENIUS A17 source at
`9303eaf7565d9916ee63c7b7d72c6715d978ddc7`,
[`Worker::query` in A8](https://github.com/Memorithm/SML-GENIUS/blob/9303eaf7565d9916ee63c7b7d72c6715d978ddc7/crates/sml-tutor/src/bin/sml-tutor-a5/a8.rs#L336)
(blob `6489e3329a9b40f3dc074d4f3bbe250c9a41be85`) sends a local
posting-list query and receives up to 16 known local integer IDs and finite
positive scores. The new `sml_a8_result::ResultBinding` is a pure consumer
side validator for authenticated, request-correlated MCP result values.
It requires a host-pinned tenant/projection/generation/route and independent
mapping from governed asset ID to SML local document ID and text SHA-256.
It checks exact local text identity and result attestations, evidence
presence, BM25 mode, no duplicate/unknown ID, the payload count, and the
cost-bounded JSON receipt, then emits only the A8 rank response format.
It does not accept a network URL, dispatch a tool, or grant access.

This is not a drop-in replacement for the existing posting-list worker:
the model-side owner must provision the same source documents as governed
assets, correlate transport requests, preserve source identities and
explicitly choose the experimental path. Astra remains responsible for the
active reader development; no SML repository or weights are modified.
The staged real child test compares ordinary and cost-bounded tool output
and passes both responses through the same independent binding to compare
rank response lines. It does not execute the SML reader, measure its
generation, or prove an integration on that model's current main.

## Qualification limits

Local fixtures cover 2,000 escaped Unicode response structures with
independent rank-preserving greedy selection, exact serialization and
payload accounting; exact and one-byte-over boundary controls; and the
consumer's scope, receipt, provenance and hash rejection controls. Rust
1.89 strict Clippy and fmt pass for extracted pure paths. Cached
serde_json/real SHA-256 fixture is not the full workspace. Real stdio
default-denial, opt-in, restart, exact result-boundary, receipt-settlement
and A8-format tests are staged for exact repository CI.

Other E2 variants remain qualified library candidates rather than
automatically enabled service or cross-tenant tools. Multi-record storage
has a tested internal batch primitive; the served write operation is still
single-record admission (do not skip per-record budget/audit or durable
receipt verification). Incremental on-disk segment persistence and actual
POSIT wake-up behavior remain separate open research/qualification items.

E4: compare the independent matched reader and strong RAG controls, using
same corpora, source histories, trust/tenant boundaries, real serialized
evidence and generation budget. Record actual bytes, prompt tokens including
framing, output reserve, answer/citation quality, gained and lost
abstentions, and latency/RSS. No tokenizer equivalence or 8M active
window is asserted by this byte-only route.

**FR :** CCOS garde son propre mécanisme Q-Pages. Le RAG hybride reste
un comparateur externe. Le raccordement serveur et le format des scores
de Genius ne sont pas une preuve d'amélioration de son lecteur.

## MCP implementation

Both variants use the tool identities and query schema in
`document_recall_contract`. The cost-bounded schema additionally requires
`result_max_json_bytes`. The document handler calls `governed_recall_packing`
after admission. The public `governed_qpage_result` module re-exports that
same packer for the stdio path. Neither public module imports the other.

Run `cargo test --locked -p ccos-enterprise-mcp --test recall_contract`
to compare the two public schemas.
