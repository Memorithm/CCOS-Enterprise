# E8 — Composable episodic, procedural and analogical Q-Pages

## Native contract

E8 extends the original ten advanced variants to thirteen by appending
`Episodic`, `Procedural` and `Analogical` to the existing registry. Original
variant names/order and default-deny activation are preserved. Nothing changes
in Core, existing MCP tools, existing model weights, provider schema or the
default activation policy. ExperimentalBridge remains inert.

The new Rust-native `memory_facets::Catalog` accepts a schema-1 snapshot
bound to the exact tenant, checkpoint, projection, provider image/generation
and expert count. A single immutable page revision has a body digest, byte
count and current proof pin plus any combination of the three typed facets.
Only metadata is indexed, without copying the body. Source IDs, canonical
role/predicate/proposition labels, facts, domain IDs and proof pins come
from an independently verified, admitted host. The catalogue itself is not
authentication, persistence, truth detection, training or a proof of learning.

| Facet | Retrieval and decision boundary |
|---|---|
| Episodic | Index by episode ID; order visible authorized events by occurrence, ordinal and ID; return outcome (observation, success, failure, uncertainty). Apply both effective and recorded time, without returning a revoked or superseded version. An episode's visible events are not proof that its history is complete. |
| Procedural | Retrieve a declared version and all contiguous steps; verify total step count, unique ordinal, explicit prerequisites, additions/removals and final goal from host-verified initial facts. Refuse missing evidence, mixed versions, ambiguity or missing goal; no command is executed and proposed facts are not asserted true. |
| Analogical | Inverted index over directed, role-bound, signed predicates; require cross-domain match and minimum exact shared edge count, reject explicit opposing signs, rank by shared edges then stable ID. A candidate is a structural analogy, not a proof of causal transfer. Labels are supplied by the host; discovering or learning good role mappings is a separate task. |

A recall accepts one to three distinct facet queries. The single shared budget
charges posting-list visits (including repeated hits) and deduplicates selected
stable page/revision references across facets. A result preserves typed per-facet
metadata and order, and reports total unique body bytes. The exact declared
body limit is enforced before returning any result; it is not the serialized
prompt size or a tokenizer count. No prefix is returned on budget failure.
Host bounds raw input bytes before deserialization. The algorithm caps
100,000 versions, 4,096 posting visits, 256 unique results, 32 symbols or
edges per facet and 16 MiB declared result bodies. This is a bounded metadata
catalogue and does not claim that every allocation, wall-clock delay or
disk read meets a particular physical budget.

`Deployment::open_memory_facets` and `Deployment::plan_memory_facets` expose
the native catalogue only for the exact tenant, using its current real variant
policy and activation registry. The admitted host must authenticate the
request and verify exact provider/current proof references first; the wrapper
does not bypass the ordinary authorization, quotas or execution journal.
Do not expose a raw model-controlled tool. Each body must be resolved by its
verified identity and exact payload digest, with current admission rechecked
before sending bytes to the model. There is no new served MCP route, storage
write, automatic activation, autonomous action, weight change or deployment.

## Tests

Exact base: `93939a1d91a39d582a4338cfbc10e127bde14ffc`.

Local Rust 1.89.0 isolated crate fixture, whose twelve original Rust source
blobs were verified against that base. 51/51 tests pass (42 existing and nine
new); strict library/test Clippy passes. The fixture uses cached serde and
serde_json, not the full Enterprise dependency graph.

- Three-facet composition: two unique bodies instead of five repeated facet
  references, 80 declared bytes instead of 200 (synthetic only), exact
  serialized snapshot reconstruction and input-order parity.
- Current revocation and as-known correction, changed facet membership,
  malformed histories, invalid and contradictory typed data, tenant/scope,
  missing step, edition mixing, ambiguous ordinal, prerequisite, goal,
  proof and resource controls.
- 448 activation/policy/query combinations for the three new variants.
- 17,280 independent signed-edge candidate checks (80 nonempty ternary
  graph configurations, 216 query/threshold combinations), exact rank and
  opposition handling against an independent complete scan.
- 25,000 synthetic page identities; an episode plus analogy recalls the
  same 100 pages from 300 posting visits, 4,000 declared body bytes; a
  299-visit limit refuses. No real 25k expert weights or physical memory claim.
- The full-workspace conformance suite expands the total enum match and all
  activation subsets to 8,192, plus a native deployment test for exact tenant
  and live revocation. These require exact repository CI; local crate testing
  is not a substitute for that gate.

Reproduce on the real repository:
```sh
cargo fmt --all -- --check
cargo test --locked -p ccos-enterprise-qpages
cargo clippy --locked -p ccos-enterprise-qpages --lib --tests -- -D warnings
cargo test --locked -p ccos-enterprise-conformance --test stress_qpages_exhaustive
```

## SML-Genius convergence

The native recall API is for Astra's currently owned integration; no change
to Genius is included. Bind to the actual hosted/embedded provider and reader,
not a separate RAG. Freeze the same A22 (or later accepted) reader, weights,
corpus, question dates, source identities and evidence budget. Compare base
CCOS with all three facets OFF, then each facet alone, then combinations,
and gold body oracle. Require paired answer/citation changes, independent
development/held-out splits, no stale or withdrawn evidence, identical
baseline outputs with E8 off, and measured latency, bytes, RSS, retrieval
quality and reasoning. For analogical candidates require independent evidence
or an explicit hypothesis/abstention, not automatic promotion. For procedural
memory test failures and successful transfer on a novel task, not execution
of an untrusted action. Tutor can propose a reviewed new page or revision,
evaluate a copy, and record gains and regressions; no implied authority to
write into active memory or modify model weights.

## FR

Trois facettes composables, une seule identité de page et un seul corps.
Les expériences, procédures et analogies restent versionnées, réversibles,
bornées, et soumises aux preuves et autorisations courantes. Les tests
synthétiques ne démontrent ni une compréhension réelle, ni l'optimalité du
nombre de pages, ni un gain de performance de Genius. La suite est à mesurer
dans le chemin natif du modèle par Astra.
