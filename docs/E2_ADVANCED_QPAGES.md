# E2 · Advanced Q-Page experimental algorithms

## Boundary

The existing Enterprise variant registry and default-deny activation policy
remain unchanged. The algorithms in this slice are pure, bounded libraries
for an independently admitted host to use with a pinned snapshot. They are
not a tenant authorization system, model, retrieval service, storage format,
evidence validator or new tool catalogue. Source IDs, classifications,
provenance groups, times, tokens and weights must be supplied and validated
by the host. A policy activation is not a permission grant. No algorithm
restores payloads, modifies weights, opens another tenant, or runs third-party
code. ExperimentalBridge remains deliberately inert and requires recorded
approval under the existing policy; it has no execution implementation.

| Variant | Algorithm | Must not be inferred |
| --- | --- | --- |
| CostBounded | Rank-preserving greedy selection under independent token/byte/page/candidate budgets | Global knapsack optimum or actual context budget without serialization checks |
| Hierarchical | Fanout-eight tree, optimistic dual signatures, exact leaf term scoring and bounded fallback | Semantic similarity, truth, or universal speed advantage |
| TemporalWindowed | Two half-open interval indexes; choose the more selective axis; dense fallback | Truth from recency, or missing dates inferred |
| CausalChain | Bounded layered dynamic programming over admitted, increasing-time observed edges; support and objection paths kept separate | Causal identification, transitivity or truth |
| AuthorityWeighted | Exact deterministic weighted relevance top-k; retain raw score and identity | Authority as truth, probability, or grant |
| ConsensusMediated | Count source families, not duplicated pages; objection and mixed-family candidates preserved | Real independence of supplied families or proof |
| ComplianceTagged | Exclude unknown, unrecognized and unauthorized classification bits before rank/consensus | New authorization or silent expansion |
| Probabilistic | Fixed occupied bins with monotone PAVA frequency estimation, support thresholds and separate evaluation | Calibrated probability on a new distribution or arbitrary propositions |
| MultiTenantFederated | Merge local candidate top-k only for exact explicitly supplied admitted snapshots and comparable score identity | Cross-tenant lookup, authority or completeness beyond supplied candidate sets |
| ExperimentalBridge | Existing explicit opt-in and approval gate only | Any shell, network, code execution or autonomous research capability |

## Reproduce

Run the exact candidate crate's test and lint targets in the repository:

```bash
cargo test --locked -p ccos-enterprise-qpages
cargo clippy --locked -p ccos-enterprise-qpages --lib --tests -- -D warnings
```

The local isolated Rust 1.89 fixture used the actual registry/policy and these
seven modules with cached dependencies; 33 tests passed and strict library
and test Clippy passed. Exact repository CI remains necessary. The oracle
counts include 10,000 budget cases, 12,288 temporal checks, 12,288 hierarchical
checks, 46,080 bounded path queries, 16,640 ranking checks, 46,656 family-mask
checks, 1,092 calibration histograms and 8,320 federated top-k checks.
These are synthetic checks, not observations about model generalization.

Selected component timing observations (local, deterministic metadata,
three repetitions; different algorithms have different query sets):
- 40,000 temporal pages, sparse selective scan vs dual-index search
  approximately 76.6 to 4.9 ms per 2,000 queries; recorded-selective
  adversarial case 89.8 to 3.0 ms; dense output 43.1 to 44.9 ms (slower).
  Index construction is additional (~4–6 ms).
- Hierarchical 40,000 grouped pages, very selective synthetic query cohort:
  full score/sort ~1,895 to 2.85 ms per 1,000 queries, ~8.4 ms build.
  Adversarial collision affecting both signatures was slower (~8.6 to
  19.9 ms per 64 queries), despite an exact bounded scan fallback.
- Calibration explicitly retains an adverse distribution-shift control
  where the frozen fit worsens error; report raw and fitted Brier on the
  same covered cohort plus abstention, never tune using held-out labels.

All timings exclude provider admission, loading, payloads, tokenization,
actual serialized context, SSD, serving transport and final answer generation.
The CostBounded test with 40,000 metadata entries describes nominal 8 million
tokens; it is not an 8-million-token active context or a loaded model.
No superiority over RAG or BM25, actual memory saving, or physical GPU/SSD
qualification is claimed.

## Next acceptance

E3 must wire a deliberately admitted subset through the governed runtime and
model entry point, measure OFF/ON using matched inputs and validate actual
serialized budgets, provenance, tenancy, restart and revocation. E4 must
compare against a strong filtered hybrid reranked baseline on independent
held-out bilingual tasks at equal context and resource budget. Keep negative
controls and rollback path. Do not silently enable a variant merely because
its library compiles.

**FR :** neuf variantes disposent d'un algorithme expérimental et de témoins
synthétiques ; le pont expérimental demeure inerte. Le câblage gouverné,
la capacité réelle et les performances de Genius restent à qualifier.
