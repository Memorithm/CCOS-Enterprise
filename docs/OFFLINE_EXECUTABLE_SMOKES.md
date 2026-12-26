# Offline launch checks

Run `scripts/smoke-executables.sh`, `scripts/smoke-campaigns.sh` and
`scripts/smoke-core-profiles.sh` from a Linux checkout with the pinned
Rust toolchain and dependencies available.
The tests use disposable directories. Elapsed times and synthetic rankings
from these jobs are unsuitable for comparing implementations.

| Targets | What the workflow checks |
| --- | --- |
| Core CLI | Cargo names the executable built from `core/src/main.rs` **ccos**. The existing smoke checks its real help. There is no separate `ccos-core` binary. |
| BEIR campaigns v1, v2 and SML ICM5 | Two synthetic documents, one query, one judgment. Require the BM25 result, summary counts and no superiority claim. |
| Dense BEIR v3 | Missing arguments must return usage with status 1 before loading a model. |
| Both vendor license utilities | Empty argument vector with an empty credential environment. Require usage, status 2 and no standard output. |
| Neural versus LSA | An invalid endpoint scheme exercises the offline refusal and deterministic comparison. |
| SciRust versus RAG and batch replay | Run synthetic fixtures to completion. The replay example asserts equal node and edge counts. |
| Core profiles | Use a separate release build with a two-minute limit per program. Check the eager and batch ingestion rows, all five recall strategies, the constant-size causal cone and compression tuning output. |

## Compile-only examples

The workflow checks these examples without launching their workloads.

- The eleven historical ingest-guard FPR campaigns through v11 validate
  frozen input digests. Later variants also train or write models. Missing
  inputs trip assertions. Keep those data and output contracts intact.
- Cold count and cold RAM spill large graphs to disk without a small fixture
  argument. Keep these storage measurements on a dedicated machine.
- The sufficient-condition experiment writes fixed shared temporary files.
  The injection trainer writes the model inside the checkout.

Review the entry point when any of these contracts changes. Passing a flag to
an example that ignores arguments can run the entire workload.
