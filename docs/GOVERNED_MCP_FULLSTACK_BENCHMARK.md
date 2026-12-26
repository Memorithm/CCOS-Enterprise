# Full-stack stdio benchmark harness

`scripts/bench-mcp-stdio.py` measures a pre-provisioned JSON-RPC stdio server as
an external process. Unlike A09's in-process governed-memory measurements, the
timed interval includes pipe I/O, server JSON-RPC framing, dispatch, response
parsing and the canonical result receipt. Request serialization occurs before
timing. The operator supplies an already reviewed command and read-only requests;
the harness does not itself enforce the server's admission policy.

The harness deliberately does **not** provision CCOS, create credentials, encode
source text or run an LLM. Those remain separate costs until a real campaign
supplies them. `process_start_to_first_response_ms` measures launch plus first
successful response, not pure startup. First-request and later-request latency
are recorded separately; neither proves physical cold-disk or warm-cache state.
No successful samples are discarded as warmup.

Command arguments are supplied as a JSON array and passed with `shell=False`.
Request IDs must be unique. On Linux, request writes and complete newline-delimited
response frames are both covered by a single monotonic deadline. A partial frame,
blocked write, malformed response, wrong ID, JSON-RPC error, MCP `isError`, or
nonzero child exit cannot be reported as a successful run. Schema 2 retains
attempt latencies separately from successful latencies and throughput, and
caps the total request attempts at 100,000. p50/p95/p99 use nearest-rank
quantiles. Linux VmRSS/VmHWM are sampled when `/proc` is available.

Per-response canonical SHA-256 and length support paired and restart checks
without recording response text in the report. They are **not** authentication,
semantic correctness, or the exact server's serialized JSON byte count: the
Python canonical encoding may differ from Rust. The response frame length is
recorded separately. Treat command/request receipts as private unless reviewed.

Example:

```sh
python3 scripts/bench-mcp-stdio.py \
  --command-json /path/to/frozen-server-command.json \
  --requests /path/to/frozen-requests.jsonl \
  --repetitions 3 \
  --output /path/to/stdio-report.json
```

A report from the echo fixture in CI is only a harness regression. It is not a
CCOS performance result and must not be combined with A09 as though both measured
the same boundary.

## E4 qualification boundary

For QPage cost-bounded recall, freeze an authorized tenant, source/projection
identity and generation; compare ordinary and explicitly provisioned CostBounded
routes with identical query order and evidence budget. Repeated launches measure
restart reproducibility. Compare returned source IDs, evidence and text hashes
under the same verified-only policy; evaluate omitted relevant evidence separately
from byte-ceiling compliance. The actual compact JSON receipt is checked by the
Rust route. For 256/1024-byte evidence targets and larger budgets, report both
server result bytes and actual reader prompt tokens including framing and output
reserve; do not identify index capacity with active model context.

Use the existing independently pinned `evaluate-rag-campaign.py` for end-to-end
comparison against a strong filtered hybrid and reranked RAG. CCOS is the system
under test, not a RAG implementation: use the same underlying source documents,
query identities, reader/encoder when applicable, access rights and budgets, and
measure temporal corrections, contradictions, source-family independence,
citation fidelity, unsupported claims, abstention and regressions. Independently
compare resident versus SSD-backed operation; a process restart does not prove a
physical cold SSD read. No claim of superiority or 8M-token inference follows
from a synthetic stdio fixture, registry test, or a storage-only measurement.

## Optional DeepSeek transport check

Add `--deepseek-preflight` on Linux with Node 22.19 or 24+ to start one
additional instance of the reviewed command before measuring. The adapter's
stdio client initializes MCP, sends the initialized notification and checks
that discovery advertises `memory.recall`. It calls no tool. Failure or a
12-second deadline stops the run before sampling. The server may warm caches
during discovery. Compare runs with identical settings.

The default path requires only Python. With the option enabled the report
adds `"deepseek_preflight": "passed"`. The timed Python exchanges still check
the original IDs, frame boundaries and canonical result receipts. Discovery
alone says nothing about authorization or recall quality.
