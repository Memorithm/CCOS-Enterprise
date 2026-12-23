# E7 — governed large searchable memory, bounded proposals and comparison

E7 is development-only qualification, following #319 and #320. It is not a
model promotion, a new weight-training run, or 8 million active model tokens.

## Actual same-tenant shard path

The optional CCOS_ENTERPRISE_SHARD_MANIFEST and
CCOS_ENTERPRISE_SHARD_MANIFEST_SHA256 operator pins enable
memory.document_recall_sharded only in the plaintext development profile with
the existing provider. New tenant provisioning records MultiTenantFederated
admission; restored tenants must already have this named permission and
activation. Requests use the existing authenticated gateway, tenant/RBAC,
quota, execution audit and durable settlement. This is same-tenant federation,
not cross-tenant access or a client-selected shard address.

Schema 1: tenant, checkpoint_sha256, primary_label, primary identity
(generation, image_sha256, projection_sha256), extras (one to three entries
with label, canonical separate root, exact pin), union_projection_sha256,
max_documents, max_utf8_bytes, max_accounting_units. Digests are 32-byte arrays
except the external manifest SHA-256 pin (hex). Each extra provider is held
under its own exclusive generation lock. The independently supplied union is
validated by reconstructing the disjoint asset graph with all explicit
states/trust, the identical loadout and one tenant. Duplicate IDs, divergent
loadouts or generations, overlapping storage and excess aggregate limits
refuse. Exact provider authority, not a document label, supplies source identity.

Inventory and global index construction only admit active, verified,
bootstrap-enabled textual evidence. Both use the same validated eligibility
function and exact current provider image. The combined index uses a single
existing native lexical memory, so global DF/average length do not depend on
shard boundaries. The standard governed recall gate and context budget still
apply. Output includes each source shard's generation, provider image and
projection digest plus the union projection, original payload hash, lineage and
evidence references, actual indexed lexical words and SML accounting units.
Whole result has an explicit required JSON byte limit, failing closed rather
than returning partial citations. Primary advance immediately makes the old
pair unavailable until operator re-pins; extra owners prevent cooperating
concurrent writers. A withdrawn source is not indexed after revalidation.
No cross-shard physical purge is exposed, and no encrypted/production mode is
claimed. Physical provider purge remains E6's existing admitted path.

## Actual measured native indexed capacity (synthetic only)

The E7 native example uses the exact existing Core lexical implementation and
SML A19 dialogue.rs accounting function (source 49ea1185..., A19 main
12a13e12...). The latter counts runs of at most eight same-class Unicode chars,
including whitespace; these are neither tokenizer/BPE tokens nor proof of the
model's active context. Local Rust 1.89 release source fixture, three independent
process runs, 96 exact-identifier queries at each capacity, no dense encoding,
all 1440/1440 exact hits and 15 delete/restore controls:

| SML accounting units | Pages | BM25 words | UTF-8 bytes | p95 range, µs |
|---:|---:|---:|---:|---:|
| 256085 | 1530 | 110925 | 724876 | 66–198 |
| 1000074 | 5975 | 433191 | 2830809 | 245–965 |
| 2000132 | 11950 | 866375 | 5661573 | 741–1625 |
| 4000104 | 23899 | 1732681 | 11322703 | 1499–2760 |
| 8000031 | 47797 | 3465286 | 22644900 | 3664–4943 |

8M process RSS approximately 79,036–79,100 KiB (HWM 79,824–79,972).
Single existing provider payload cap 16 MiB is exceeded; hypothetical
384-dimensional vectors would take 73,416,192 bytes, beyond its 32 MiB cap.
Native component measurements are not served provider or model inference.
The new bounded hosted synthetic integration test provisions two actual
provider roots and checks all 8M units through authenticated sharded stdio,
24 matched identities across both shards, source receipts, 4096-byte selected
payload cap and separate provisioning/startup/read/RSS metrics. Its result
must be obtained from exact CI rather than inferred from the native test.
Small real stdio tests compare unified ranking against a single full reference,
deny wrong tenant/oversize and refuse stale generation, then re-pin an
invalidation and verify continued recall. No real SSD/hardware or physical
power-loss investigation has been run.

SML A8's 2,097,152 accounting-unit window, local posting-only worker roster and
actual answer context remain unchanged. The sharded route cannot make A8 read
unknown remote passages merely by returning IDs. A native reader must consume
authorized evidence and preserve source identity within its actual budget;
coordinate with Astra rather than modifying his branch.

## MORPH256 proposal control

The bounded proposal gate tracks only touched observations; scope, exact
current revision/epoch, proof availability, temporal eligibility and capacity
are required. Hysteresis counts consecutive observations; rare immediate
proposal requires a second currently admitted declared family and cannot exceed
the existing free active capacity. Proposed sleeps do not release capacity until
reviewed/published. Durable owner verifies exact selected version and real active
count before preview. No proposal is a publication, body read, approval or
weight mutation.

Equal-capacity synthetic host simulation: 256 reserved links, 32 active slots,
16 protected stable tasks, 64 cycles. For the first alternating segment:
fixed and hysteretic 0 transitions, eager 496; old-task retention 1024/1024 in
all arms. Initial target hits fixed/hysteretic 512, eager 256. After new target:
fixed 0, eager 512, hysteretic 480 (a real switching tradeoff). Total transitions
0/512/32. This is a proposal control, not trained expert cooperation or a claim
of a biological mechanism.

## Fair comparison and remaining evidence

Authored synthetic FR/EN contrast bank, 42 versioned industrial records and
36 query situations: same TF-IDF/LSA encoder, hybrid RRF, deterministic
lexical reranker and whole-item byte budget. Same eligible temporal records
are used in the fair filtered baseline and CCOS TemporalWindowed path.
Both returned identical ranked evidence: 24/24 complete answerable evidence
sets, 24/24 top-one relevant, 12/12 empty, 6/6 simultaneous-conflict evidence,
zero ineligible items. The deliberately unfiltered diagnostic produced
87 ineligible items, 15/24 complete, 1/24 top-one, 0/12 empty. This does not
establish superiority over a strong filtered hybrid or full RAG generator.
No independent real external held-out FR/EN corpus, neural answer equivalence,
real SSD path or model inference has been qualified in this lot. Do not
reuse these authored examples as an independent benchmark. Current third-party
source/download and actual reader access remain separate qualifications.

Local 42 QPages tests and ten source fixture tests, strict Clippy,
source-only synthetic provider mocks, no production dependency graph claim.
Exact hosted full workspace, actual small stdio and large qualification are
required before a served capacity claim. Preserve current privacy, retention
and production gates.

## Served baseline and immutable authority optimization

Initial exact candidate eed78bd63bd24403d81fdbfd33bc13c1c492f1c4,
[hosted qualification](https://github.com/Memorithm/CCOS-Enterprise/actions/runs/51376526975),
actually served the 47,797-page two-root index: 24/24 unique ID hits,
p50 641,623 us, p95 665,030 us; child RSS 443,432 KiB, HWM 492,368 KiB,
provision 3,735 ms and spawn-to-tools 2,354 ms. This is a substantial
end-to-end cost compared to the isolated lexical component, not a basis
for a performance claim. The first implementation re-encoded the immutable
union authority during recall admission and assembly. Reuse the existing
owned GovernedMemorySnapshot instead, with exact union pin checked at startup
and current generation and policy checks before every query. Crucially this
caches validation of immutable metadata, not authentication, per-item admission,
trust, evidence, payload, budget or permission decisions. The same actual
small and 8M served tests must be rerun and latency/RSS measured again;
until then the magnitude of the optimization is unproven.
