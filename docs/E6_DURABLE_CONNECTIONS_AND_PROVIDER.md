# E6 — durable connection recall and append-only provider storage

Development qualification only. E5 (#319) remains the reference. This lot
changes storage and the governed read adapter, not neural weights, training,
Core or the SML repository. Optional routes remain off unless the operator
supplies existing tenant authorization and explicit development configuration.

## Relationship journal

The existing E5 catalog is the independently pinned base and source map.
The journal uses immutable content-addressed single-version segments.
The expected head binds the catalog base, tenant/checkpoint/projection/provider
image/generation, base epoch, epoch, segment count and exact tail digest.
Recovery checks every parent/segment in reverse and builds adjacency once in
publication order. A missing, changed, duplicated, reordered or out-of-scope
segment refuses the candidate. A current proof check still applies to every
historical or routine query; withdrawn evidence cannot authorize a link.

The Unix development owner uses a separate 0700 directory and an exclusive
lock. It stages a reviewed version against its selected index, verifies actual
body bytes and SHA-256, syncs the immutable segment and replaces the selector
last. A failed final publication poisons the owner until reopened with an
independently expected head. Failed pre-selector publication leaves an inert
orphan. The directory must be owned by the trusted operator; concurrent
untrusted filesystem writers are unsupported. No active model executes these
inert bodies. There is no MCP mutation tool, scheduler or auto-approval route.

With E5 catalog pins and development plaintext provider configured, the existing
memory.connections_* tools accept additional operator configuration:

- CCOS_ENTERPRISE_CONNECTION_JOURNAL_ROOT: separate canonical private root;
- CCOS_ENTERPRISE_CONNECTION_JOURNAL_HEAD: exact independently retained JSON
  Head, not the selector read from that root.

Both must be present. The base must exactly match the catalog snapshot,
provider identity and proof bindings. Outputs include journal_epoch and
journal_tail_sha256. Metadata-only ordinary reads do not open dormant bodies.
A provider advance invalidates old pairing. An unrelated append can be followed
by an explicit new catalog and journal anchor preserving versions under newly
verified provider scope; old tickets cannot authorize actions in the new scope.
There is no blind automatic rebind. A withdrawal blocks reads even when metadata
remains. Physical deletion of relationship bodies/history and encrypted journal
publication are not qualified; this route is refused in production and cannot
substitute for the existing governed asset purge.

## Provider storage

Optional CCOS_ENTERPRISE_SEGMENTED_PROVIDER=1 is admitted only with plaintext
governed provider and CCOS_ENTERPRISE_DATA_AT_REST_PROFILE=development.
Initialization writes the existing v2 complete image. A normal pure append
(1–256 rows, bitwise unchanged prefix, unchanged configuration, no physical
tombstone, at most 2 MiB delta) may publish v3 with a chain of at most 32 segments.
Each segment retains the canonical generation filename in the existing provider
directory; the selector binds its content digest, logical full-image digest,
governance digest and parent. Governance and segment sync precede selector
publication. The complete logical RecoveryImage digest remains the public
receipt. Replay verifies base, chain, every governance artifact, finite embedding
bits and final ordered image. It refuses missing or altered artifacts.

Unsupported changes, full chain, too-large delta, config changes, physical
tombstones or absence of opt-in use the existing complete generation.
Physical purge always publishes a complete sanitized v2 generation and removes
prior canonical generation files, including segments, under its existing
roll-forward protocol. Encrypted segmented publication is refused. Older
application versions cannot open v3; publish a full v2 with the current reader
before rollback. This reduces written provider image bytes, not necessarily
latency: full logical capture, authority encoding, replay and provider rebuild
still take place. No increased corpus capacity, SSD or power-loss claim.

## SML-Genius A8 fixed-corpus bridge

The binary ccos-sml-a8-worker is a local executable for the existing A8 worker
posting protocol (a8.rs on SML main 12a13e1285cb7e89d27b4d89aa56d8be400cbb72).
It does not modify SML, start external endpoints, or accept model-generated
commands. It runs only the sibling ccos-enterprise-mcp-server after checking
independently pinned SHA-256, uses the existing configured governed identity,
and can request only verified lexical recall or cost-bounded lexical recall.
Changed/incomplete postings and mismatched JSON-RPC response identifiers,
source versions, projections, payload hashes, trust, scores and bounds refuse
the entire result; failure emits no partial ranks. One local round trip has
a ten-second deadline. Operator supplies a distinct session for a fixed run.

Required pins: CCOS_SML_A8_MANIFEST, CCOS_SML_A8_MANIFEST_SHA256,
CCOS_SML_A8_SERVER_SHA256. Manifest schema 1: tenant, actor, agent, host,
profile, session, model, generation, projection (32 bytes), cost_bounded,
max_result_bytes and documents (asset_id, local_id, exact text).
This private roster must be independently derived from the same authorized
fixed SML passage index and current CCOS verified assets. The posting-only
A8 wire cannot itself establish equality of all original passage text:
different texts may have equal query postings. A8 dynamic journal updates
are not qualified; mismatch fails rather than learning, re-pinning or
modifying a model. The adapter returns the existing id/score protocol.

The stdio integration test compares the fixed A8-compatible worker output
with ordinary and cost-bounded native MCP reads for the same provider,
text and request, including rejected partial frame. This tests transport/rank
parity, not SML language answers or execution of the SML A8 binary.
Astra owns the native reader; an independent paired held-out trial remains.

## Validation boundary

Keep QPages, provider, ordinary/cost-bounded MCP read, authorization, source
withdrawal and existing purge/restore gates enabled. The isolated fixture
qualified 40 QPages tests plus nine adapter, relationship and synthetic provider
controls using cached serde/serde_json 1.0.151 and a ring SHA-256 fixture shim.
Full production dependency graph and actual child tests require repository CI.
Synthetic 25,000-link metadata replay: 5,000 active visits, zero dormant visits.
Local 256-commit fixture: 18,996,188 logical full snapshot bytes versus 324,078
segment bytes, excluding base/selector, metadata and OS effects.
Mock-provider 32-generation fixture: 6,537,192 full logical bytes versus
408,708 delta bytes; not an actual provider measurement. Injected pre-selector
and post-rename/pre-sync failures are explicit negative controls, not physical
power cuts. No hardware run, actual SML inference, benchmark superiority,
or automatic promotion is claimed.
