# E1 · Bounded evidence generation batches and shared canonical JSON

## Scope and compatibility

The provider's selected full-image format and selector-last publication are unchanged.
The write preparation API accepts at most 256 already-authorized direct tenant
evidence records per generation. It uses the same fixed unverified trust, root
lineage, provider-image validation, existing durability protocol and uncertain
publication behavior as the single-write path. The whole batch succeeds or
fails during preparation; no new API tool, caller authority or partial acceptance
is introduced. A consumer must independently enforce admission, budget and audit
for every input before invoking this primitive. Single-write callers remain unchanged.
A returned receipt binds the selected generation, complete image digest and
asset ID. The bounded receipt-set verifier checks all distinct supplied receipts
with one population pass; it does not establish completeness of an omitted list.

The Knowledge V1 JSON writer is shared by the knowledge model, normalization,
extraction and semantic export. It preserves recursive key ordering, array
order, JSON escaping and serde_json numeric spelling. The parser and duplicate
raw key policy are not changed. This is not RFC 8785. The JSON-LD path computes
each canonical sort key once, preserving stable ties.

## Evaluation

- The batch fixture uses actual governance types but mocks the durable provider,
  selector and digest. Its local composite test compared batch and sequential
  states, record order, invalid inputs, receipt validation and stale receipts.
  Actual provider tests exercise atomic batch preparation and restart, and must
  pass on the exact candidate CI before merging. This is not power-cut testing.
- At a hypothetical population of 25,000 records, appending 1,024 records in
  32-record batches scans 816,896 record rows when capturing complete selected
  images, versus 26,124,800 when appending one at a time (31.98x reduction in this
  logical count only). It excludes validation, encoding, write bytes, fsync,
  encryption, query latency and workload distribution. The full-image format
  still rewrites the selected population per generation.
- The independent legacy-writer parity test checks 10,003 deterministic generated
  and edge values (including Unicode, numeric extremes and nested structures).
  The isolated local run used cached serde_json 1.0.151, not the repository's
  pinned dependency set, and excludes the unrelated ingest-to-document-memory
  adapter. Exact repository CI remains the compatibility authority.
- On 20,000 synthetic values (5,348,103 encoded bytes), three trials per arm
  preserved identical sorted bytes. Median sort-plus-canonical-key time was
  602,198 to 35,299 microseconds, with 368,164 to 20,000 key serializations.
  Cached keys additionally retain about 5.3 MB of string payload plus overhead.
  This is a local component benchmark, not a production or end-to-end RAG result.

## Remaining work

Separate immutable incremental persistence, real served batch admission,
retention and compaction must be qualified independently. Do not treat this
storage primitive as a served route, a complete segmented store, an 8-million
token active context, or improved model answer quality. Preserve the existing
governed single-write route until a reviewed batch caller has equivalent
authorization, accounting, failure and retry semantics. Compare actual provider
commit/reopen/projection/rank/transport stages and cited results in the final
qualification, including rebuild fallback and restart.

**FR :** écritures groupées bornées et sérialisation canonique partagée, sans
changement d'autorité ni de format persistant. Gains de composant synthétiques.
Le raccord au service et la qualification complète restent distincts.
