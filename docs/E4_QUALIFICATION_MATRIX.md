# E4: CCOS Enterprise qualification and integration boundaries

CCOS is a structured, governed memory system. Retrieval ranking is a component;
RAG is an external comparator, not the intended architecture. QPages, evidence
lineage, temporal validity, dormant storage, and explicit admission are separate
mechanisms and must be measured separately and in composition. Originality and
end-to-end superiority are research questions, not established results.

## Delivered foundation at E4 entry

| Scope | Integrated reference | Qualification boundary |
|---|---|---|
| E0 checked ranking, encoding, retention, cold-index lifecycle | #300–309 | Exact green CI and bounded regression controls; not physical power-cut or all possible workloads. |
| E1 incremental lexical index, shared text, borrowed recovery encoding, staged publication | #310–315 | Exact output parity and synthetic component measurements. The governed served lexical prefix path is connected; incompatible generations rebuild. Batch preparation exists; full segmented durable storage and a served bulk ingestion interface are separate work. |
| E2 advanced QPage primitives | #316 | Exact library tests and hosted checks; cost, hierarchy, temporal, causal, authority, consensus, compliance, calibration and federation operations remain individually bounded. A primitive being implemented is not proof every variant is reachable through a served path. |
| E3 governed CostBounded route and SML receipt interface | #317, `bcb83c55594a297ce8b4bc0d54aa3e54b038dc64` | Opt-in tenant-policy admission, exact compact result-byte ceiling, whole verified items, restart settlement and an independently bound consumer receipt. No model or checkpoint changed; the SML reader must separately consume and evaluate the interface. |

#317 was tested at head `4a9b87308f5e0cc1b277d3c88e2b08357e44bfe9`; its six
applicable pull-request workflows succeeded. E4 adds real child-process smoke
and receipt measurements for the route. Results from E4 are not presumed here:
the CI artifact is the evidence for the exact revision.

## E4 executable lane

The synthetic served benchmark builds 1,024 versioned provider records with
independent fixture identities, eight lexical groups, UTF-8 payloads and excluded
quarantined records. Across 24 paired queries and three process launches it
asserts identical projection, rank-preserving whole-item output, exact result
byte ceiling and receipt, no quarantined return, and restart equality. The
ordinary wide result is a reference for correctness; it is **not** a same-size
speed comparator to the smaller capped response. Record both latency distributions,
provision/load, bytes, retained/deferred items and output equality. The fixture
has no natural-language answer labels, LLM or physical SSD attribution.

The separate stdio harness measures complete requests and successful replies;
it retains failure latency independently. Its canonical digest is for local
comparison, not proof of truth. The existing RAG campaign evaluator consumes
independently frozen source/query/answer artifacts; it must not read held-out
answers inside a training or selection loop.

## Qualification still required

* Real industrial bilingual held-out data, with disjoint provenance families,
  versions, contradictions, temporal questions, missing evidence and correct
  abstentions. Use a matched filtered hybrid/reranked RAG as external control,
  plus lexical-only and dense-only baselines where useful. Same source population,
  access/retention rights, query identities, reader/encoder, context and answer
  budgets, machine and measurement protocol. Report paired gains and losses,
  citations, unsupported claims, exclusions and latency; do not promote on a
  synthetic result or a retrieval score alone.
* Real SML-Genius integration: independently pinned A8 document representation,
  authenticated and request-correlated transport, verified current projection,
  OFF/ON identical reader and independent test. Separate retrieval-side recall
  from answer quality and regression. Coordinate with the model's training owner;
  never alter weights or permissions from the memory service.
* Long-memory scaling: 256k, 1M, 2M, 4M and 8M **indexed** tokens measured with
  an actual tokenizer, then actual active context and output reserve under a
  separately specified reader. Record load/restart, resident memory and disk,
  candidate selection and byte/token budgets. A nominal number of metadata pages
  is not a tested model context.
* Cold tier and dormant POSIT relationships: prove equivalent recall, revisions,
  authorization and data integrity across resident and backed storage, including
  actual first-use tail latency and resource accounting. A dormant link should
  be discoverable and restorable without participating in ordinary inference;
  model-driven discovery and independent learning validation are distinct steps.
* Connect advanced variants to governed routes only when their evidence metadata,
  authority and semantics can be validated end-to-end. A registry flag alone is
  not sufficient; do not relax any existing admission, purge or recovery gate.

## Résumé français

CCOS conserve sa propre architecture. Les lots E0–E3 sont intégrés, avec des
résultats logiciels et des bancs bornés. E4 ajoute la mesure sur le vrai chemin
stdio de rappel gouverné, dans un environnement synthétique. Le gain réel sur
SML-Genius, la supériorité sur un RAG hybride fort et la fenêtre active de
8 millions de tokens ne sont pas démontrés. Il faut une évaluation indépendante
sur données autorisées, et non une extrapolation depuis le nombre de pages.
