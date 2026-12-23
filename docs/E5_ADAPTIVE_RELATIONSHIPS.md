# E5 — Adaptive relationship memory and governed advanced QPages

CCOS relationship memory is not a cache miss, a neural coefficient, or a new
RAG ranker. A directed typed connection keeps its identity across sleep/wake;
tier and physical residency are independent. This development slice makes
active traversal and explicit dormant/historical lookup separate entry paths.
It does not learn a POSIT edge or edit a model checkpoint.

## Connection lifecycle contract

The checked snapshot binds a tenant, expert bank/checkpoint identity, exact
provider image and projection, provider generation, expert count and a separate
relationship-ledger epoch. Each connection has immutable endpoints, type and ID;
its revisions carry verified-source pins, effective and recorded time, tier,
body content identity and a host-reviewed receipt identity. The current active
and dormant indexes are disjoint. A routine active lookup never visits the
sleeping index; a dormant preview visits one bounded outgoing set and never
activates anything. All link bodies are external to these indexes.

An earlier as-known query picks the last version known at that time, then checks
its effective interval and **current** authorized evidence. A subsequent
correction cannot leak backward, and a withdrawn source cannot resurface by
asking about the past. One version replaces the entire effective interval of
the relationship; an invalidated current interval does not silently fall back
to an obsolete version. Explicit objection and supporting relations remain
separate.

A wake preview produces a ticket bound to the exact snapshot, previous
revision, cue and times. Preparing a next generation requires a verified body
identity, a host-reviewed receipt bound to that ticket, current admissible proof,
and unchanged scope/epoch. It returns a separate candidate snapshot; the live
index stays unchanged. An identical already-applied transition is idempotent.
New edges, sleep and corrections likewise prepare snapshots without destructive
removal. The host must authenticate receipts and perform an atomic compare-and-
publish before installing the candidate. A digest alone is **not** authentication
or proof that learning improved the model; this slice deliberately does not
provide a model-writable or network-executable tool. A later durable owner can
reuse existing cold-storage checked page-in and preserve rare knowledge without
holding link bodies resident.

## Real governed stdio preview

For research/development profiles only, the operator supplies **all four**
configuration values before starting an isolated Enterprise server with a
governed provider:

- `CCOS_ENTERPRISE_CONNECTION_CATALOG`: one bounded regular JSON file;
- `CCOS_ENTERPRISE_CONNECTION_CATALOG_SHA256`: independently reviewed exact file digest;
- `CCOS_ENTERPRISE_CONNECTION_CHECKPOINT_SHA256`: independently pinned expert bank identity;
- `CCOS_ENTERPRISE_CONNECTION_EXPERT_COUNT`: explicit expert population bound.

An already existing tenant must have its relevant variants permitted and
active; startup will not silently widen restored policy. Production and
envelope-protected deployments reject this plaintext preview catalog until
at-rest and durable lifecycle qualification. Catalog schema 1 holds the scoped
snapshot plus source bindings (asset ID, exact payload digest, declared family).
The provider checks current active/verified/non-forgotten source identity and
bootstrap/on-demand loadout; only metadata is exported, never raw bodies.
Source families are host-declared, not proved independent by digest or similarity.

The three connection routes (`memory.connections_active`,
`memory.connections_dormant_preview`, `memory.connections_as_known`) are
read-only under existing memory.read, tenant, policy, quota and execution/audit
settlement. They accept explicit expert source, time and bounded candidate,
return, body-cost and compact-result limits. The provider generation or image
changing makes the pinned catalog stale; no old reference is served. A reviewed
new pin may retain historical link identity, but the currently revoked proof is
excluded. The catalog does not expose counts of unadmitted candidates.

Optional `advanced` metadata in the same pinned catalog serves the existing
native QPage implementations via `memory.qpage_temporal`,
`memory.qpage_causal_chain`, `memory.qpage_hierarchical`. It supplies explicit
valid/recorded intervals, time-ordered observed support/objection/hypothesis
edges, and page/lineage groups. Only currently admitted on-demand evidence may
enter these indexes. Temporal lookup retains simultaneous competing records;
causal retrieval emits both supported and objecting path candidates (it does
not prove causality), ignoring hypotheses; hierarchical search recomputes exact
Core lexical tokens from the current verified source payloads, uses an exact
lexicon and bounded native hierarchy, and ranks positive weighted presence,
not BM25 or a claim of semantic equivalence. All responses are source references
with a hard serialized result ceiling, not model prompts or source bodies.

## Evidence and limits

The isolated native test includes 25,000 distinct synthetic expert IDs and
connections: 5,000 active visits, zero dormant visits in ordinary traversal,
20,000 dormant metadata previews. All new versions remain inspectable. This is
not a bank of trained experts or a measured absence of total metadata overhead.
The real child-process test exercises opt-in, exact provider pinning,
verified-only access, same metadata after restart, stale-generation refusal,
explicit re-pin with revoked source excluded, actual temporal/causal/hierarchical
route results, and compact byte-budget refusal. Full qualification requires the
exact hosted checks; there is no predeclared performance gain.

E6 must implement durable compare-and-publish, encrypted/retention-aware cold
link bodies and recoverable storage deltas with verified restart/fault behavior;
then connect the actual SML-Genius reader under independent operator/Tutor trial
receipts. Tutor's fixed graph, random budget-matched edge, proposed edge and
edge-removal ablation are necessary to establish learned cooperation. E7 measures
indexed capacity and actual tokenizer/prompt limit independently, with matched
external RAG control, independent held-out sources, losses and gains.

## Résumé français

Une liaison POSIT possède désormais une identité stable et des versions séparées
de son tier physique. Les chemins ordinaires n'examinent pas les liaisons
dormantes. Leur rappel explicite est borné et gouverné. Une proposition de réveil
ne change pas le modèle ; la publication durable, l'usage par Genius et les gains
d'apprentissage restent à qualifier. Les Q-Pages temporelles, causales et
hiérarchiques renvoient des références à des sources réellement admises, sans
confondre preuve, similarité et vérité.
