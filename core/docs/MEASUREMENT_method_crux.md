# Method-call edges — `x.bar()` receiver-type inference (Slice 3)

> Reproduce: `cargo run --release --example method_crux`

Slice 1 (`docs/MEASUREMENT_call_crux.md`) resolved bare `foo()` calls; Slice 2 added qualified
`a::b::foo()` and `self`/`Self` method calls. **Slice 3 (#23)** closes the last common call form: a
method call `x.bar()` on a local whose type the parser can infer — the `caller → callee` link a flat
symbol index structurally cannot make.

## Why it's hard: a method call doesn't name its type

`x.bar()` names the method `bar` but not the type `x` belongs to. CCOS stores a method as a flat
`sym:<file>:bar` symbol — no type association — so when two types each define `bar`, the name is
**ambiguous** and the resolver (correctly, precision-first) skips it. The structure the agent wants —
"this call goes to *Widget*'s `render`, not *Gadget*'s" — is invisible at the name level.

## How (precision-first, deterministic)

Two halves, both **resolve-uniquely-or-skip**:

- **Infer the receiver type** (`parser.rs`): a local's concrete type is recorded only from four
  high-confidence, syntactically-certain idioms — a typed parameter `fn f(x: Foo)`, a `let`
  annotation `let x: Foo`, a constructor `let x = Foo::new()` / `Foo::default()` / `Foo::with_*()`,
  and a single-segment struct literal `let x = Foo { .. }`. A **PascalCase-head** guard separates a
  type `Foo::new()` from a module function `foo::new()`; generic params and std wrappers (`Box`,
  `Vec`, …) are excluded; and a name bound to two types, re-`let`, or reassigned is **poisoned**
  (dropped). The parser also follows concrete call results. For example,
  `Widget::new().render()` has a concrete receiver in this fixture. A call whose
  return type cannot be established contributes no receiver type.
- **Resolve `Foo::bar`** (`MemoryGraph::resolve_symbol_calls`): a `(type, method) → symbol` index,
  built from each `impl Foo { fn bar }`, with per-bucket **cardinality** so a type name shared by two
  impls is ambiguous and skipped. A 2-segment `A::b` callee resolves *both* interpretations —
  `A`-as-module (the existing path) and `A`-as-type (the new index) — and links only when they
  **agree or exactly one resolves**; a genuine collision is skipped. (Bonus: explicit `Type::assoc()`
  calls, which skipped before, now resolve too.)

The new edges are `EdgeType::Calls`, **resolution-owned** (pruned and rebuilt by the whole-graph pass
over the final node set), so `replay == live` and eager ≡ batch hold by construction — proven by
`external_memory::tests::method_call_receiver_inference_resolves_cross_file_without_false_edges`.

## The measurement — an adversarial twin

`examples/method_crux.rs` builds the case a flat index cannot handle: `render` defined on **two**
types (`Widget`, `Gadget`) in two files, with cross-file callers reaching each via a different idiom.
A wrong inference is then a concrete, assertable false edge — not a silent miss.

| caller | receiver idiom | resolves to | correct |
|---|---|---|:---:|
| `drive_ctor` | `let w = Widget::new()` | `Widget::render` | ✅ |
| `drive_chain` | `Widget::new().render()` | `Widget::render` | ✅ |
| `drive_param` | `fn(g: Gadget)` | `Gadget::render` | ✅ |
| `drive_annot` | `let g: Gadget = Gadget::new()` | `Gadget::render` | ✅ |

**precision 100 % (4/4), zero cross-type false edges** — with the twin present, any mis-inference
would link `drive_ctor → Gadget::render` (or its mirror) and the example asserts it does not. A flat
`sym:<file>:render` index sees an ambiguous name (`render` on two types) and recovers **none** of
these; the `(type, method)` index recovers all four because the inferred receiver type disambiguates.

## Scope

The two negative controls exercise a trait object (`&dyn Draw`) and a generic
parameter (`T: Draw`). Neither identifies a unique concrete receiver. The
example asserts the four expected edges and rejects every other edge to
`render`, including either of the two ambiguous calls. These counts apply
only to the fixture with the default AST parser.
