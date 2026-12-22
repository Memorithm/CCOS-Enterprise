#!/usr/bin/env python3
"""Frozen generator-runner interface for the RAG E2E campaign (scaffold).

retrieval JSONL in -> schema-3 answer JSONL out, one row per input query, in input order.

Input row: {"query_id", "protocol_sha256", "ranking": [doc_id...], "embedding_tokens"?: int,
            "retrieval_latency_ms"?: number}
Output row: exactly the fields `scripts/evaluate-rag-campaign.py` validates.

The model is supplied by a backend object (``--backend module:factory``) with
``count_tokens(text) -> int`` and ``generate(prompt, max_tokens) -> dict`` returning
``{"text", "abstained", "citations": [{"doc_id", "start", "end"}], "answer_tokens"}``.
Any backend exception or malformed output yields a ``status: "error"`` abstention row with the
measured latency/tokens; no query is ever skipped. This script never downloads weights and has no
built-in model: a real campaign must pass a pinned backend recorded in the manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
import time
from pathlib import Path

PROMPT = (
    "Answer the question using only the numbered sources. Cite sources by id. "
    "If the sources do not contain the answer, abstain.\n\n{sources}\n\nQuestion: {question}\nAnswer:"
)


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def token_count(value, field):
    if type(value) is not int or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def validate_limits(k, context_budget, answer_budget):
    if type(k) is not int or not 1 <= k <= 1000:
        raise ValueError("k must be an integer in 1..=1000")
    for value, name in ((context_budget, "context budget"), (answer_budget, "answer budget")):
        if type(value) is not int or value < 1:
            raise ValueError(f"{name} must be a positive integer")


def build_context(ranking, docs, k, context_budget, count_tokens):
    # Tokenizers are not additive across document boundaries. Count the exact
    # serialized source block, including separators, but not the prompt frame.
    validate_limits(k, context_budget, 1)
    chosen, sources = [], ""
    used = token_count(count_tokens(sources), "context tokens")
    if used > context_budget:
        raise ValueError("empty source context exceeds budget")
    for doc_id in ranking[:k]:
        block = f"[{doc_id}] {docs[doc_id]['text']}"
        candidate = "\n".join((sources, block)) if chosen else block
        cost = token_count(count_tokens(candidate), "context tokens")
        if cost > context_budget:
            break
        chosen.append(doc_id)
        sources, used = candidate, cost
    return chosen, used, sources


def bind_citations(raw, docs, context):
    out = []
    for c in raw:
        doc_id, start, end = c["doc_id"], c["start"], c["end"]
        if doc_id not in context or type(start) is not int or type(end) is not int:
            raise ValueError("citation outside selected context")
        body = docs[doc_id]["text"].encode()
        if not 0 <= start < end <= len(body):
            raise ValueError("citation offsets out of range")
        out.append({"doc_id": doc_id, "start": start, "end": end,
                    "source_sha256": docs[doc_id]["content_sha256"], "quote_sha256": sha(body[start:end])})
    return out


def run_one(row, query, docs, backend, k, context_budget, answer_budget):
    t0 = time.perf_counter()
    base_latency = float(row.get("retrieval_latency_ms", 0))
    context, ctx_tokens, answer_tokens = [], 0, 0
    try:
        context, ctx_tokens, sources = build_context(row["ranking"], docs, k, context_budget, backend.count_tokens)
        out = backend.generate(PROMPT.format(sources=sources, question=query["text"]), answer_budget)
        # Do not coerce booleans, negative values, floats or strings into a
        # token receipt. Preserve a valid measured overrun as an error row.
        answer_tokens = token_count(out["answer_tokens"], "answer tokens")
        if answer_tokens > answer_budget:
            raise ValueError("answer token budget exceeded")
        abstained = out["abstained"]
        if type(abstained) is not bool:
            raise ValueError("abstained must be bool")
        if not isinstance(out["text"], str) or not isinstance(out["citations"], list):
            raise ValueError("answer text and citations must be string and list")
        text = "" if abstained else out["text"].strip()
        citations = [] if abstained else bind_citations(out["citations"], docs, context)
        if not abstained and not text:
            raise ValueError("empty non-abstention")
        status, answer = "ok", {"text": text, "abstained": abstained, "citations": citations}
    except Exception as exc:  # noqa: BLE001 - every failure is recorded, never skipped
        print(f"generation error {row.get('query_id')}: {type(exc).__name__}: {exc}", file=sys.stderr)
        status, answer = "error", {"text": "", "abstained": True, "citations": []}
    return {
        "query_id": row["query_id"], "status": status, "protocol_sha256": row["protocol_sha256"],
        "ranking": row["ranking"], "context_doc_ids": context, "answer": answer,
        "latency_ms": base_latency + (time.perf_counter() - t0) * 1000.0,
        "context_tokens": ctx_tokens, "answer_tokens": answer_tokens,
        "embedding_tokens": int(row.get("embedding_tokens", 0)),
    }


def run(retrieval, queries, corpus, backend, k, context_budget, answer_budget):
    validate_limits(k, context_budget, answer_budget)
    qmap = {q["id"]: q for q in queries}
    docs = {d["id"]: d for d in corpus}
    return [run_one(r, qmap[r["query_id"]], docs, backend, k, context_budget, answer_budget) for r in retrieval]


def load_backend(spec: str):
    module, _, factory = spec.partition(":")
    return getattr(importlib.import_module(module), factory or "make_backend")()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--retrieval", type=Path, required=True)
    p.add_argument("--queries", type=Path, required=True)
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--backend", required=True, help="module:factory returning a pinned backend")
    p.add_argument("--k", type=int, default=10)
    p.add_argument("--context-tokens", type=int, default=3072)
    p.add_argument("--answer-tokens", type=int, default=256)
    a = p.parse_args()
    rows = run(read_jsonl(a.retrieval), read_jsonl(a.queries), read_jsonl(a.corpus),
               load_backend(a.backend), a.k, a.context_tokens, a.answer_tokens)
    for row in rows:
        sys.stdout.write(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
