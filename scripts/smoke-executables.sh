#!/usr/bin/env bash
# Run only offline, bounded examples. No signing, model, input corpus or live service.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
bin=$(realpath -m "$CARGO_TARGET_DIR/debug")

# The runtime is intentionally opt-in. Test both sides of that Cargo contract.
cargo tree --locked -p ccos-core --depth 1 -e normal --prefix none > "$work/default"
cargo tree --locked -p ccos-core --features slhav2 --depth 1 -e normal --prefix none > "$work/opt-in"
if grep -q '^ccos-memory-runtime ' "$work/default"; then
    echo 'Default Core unexpectedly depends on ccos-memory-runtime' >&2
    exit 1
fi
grep '^ccos-memory-runtime ' "$work/opt-in"
cargo run --locked -p ccos-memory-runtime --example slha_backend

# Check the actual Core consumer with and without the optional runtime.
cargo build --locked -p ccos-core --bin ccos --features llm,slhav2
timeout 15s env -i PATH="$PATH" HOME="$work" "$bin/ccos" doctor > "$work/doctor-on"
grep -F 'runtime compression cycle passed' "$work/doctor-on"

# These examples use embedded fixtures or read Core's own src/ directory.
examples=(
    --example call_crux
    --example centrality_retention
    --example conflict_of_origins
    --example contradiction_crux
    --example data_flow_crux
    --example decay_crux
    --example eigencentrality_retention
    --example embed_ranking
    --example fair_context_retrieval
    --example flagship
    --example identifier_recall
    --example injection_redteam
    --example lsa_rerank
    --example method_crux
    --example node_lifecycle
    --example octasoma_semantic
    --example parse_accuracy
    --example pillar_ranking
    --example propagation_crux
    --example pure_retrieval_vs_rag
    --example rag_crux
    --example recall_eval
    --example resolution_coverage
    --example retrieval_improvement
    --example semantic_retrieval_crux
    --example spectral_regions
    --example sync_crux
    --example temporal_tensor_crux
    --example time_travel
)
cargo build --locked -p ccos-core --features llm,octasoma --bin ccos --bin ccos-migrate "${examples[@]}"
timeout 15s env -i PATH="$PATH" HOME="$work" "$bin/ccos" doctor > "$work/doctor-off"
grep -F 'deployment self-check' "$work/doctor-off"
if grep -Fq 'runtime compression cycle passed' "$work/doctor-off"; then
    echo 'Unexpected memory runtime in the non-slhav2 CLI' >&2
    exit 1
fi
cargo build --locked -p ccos-enterprise-mcp -p ccos-license-server \
    --bin ccos-enterprise --bin ccos-enterprise-gen-token --bin ccos-sml-a8-worker \
    --bin ccos-license-admin --bin ccos-license-server

# Check the actual status and diagnostic. A build failure or timeout cannot pass.
probe() {
    local expected=$1 marker=$2 program=$3 status=0
    shift 3
    echo "Checking $program $*"
    timeout 15s env -i PATH="$PATH" HOME="$work" "$bin/$program" "$@" > "$work/result" 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq -- "$marker" "$work/result"; then
        cat "$work/result" >&2
        echo "Expected status $expected and '$marker', got status $status" >&2
        exit 1
    fi
}
(
    cd "$work"
    probe 0 'ccos [COMMAND]' ccos --help
    probe 0 'ccos-migrate --bundle' ccos-migrate --help
    probe 0 'usage: ccos-enterprise ' ccos-enterprise --help
    probe 0 'ccos-license-server ' ccos-license-server --help
    # The token CLI returns its usage via the error path, before handling a seed.
    probe 1 'usage: ccos-enterprise-gen-token' ccos-enterprise-gen-token --help
    # These tools have no help switch. Refuse missing prerequisites before any IO.
    probe 2 'error: --vault <vault.json> is required' ccos-license-admin list
    probe 1 'CCOS A8 bridge: missing worker manifest' ccos-sml-a8-worker
)

# Keep a small, real cross-file graph. Timings and scores from these ten
# source files are smoke evidence only. Keep the checkout read-only at run time.
mkdir "$work/src"
cp core/src/{lib,parser,compressor,conformal,lsa,embeddings,drift,guard,event_log,hashing_tokenizer}.rs "$work/src/"
cd "$work"
for ((i = 1; i < ${#examples[@]}; i += 2)); do
    name=${examples[i]}
    echo "Running $name"
    timeout 120s env -i PATH="$PATH" HOME="$work" "$bin/examples/$name" > "$work/output"
    test -s "$work/output"
done
