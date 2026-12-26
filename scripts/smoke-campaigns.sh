#!/usr/bin/env bash
# Keep campaign smoke inputs synthetic, local and independent of user state.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bin=$(realpath -m "${CARGO_TARGET_DIR:-$PWD/target}/debug/examples")

# Type-check the historical campaigns and resource-intensive examples, too.
# Their frozen corpora, output models and timing parameters are not CI inputs.
cargo check --locked --examples -p ccos-core -p ccos-enterprise-docmemory
cargo build --locked -p ccos-core --features license,license-pq,neural-embed \
    --example beir_campaign --example beir_campaign_v2 --example neural_vs_lsa \
    --example license_sign --example license_sign_pq --example scirust_vs_rag_crux --example replay_batch_crux
cargo build --locked -p ccos-dense-encoder --example beir_campaign_v3
cargo build --locked -p ccos-enterprise-sml-retrieval --features sml-backend --example beir_sml_icm5

cd "$work"
mkdir -p beir/qrels
printf '%s\n' '{"_id":"d1","text":"lighthouse shines at Brest in Brittany"}' \
              '{"_id":"d2","text":"train station in Lyon"}' > beir/corpus.jsonl
printf '%s\n' '{"_id":"q1","text":"lighthouse Brest"}' > beir/queries.jsonl
printf 'query-id\tcorpus-id\tscore\nq1\td1\t1\n' > beir/qrels/test.tsv

# No inherited signing seeds, service configuration or real embedder endpoint.
# Reject a timeout, a panic, a missing binary and a wrong diagnostic separately.
probe() {
    local expected=$1 marker=$2 program=$3 status=0 deadline=30s
    shift 3
    echo "Checking $program"
    if [[ $program == replay_batch_crux ]]; then deadline=120s; fi
    timeout "$deadline" env -i HOME="$work" TMPDIR="$work" CCOS_EMBED_ENDPOINT=disabled://offline \
        "$bin/$program" "$@" >stdout 2>stderr || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq -- "$marker" stdout stderr; then
        echo "$program: expected status $expected and '$marker', got status $status" >&2
        exit 1
    fi
}
for program in beir_campaign beir_campaign_v2 beir_sml_icm5; do
    probe 0 'docs=2 judged_queries=1' "$program" "$work/beir"
    grep -q $'^q1\t1\\.000000\t' stdout
    grep -Fq 'superiority_claim: false' stdout
done
# The dense campaign must stop before loading a model. Empty argv selects the
# usage branch of the vendor utilities, before either keygen or signing.
probe 1 'usage: beir_campaign_v3 <beir-dir> <model-dir>' beir_campaign_v3
for program in license_sign license_sign_pq; do
    probe 2 "usage: $program keygen | sign" "$program"
    test ! -s stdout
done
probe 0 'neural row skipped' neural_vs_lsa
grep -Fq 'LSA (deterministic)' stdout
grep -Fq 'egress refused' stderr
probe 0 'precision@1 (authoritative first)' scirust_vs_rag_crux
# The last case asserts matching node and edge counts before printing its summary.
probe 0 'replay == live' replay_batch_crux
