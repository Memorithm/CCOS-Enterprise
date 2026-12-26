#!/usr/bin/env bash
# Fixed-size examples. Verify completion and structural results, never timings.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(realpath -m "${CARGO_TARGET_DIR:-$PWD/target}/release/examples")
cargo build --locked --release -p ccos-core --example ingest_profile \
    --example recall_latency --example causal_flash_scaling --example bench_compress

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
run_example() {
    echo "Checking $1"
    timeout -k 5s 120s env -i HOME="$work" TMPDIR="$work" "$bin/$1" > "$1"
}

# Both the eager and the batch resolver must reach the largest input.
run_example ingest_profile
awk '$1 == 600 { rows++ } END { exit rows != 2 }' ingest_profile

# Five recall strategies, with one result each at the largest size.
run_example recall_latency
awk '$1 == 2000 && NF == 6 { complete = 1 } END { exit !complete }' recall_latency

# Growing the disconnected chain must leave the five-node cone unchanged.
run_example causal_flash_scaling
awk '$1 ~ /^[0-9]+$/ { if ($5 != 5) bad = 1; rows++ }
     END { exit bad || rows != 4 }' causal_flash_scaling

run_example bench_compress
grep -Fq 'tuned config:' bench_compress
grep -Eq '^[[:space:]]+min_chars=[0-9]+$' bench_compress
