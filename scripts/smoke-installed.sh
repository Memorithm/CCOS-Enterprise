#!/usr/bin/env bash
# Exercise an installed copy exactly as a new operator would.
#
# Usage: scripts/smoke-installed.sh COMMAND [ARG...]
#   COMMAND runs `ccos-enterprise`, e.g. an extracted binary or `docker run ...`.
#   WORK (default: a new temporary directory) is where the host side of the test
#   lives; VIEW (default: $WORK) is the same directory as COMMAND sees it.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: $0 COMMAND [ARG...]" >&2; exit 2; }
work="${WORK:-$(mktemp -d)}"
view="${VIEW:-$work}"
run() { "${COMMAND[@]}" "$@"; }
COMMAND=("$@")

mkdir -p "$work/docs"
printf 'Refunds are accepted within thirty days.\n' > "$work/docs/refunds.txt"

ask() {
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_document_recall","arguments":{"query":"refunds"}}}' |
    run serve --home "$1"
}
expect() {
  if ! grep -q -- "$1" <<< "$2"; then
    printf 'smoke test: expected %s in:\n%s\n' "$1" "$2" >&2
    exit 1
  fi
}

run init --home "$view/home" --org acme --tenant support --actor assistant
run documents import "$view/docs" --home "$view/home" --verify --reason "smoke test"
expect 'thirty days' "$(ask "$view/home")"
run doctor --home "$view/home"
run backup --home "$view/home" --to "$view/backups"
run backup-verify --from "$view/backups" --tenant support
run restore --home "$view/restored" --from "$view/backups" --tenant support
expect 'thirty days' "$(ask "$view/restored")"
echo "smoke test passed"
