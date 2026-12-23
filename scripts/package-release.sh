#!/usr/bin/env bash
# Build a relocatable archive of the two installed programs. Publishes nothing.
#
# Usage: scripts/package-release.sh [OUTPUT_DIR]   (default: dist)
set -euo pipefail
cd "$(dirname "$0")/.."

output="${1:-dist}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
target_dir="$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
host="$(rustc -vV | sed -n 's/^host: //p')"

cargo build --release --locked -p ccos-enterprise-mcp \
  --bin ccos-enterprise --bin ccos-enterprise-mcp-server

version="$("$target_dir/release/ccos-enterprise" version | cut -d' ' -f2)"
name="ccos-enterprise-$version-$host"
staging="$(mktemp -d)"
trap 'rm -rf -- "$staging"' EXIT
root="$staging/$name"

install -d "$root/bin" "$root/docs"
install -m 0755 "$target_dir/release/ccos-enterprise" \
  "$target_dir/release/ccos-enterprise-mcp-server" "$root/bin/"
install -m 0644 docs/DEPLOYMENT.md docs/QUICKSTART.md "$root/docs/"
install -m 0644 LICENSE.md LICENSING.md "$root/"
python3 scripts/third-party-notices.py ccos-enterprise-mcp > "$root/THIRD-PARTY-NOTICES.txt"
{
  echo "version: $version"
  echo "target: $host"
  echo "commit: $(git rev-parse HEAD)"
  echo "modified: $([ -z "$(git status --porcelain)" ] && echo no || echo yes)"
  echo "rustc: $(rustc --version)"
} > "$root/BUILD-INFO.txt"

tar -C "$staging" --sort=name --owner=0 --group=0 --numeric-owner \
  -czf "$output/$name.tar.gz" "$name"
(cd "$output" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$output/$name.tar.gz"
