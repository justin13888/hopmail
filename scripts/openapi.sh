#!/usr/bin/env bash
# Writes openapi/{public,drain,push}.openapi.json from the code, or with --check fails if a
# committed one differs.
set -euo pipefail
cd "$(dirname "$0")/.."

check=false
[[ "${1:-}" == "--check" ]] && check=true

cargo build --quiet --locked -p hopmail
bin=target/debug/hopmail
mkdir -p openapi
status=0
for api in public drain push; do
  out="openapi/$api.openapi.json"
  if $check; then
    if ! "$bin" openapi "$api" | diff -u "$out" -; then
      echo "openapi: $out is stale; run 'mise run openapi'" >&2
      status=1
    fi
  else
    "$bin" openapi "$api" > "$out"
  fi
done
exit "$status"
