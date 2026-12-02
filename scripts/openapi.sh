#!/usr/bin/env bash
# Writes openapi/public.openapi.json from the code, or with --check fails if the committed one
# differs.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --quiet --locked -p hopmail-relay
mkdir -p openapi
out=openapi/public.openapi.json
if [[ "${1:-}" == "--check" ]]; then
  if ! target/debug/hopmail-relay openapi | diff -u "$out" -; then
    echo "openapi: $out is stale; run 'mise run openapi'" >&2
    exit 1
  fi
else
  target/debug/hopmail-relay openapi >"$out"
fi
