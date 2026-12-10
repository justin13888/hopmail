#!/usr/bin/env bash
# The web UI's build, and its CI check.
#
#   scripts/web.sh build   regenerate the API types and rebuild crates/hopmail-relay/web-dist
#   scripts/web.sh check   lint, type-check, test, rebuild, and fail if anything committed is stale
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-build}"
pnpm -C web install --frozen-lockfile
pnpm -C web run gen
case "$mode" in
  build)
    pnpm -C web run build
    ;;
  check)
    pnpm -C web run lint
    pnpm -C web run typecheck
    pnpm -C web run test
    pnpm -C web run build
    # Both are generated and committed: the types from openapi/, the bundle from web/.
    if ! git diff --exit-code --stat -- web/src/api.gen.ts crates/hopmail-relay/web-dist; then
      echo "web: generated files are stale; run 'mise run web:build' and commit" >&2
      exit 1
    fi
    if [[ -n "$(git ls-files --others --exclude-standard -- crates/hopmail-relay/web-dist)" ]]; then
      echo "web: web-dist has uncommitted files; run 'mise run web:build' and commit" >&2
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 build|check" >&2
    exit 2
    ;;
esac
