#!/usr/bin/env bash
# Render docs/diagrams/*.d2 to SVG next to each source, with one theme and layout for all.
# `--check` renders to a temporary directory and fails if any committed SVG differs.
set -euo pipefail
cd "$(dirname "$0")/.."

check=false
[[ "${1:-}" == "--check" ]] && check=true
out_dir=docs/diagrams
if $check; then out_dir="$(mktemp -d)"; trap 'rm -rf "$out_dir"' EXIT; fi

status=0
for src in docs/diagrams/*.d2; do
  name="$(basename "$src" .d2)"
  # Theme 0 (neutral) as the base; colours come from the classes in each source. ELK gives
  # straighter, more structured edges than dagre. Fonts are embedded, so GitHub renders it as-is.
  d2 --layout elk --theme 0 --pad 24 --omit-version "$src" "$out_dir/$name.svg" >/dev/null 2>&1
  chmod 644 "$out_dir/$name.svg"
  if $check && ! cmp -s "$out_dir/$name.svg" "docs/diagrams/$name.svg"; then
    echo "diagrams: docs/diagrams/$name.svg is stale; run \`mise run diagrams\`" >&2
    status=1
  fi
done
exit $status
