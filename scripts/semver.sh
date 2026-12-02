#!/usr/bin/env bash
# cargo-semver-checks against the last release on crates.io, for each published crate. Crates not
# yet on crates.io are skipped: there's nothing to compare with.
set -euo pipefail
cd "$(dirname "$0")/.."

for crate in hopmail-core hopmail-queue hopmail-drain; do
  if ! curl -fsS -o /dev/null -A "hopmail-ci (semver check)" "https://crates.io/api/v1/crates/$crate"; then
    echo "semver: $crate isn't on crates.io yet; skipped"
    continue
  fi
  cargo semver-checks check-release -p "$crate"
done
