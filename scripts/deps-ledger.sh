#!/usr/bin/env bash
# Every direct dependency (Cargo and pnpm) has a row in DEPENDENCIES.md, and every row there
# names a dependency still in use.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import json, re, subprocess, sys

meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"]))
rust = {d["name"] for p in meta["packages"] for d in p["dependencies"] if not d.get("path")}
# The web workspace: the UI's own package, and web/gen/'s for the API type generator.
web = set()
for path in ("web/package.json", "web/gen/package.json"):
    pkg = json.load(open(path))
    web |= set(pkg.get("dependencies", {})) | set(pkg.get("devDependencies", {}))

doc = open("DEPENDENCIES.md").read()
sections = re.split(r"^## ", doc, flags=re.M)
def rows(title):
    body = next(s for s in sections if s.startswith(title))
    body = body.split("### Considered and rejected")[0]
    return {m for m in re.findall(r"^\| ([^ |]+) \|", body, flags=re.M)} - {"Crate", "Package"}

bad = False
for what, used, listed in (("Rust", rust, rows("Rust")), ("Web UI", web, rows("Web UI"))):
    for n in sorted(used - listed):
        print(f"DEPENDENCIES.md: {what}: `{n}` is a dependency with no row"); bad = True
    for n in sorted(listed - used):
        print(f"DEPENDENCIES.md: {what}: `{n}` has a row but isn't a dependency"); bad = True
sys.exit(1 if bad else 0)
PY
