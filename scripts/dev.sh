#!/usr/bin/env bash
# Prepares .dev/ for compose.dev.yaml, once: the sealing key, both link keys, the OIDC secret,
# and the two configs, from dev/*.toml with the link keys filled in. Delete .dev/ to start over.
set -euo pipefail
cd "$(dirname "$0")/.."

state=.dev
[[ -f $state/drain.pub ]] && exit 0
mkdir -p "$state/relay"

printf 'dev-secret\n' >"$state/oidc-secret"
relay_key=$(cargo run -q -p hopmail-relay -- link-key --out "$state/relay-link.key")
cargo run -q -p hopmail-relay -- directory-key --out "$state/relay-directory.key"
drain_key=$(cargo run -q -p hopmail-drain -- link-key --out "$state/drain-link.key")
for side in relay drain; do
  sed -e "s|@RELAY_LINK_KEY@|$relay_key|" -e "s|@DRAIN_LINK_KEY@|$drain_key|" \
    "dev/$side.toml" >"$state/$side.toml"
done
cargo run -q -p hopmail-drain -- keygen --out "$state/drain.key" >"$state/drain.pub"
echo "dev: wrote $state/ (delete it to regenerate)"
