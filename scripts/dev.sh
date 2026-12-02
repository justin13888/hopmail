#!/usr/bin/env bash
# Prepares .dev/ for compose.dev.yaml, once: a test PKI, the drain's key, the OIDC secret.
# Delete .dev/ to start over.
set -euo pipefail
cd "$(dirname "$0")/.."

state=.dev
[[ -f $state/drain.pub ]] && exit 0
mkdir -p "$state/pki" "$state/relay"

pki=$state/pki
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=hopmail dev CA" -keyout "$pki/ca.key" -out "$pki/ca.crt" 2>/dev/null
for name in relay drain; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$name" -keyout "$pki/$name.key" -out "$pki/$name.csr" 2>/dev/null
  openssl x509 -req -in "$pki/$name.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -days 365 \
    -extfile <(printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth') \
    -out "$pki/$name.crt" 2>/dev/null
  rm "$pki/$name.csr"
done

printf 'dev-secret\n' >"$state/oidc-secret"
cargo run -q -p hopmail-drain -- keygen --out "$state/drain.key" >"$state/drain.pub"
echo "dev: wrote $state/ (delete it to regenerate)"
