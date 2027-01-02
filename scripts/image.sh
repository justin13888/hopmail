#!/usr/bin/env bash
# The server's image, used as docs/operate/deploy-server.md says: a root key made beforehand, a first
# start beside a server that waits (as in a cluster) and one on its own (as with Podman), an account,
# a delivery over LMTP, reading it over IMAP and asking JMAP for its session. Neither key may reach a
# container's log.
#
#   scripts/image.sh           builds the image, then checks it
#   scripts/image.sh <image>   checks that one
set -euo pipefail
cd "$(dirname "$0")/.."

image=${1:-localhost/hopmail-server:dev}
[[ $# -gt 0 ]] || podman build -f Containerfile --target server -t "$image" .

name=hopmail-image-check-$$
dir=$(mktemp -d)
cleanup() {
  podman rm -f -t 0 -i "$name" "$name-alone" >/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT
fail() {
  echo "image: $1" >&2
  podman logs "$name" >&2 || true
  exit 1
}

# Only the binary, as nobody in particular.
[[ $(podman image inspect --format '{{.Config.User}}' "$image") == 65532:65532 ]] || fail "it isn't uid 65532"
podman create --name "$name" "$image" >/dev/null
files=$(podman export "$name" | tar -t)
podman rm "$name" >/dev/null
grep -qx 'usr/local/bin/hopmail-server' <<<"$files" || fail "its files can't be listed"
if shells=$(grep -E '(^|/)(sh|ash|bash|dash|zsh|busybox)$' <<<"$files"); then fail "there's a shell: $shells"; fi

# A volume to be, and everything that's mounted beside it.
prepare() {
  mkdir -p "$1"/{keys,tls,volume}
  cp examples/server.toml "$1/server.toml"
  cp "$dir"/{tls.crt,tls.key,service-ca.crt} "$1/tls/"
}
openssl req -x509 -newkey ed25519 -nodes -subj /CN=check -keyout "$dir/ca.key" -out "$dir/service-ca.crt" 2>/dev/null
sign() {
  openssl req -x509 -CA "$dir/service-ca.crt" -CAkey "$dir/ca.key" -newkey ed25519 -nodes -subj "/CN=$1" \
    -addext "subjectAltName=DNS:$1" -addext basicConstraints=critical,CA:FALSE \
    -keyout "$dir/$2.key" -out "$dir/$2.crt" 2>/dev/null
}
sign mail.example.org tls
sign edge.example.org edge
prepare "$dir/beside"
prepare "$dir/alone"

confined=("--userns=keep-id:uid=65532,gid=65532" --read-only --read-only-tmpfs=false --cap-drop=all
  --security-opt=no-new-privileges)
# With the files in directory $1, and the arguments that follow.
server() {
  local at=$1
  shift
  podman run "${confined[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=0 --tmpfs /run/hopmail:mode=1777 \
    -v "$at/server.toml:/etc/hopmail/server.toml:ro,Z" -v "$at/tls:/etc/hopmail/tls:ro,Z" \
    -v "$at/keys:/etc/hopmail/keys:ro,Z" -v "$at/volume:/var/lib/hopmail:Z" "$@"
}
root_key() {
  podman run --rm "${confined[@]}" --network=none -v "$1/keys:/keys:Z" "$image" root-key --out /keys/root.key
}
# Runs an `init`, writes down the recovery key it shows, and types it back.
recovery=
init() {
  local line pid in out
  recovery=
  coproc INIT { "$@" 2>&1; }
  # shellcheck disable=SC2153 # the coprocess sets it
  pid=$INIT_PID
  exec {out}<&"${INIT[0]}" {in}>&"${INIT[1]}"
  while IFS= read -r line <&"$out"; do
    if [[ $line == HOPRECOVERY1-* ]]; then
      recovery=$line
      break
    fi
    echo "$line"
  done
  [[ -n $recovery ]] || fail "\`init\` showed no recovery key"
  printf '\n%s\n' "$recovery" >&"$in"
  cat <&"$out"
  exec {out}<&- {in}>&-
  wait "$pid" || fail "\`init\` failed"
}
# What the operations listener answers to GET /$1.
ops() {
  curl -s -o /dev/null -w '%{http_code}' "http://$(podman port "$name" 9092/tcp)/$1" || true
}
becomes() {
  for _ in {1..60}; do
    [[ $(ops readyz) == "$1" ]] && return
    [[ $(podman inspect --format '{{.State.Running}}' "$name") == true ]] || fail "the server ended"
    sleep 1
  done
  fail "/readyz doesn't become $1"
}
no_keys_in() {
  local root
  root=$(<"$1/keys/root.key")
  for secret in HOPRECOVERY1- HOPROOT1- "${recovery#*-}" "${root#*-}"; do
    if grep -qF -- "$secret" <<<"$2"; then fail "a key is in the log"; fi
  done
}

echo "image: first start beside a server that waits"
root_key "$dir/beside"
if root_key "$dir/beside" 2>/dev/null; then fail "a root key was written over another"; fi
before=$(sha256sum "$dir/beside/keys/root.key")
server "$dir/beside" -d --name "$name" \
  -p 127.0.0.1::9092 -p 127.0.0.1::993 -p 127.0.0.1::443 -p 127.0.0.1::24 "$image" >/dev/null
becomes 503
[[ $(ops healthz) == 204 ]] || fail "it isn't healthy while it waits"
init podman exec -i "$name" hopmail-server init
becomes 204
[[ $(sha256sum "$dir/beside/keys/root.key") == "$before" ]] || fail "the root key was changed"

podman exec "$name" hopmail-server account add ada ada@example.org
password=$(podman exec "$name" hopmail-server password add ada laptop)
printf '%s\r\n' 'LHLO edge.example.org' 'MAIL FROM:<bob@shop.example>' 'RCPT TO:<ada@example.org>' \
  DATA 'Subject: It works' '' 'Hello, Ada.' . QUIT |
  openssl s_client -quiet -connect "$(podman port "$name" 24/tcp)" -cert "$dir/edge.crt" \
    -key "$dir/edge.key" -CAfile "$dir/service-ca.crt" 2>/dev/null
mail() {
  local at
  at=$(podman port "$name" 993/tcp)
  curl -sS --cacert "$dir/service-ca.crt" --connect-to "::127.0.0.1:" --user "ada@example.org:$password" \
    "imaps://mail.example.org:${at##*:}/INBOX;MAILINDEX=1"
}
[[ $(mail) == *'Hello, Ada.'* ]] || fail "the message can't be read"
at=$(podman port "$name" 443/tcp)
session=$(curl -sS --cacert "$dir/service-ca.crt" --connect-to "::127.0.0.1:${at##*:}" \
  --user "ada@example.org:$password" https://mail.example.org/.well-known/jmap)
[[ $session == *'"urn:ietf:params:jmap:mail"'* ]] || fail "JMAP doesn't answer"
podman restart "$name" >/dev/null
becomes 204
[[ $(mail) == *'Hello, Ada.'* ]] || fail "the message is gone after a restart"
log=$(podman logs "$name" 2>&1)
# That the log can be read at all.
[[ $log == *"there's no volume here"* ]] || fail "the log doesn't say what to do"
no_keys_in "$dir/beside" "$log"

echo "image: first start on its own"
root_key "$dir/alone"
init server "$dir/alone" -i --name "$name-alone" --log-driver=none "$image" init
if log=$(podman logs "$name-alone" 2>&1); then fail "the container of \`init\` has a log"; fi
no_keys_in "$dir/alone" "$log"
podman rm -f -t 0 "$name" >/dev/null
server "$dir/alone" -d --name "$name" -p 127.0.0.1::9092 "$image" >/dev/null
becomes 204
echo "image: ok"
