#!/usr/bin/env bash
# Starts compose.dev.yaml, with everything a first message and a sign-in need, and prints how.
# `mise run dev` builds the images and runs this. State is in .dev/: each step makes only what's
# missing there, and the configs are written again each time, from dev/*.toml.
#
#   scripts/dev.sh                     the drain delivers to hopmail-server
#   DEV_DRAIN=mailpit scripts/dev.sh   the drain delivers to Mailpit
#   scripts/dev.sh reset               removes this checkout's containers and .dev/, mail included
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
export PODMAN_COMPOSE_WARNING_LOGS=false

if [[ ${1-} == reset ]]; then
  # Newest first and one by one, since podman removes none that another depends on.
  podman ps -aq --sort created --filter "label=com.docker.compose.project.working_dir=$(pwd -P)" |
    tac | xargs -rn1 podman rm -f >/dev/null
  rm -rf .dev
  echo "dev: removed the containers and .dev/"
  exit
fi

by_hand="podman compose -f '$PWD/compose.dev.yaml'" # works from any directory
compose() { podman compose -f compose.dev.yaml "$@"; }
program() { podman run --rm --network=none --user 0:0 -v ./.dev:/state:z "localhost/hopmail-$1:dev" "${@:2}"; }
ready() { curl -fsS --retry 60 --retry-delay 1 --retry-all-errors -o /dev/null "http://127.0.0.1:$1" 2>/dev/null; }
fail() {
  echo "dev: $1. The logs: $by_hand logs" >&2
  exit 1
}

mkdir -p .dev/{relay,tls,server/keys,server/volume}
# A run cut short can leave a key file that's there and empty.
find .dev -name '*.key' -empty -delete
printf 'dev-secret\n' >.dev/oidc-secret
[[ -f .dev/relay-directory.key ]] || program relay directory-key --out /state/relay-directory.key
if [[ ! -s .dev/drain.pub ]]; then
  rm -f .dev/drain.key
  program drain keygen --out /state/drain.key >.dev/drain.pub
fi

# The CA signs these two and is gone, so trusting it in a mail client risks nothing later.
if [[ ! -f .dev/tls/ca.crt ]]; then
  [[ $(openssl version) =~ ^OpenSSL\ ([3-9]|[1-9][0-9]) ]] || fail "making certificates needs OpenSSL 3 or newer"
  certificate() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 "$@" 2>/dev/null; }
  ca=$(mktemp -d)
  trap 'rm -rf "$ca"' EXIT
  certificate -subj "/CN=hopmail dev" -addext keyUsage=critical,keyCertSign -keyout "$ca/ca.key" -out .dev/tls/ca.new
  signed() {
    certificate -CA .dev/tls/ca.new -CAkey "$ca/ca.key" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" \
      -addext basicConstraints=critical,CA:FALSE -keyout ".dev/tls/$2.key" -out ".dev/tls/$2.crt"
  }
  signed localhost server
  signed mx.localhost drain
  mv .dev/tls/ca.new .dev/tls/ca.crt
fi

# These print the public key of the one that's there already.
relay_key=$(program relay link-key --out /state/relay-link.key)
drain_key=$(program drain link-key --out /state/drain-link.key)
deliver='&' inbox="there"
if [[ ${DEV_DRAIN-} == mailpit ]]; then
  deliver='deliver = { smtp = "127.0.0.1:1025" }' inbox="in Mailpit, http://127.0.0.1:8025"
fi
for config in relay drain server; do
  sed -e "s|@RELAY_LINK_KEY@|$relay_key|" -e "s|@DRAIN_LINK_KEY@|$drain_key|" -e "s|^deliver = .*|$deliver|" \
    "dev/$config.toml" >".dev/$config.toml"
done

compose up --detach --force-recreate

if [[ ! -f .dev/server/volume/FORMAT ]]; then
  ready 9092/healthz || fail "hopmail-server doesn't start"
  rm -f .dev/typed
  mkfifo .dev/typed
  # Types the recovery key back. It's kept for hopmail-reader: a real one never belongs on the disk.
  # shellcheck disable=SC2094 # it's a pipe
  compose exec -T server hopmail-server init <.dev/typed | {
    exec 3>.dev/typed
    while IFS= read -r line; do
      [[ $line == HOPRECOVERY1-* ]] || continue
      printf '%s\n' "$line" >.dev/server/recovery.key
      printf '\n%s\n' "$line" >&3
    done
  }
  rm .dev/typed
fi
ready 9092/readyz || fail "hopmail-server isn't ready"
ready 9090/readyz || fail "hopmail-relay isn't ready"
ready 9091/healthz || fail "hopmail-drain doesn't start"

server() { compose exec -T server hopmail-server "$@"; }
relay() { compose exec -T relay hopmail-relay "$@"; }
accounts=$(server account list)
[[ $accounts == *me@example.test* ]] || server account add me me@example.test
if [[ ! -s .dev/server/password ]]; then
  password=$(server password add me dev)
  printf '%s\n' "$password" >.dev/server/password
fi
relay user add me >/dev/null
# It stays taken, whoever owns it and whatever became of it.
said=$(relay alias add --user local:me shop@example.test 2>&1) || [[ $said == *"is taken"* ]] || fail "$said"

cat <<EOF

hopmail is up.

  IMAP       localhost, port 10993, SSL/TLS, normal password
  User       me@example.test
  Password   $(<.dev/server/password)
  Trust      $PWD/.dev/tls/ca.crt

Mail to shop@example.test arrives $inbox. Send some:

  printf 'From: bob@shop.example\nSubject: It works\n\nHello.\n' | curl -sS --crlf -T - smtp://127.0.0.1:2525 --mail-from bob@shop.example --mail-rcpt shop@example.test

Logs    $by_hand logs -f
Stop    $by_hand stop
Forget  mise run dev:reset   (deletes the mail too)
EOF
