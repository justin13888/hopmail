#!/usr/bin/env bash
# Starts three machines and installs hopmail on them as a person would: with the commands and values
# of docs/operate/deploy-edge.md and docs/operate/deploy-server.md, by Flux. cluster/build.sh comes first.
#
#   cluster/install.sh <run>    <run> is a new directory, which then holds all there is to the run:
#                               disks, logs, keys, and lab.json for the program `cluster`
#
# It leaves the container of the machines running, under the name in lab.json.
set -euo pipefail
run=$(realpath -m "$1")
cd "$(dirname "$0")/.."

out=$PWD/target/cluster
version=0.0.0-cluster.1
name=hopmail-cluster-$(basename "$run")
mkdir -p "$run"/{assets,pack,keys}

say() { echo "cluster: $*"; }
fail() {
  say "$*" >&2
  exit 1
}
machine() { podman exec -i "$name" machine "$@" </dev/null; }
given() { podman exec -i "$name" machine "$@"; }
relay() { machine ssh relay "$*"; }
private() { machine ssh server "$*"; }
# Asks until it's so: a limit in seconds, what's waited for, and the command that says so.
wait_for() {
  local until=$((SECONDS + $1)) what=$2 answer
  shift 2
  until answer=$("$@" 2>&1); do
    ((SECONDS < until)) || fail "waited in vain for $what: $(tail -n 5 <<<"$answer")"
    sleep 2
  done
  say "$what: after ${SECONDS}s"
}

say "starting three machines"
cp --reflink=auto "$out/assets/alpine.qcow2" "$run/assets/"
ssh-keygen -q -t ed25519 -N '' -C cluster -f "$run/ssh"
openssl rand -hex 24 >"$run/pack/token"
cp --reflink=auto "$run/ssh.pub" cluster/guest/setup.sh "$out/assets/k3s" "$out/assets/k3s-airgap-images-amd64.tar.zst" "$run/pack/"
# No root on the host, no privileges and no network: only the device that makes them fast.
podman run -d --init --name "$name" --label org.hopmail.cluster=machines \
  --label "org.hopmail.cluster.checkout=$PWD" --network none --device /dev/kvm \
  -v "$run:/work:z" -v "$out/registry:/var/lib/registry:z" localhost/hopmail-cluster-machines >/dev/null
podman exec "$name" sh -c 'truncate -s 400M /work/assets.raw && mkfs.ext4 -q -L assets -d /work/pack /work/assets.raw'
rm -r "$run/pack"
for each in relay server drain; do
  machine make "$each"
  machine start "$each"
done
ready() { [[ $(machine ssh "$1" k3s kubectl get nodes --no-headers 2>/dev/null | awk '$2 == "Ready"' | wc -l) == "$2" ]]; }
wait_for 300 "the relay's cluster" ready relay 1
wait_for 300 "the private cluster, with both nodes" ready server 2
# So that nothing but the drain joins the two sides.
! relay ping -c 1 -W 1 10.9.2.1 >/dev/null 2>&1 || fail "the relay reaches the server's network"

say "installing Flux and the DNS"
# The two controllers that a HelmRelease needs, telling nobody of events.
awk -v RS='---\n' -v ORS='---\n' '
  /\nkind: (Deployment|Service)\n/ && !/\n  name: (source|helm)-controller\n/ { next } { print }
' "$out/assets/flux.yaml" | grep -v -- '- --events-addr=' >"$run/flux.yaml"
for each in relay server; do
  given ssh "$each" k3s kubectl apply --server-side -f - <"$run/flux.yaml" >/dev/null
  given ssh "$each" k3s kubectl apply -f - <cluster/manifests/dns.yaml >/dev/null
  machine ssh "$each" k3s kubectl -n kube-system rollout restart deployment coredns >/dev/null
done

say "making keys and certificates"
keys=$run/keys
binary() {
  podman run --rm --network=none --userns=keep-id:uid=65532,gid=65532 -v "$keys:/keys:z" -w /keys "localhost/hopmail-cluster-$1:clean" "${@:2}"
}
mkdir -p "$keys"/{relay-keys,drain-keys,offline,relay-tls,drain-tls,tls}
binary drain keygen --out drain-keys/drain.key >"$keys/relay-keys/drain.pub"
binary drain keygen --out offline/recovery.key >"$keys/relay-keys/recovery.pub"
drain_key=$(binary drain link-key --out drain-keys/link.key)
relay_key=$(binary relay link-key --out relay-keys/link.key)
binary relay directory-key --out relay-keys/directory.key >/dev/null
cp "$keys"/relay-keys/{drain,recovery}.pub "$keys/drain-keys/"
binary server root-key --out offline/root.key >/dev/null
authority() { openssl req -x509 -newkey ed25519 -nodes -subj "/CN=$1" -keyout "$keys/$1.key" -out "$keys/$1.crt" 2>/dev/null; }
sign() {
  openssl req -x509 -CA "$keys/$1.crt" -CAkey "$keys/$1.key" -newkey ed25519 -nodes -subj "/CN=$2" -days 30 \
    -addext "subjectAltName=DNS:$2" -addext basicConstraints=critical,CA:FALSE \
    -keyout "$keys/$3/tls.key" -out "$keys/$3/tls.crt" 2>/dev/null
}
# One for what the world sees, one for who may deliver.
authority public && authority service
sign public mx.example.org relay-tls
sign public mail.example.org tls
sign service mx.example.org drain-tls
cp "$keys/public.crt" "$keys/drain-tls/ca.crt"
cp "$keys/service.crt" "$keys/tls/service-ca.crt"

send_files() { tar -C "$keys" -c "${@:2}" | given ssh "$1" 'mkdir -p /run/keys && tar -x -C /run/keys'; }
send_files relay relay-keys relay-tls
relay "k3s kubectl create namespace edge &&
  k3s kubectl -n edge create secret generic hopmail-keys --from-file=/run/keys/relay-keys &&
  k3s kubectl -n edge create secret tls hopmail-tls --cert=/run/keys/relay-tls/tls.crt --key=/run/keys/relay-tls/tls.key" >/dev/null
mkdir "$keys/keys" && cp "$keys/offline/root.key" "$keys/keys/"
send_files server drain-keys drain-tls tls keys
private "k3s kubectl create namespace mail &&
  k3s kubectl -n mail create secret generic hopmail-drain-keys --from-file=/run/keys/drain-keys &&
  k3s kubectl -n mail create secret generic hopmail-drain-tls --from-file=/run/keys/drain-tls &&
  k3s kubectl -n mail create secret generic hopmail-root-key --from-file=root.key=/run/keys/keys/root.key &&
  k3s kubectl -n mail create secret tls hopmail-tls --cert=/run/keys/tls/tls.crt --key=/run/keys/tls/tls.key &&
  k3s kubectl -n mail create secret generic hopmail-service-ca --from-file=ca.crt=/run/keys/tls/service-ca.crt" >/dev/null
machine ssh relay rm -r /run/keys
machine ssh server rm -r /run/keys

say "installing hopmail"
# The server's own example, but for where the chart comes from, and its version.
sed "s|url: oci://ghcr.io/|insecure: true\n  url: oci://10.0.2.100:5000/|; s|<version>|$version|" \
  charts/hopmail-server/examples/flux.yaml >"$run/server.yaml"
[[ $(diff charts/hopmail-server/examples/flux.yaml "$run/server.yaml" | grep -c '^>') == 3 ]] || fail "the example for Flux has changed"
# The relay's and the drain's, with what only this test needs. Outside any repository, or git would leave
# out what it thinks is ignored.
cp cluster/manifests/{relay,drain}.yaml "$run/"
GIT_CEILING_DIRECTORIES=$(dirname "$run") git -C "$run" apply "$PWD/cluster/manifests.patch"
[[ $(cat "$run"/{relay,drain}.yaml | grep -c '^  insecure: true$') == 2 ]] || fail "the patch changed nothing"
sed -i "s|<version>|$version|; s|<drain_key>|$drain_key|; s|<relay_key>|$relay_key|" "$run"/{relay,drain}.yaml
apply() {
  # Flux's own types take a moment to be known.
  given ssh "$1" k3s kubectl apply -f - <"$run/$2.yaml" >/dev/null
}
wait_for 180 "Flux on the relay's cluster" apply relay relay
wait_for 180 "Flux on the private cluster" apply server server

# What a URL of the kubelet's probes says: the pod is there, and healthy, before it's ready.
running() { [[ $(private k3s kubectl -n mail get pod hopmail-server-0 -o "'jsonpath={.status.phase} {.status.containerStatuses[0].started}'") == "Running true" ]]; }
wait_for 300 "the server's pod, which waits for its first start" running

say "the first start: typing the recovery key back"
hopmail=(podman exec -i "$name" machine ssh server k3s kubectl -n mail exec -i hopmail-server-0 -- hopmail-server)
coproc INIT { "${hopmail[@]}" init 2>"$run/init.err"; }
# shellcheck disable=SC2153 # the coprocess sets it
pid=$INIT_PID
exec {shown}<&"${INIT[0]}" {typed}>&"${INIT[1]}"
recovery=
while IFS= read -r line <&"$shown"; do
  [[ $line != HOPRECOVERY1-* ]] || { recovery=${line%$'\r'} && break; }
done
[[ -n $recovery ]] || fail "\`init\` showed no recovery key: $(<"$run/init.err")"
printf '\n%s\n' "$recovery" >&"$typed"
cat <&"$shown" >/dev/null
exec {shown}<&- {typed}>&-
wait "$pid" || fail "\`init\` failed: $(<"$run/init.err")"
(umask 077 && printf '%s\n' "$recovery" >"$keys/offline/volume-recovery.key")
pod_ready() {
  [[ $(machine ssh "$1" k3s kubectl -n "$2" get pod "$3" -o "'jsonpath={.status.containerStatuses[0].ready}'") == true ]]
}
wait_for 120 "the server, ready" pod_ready server mail hopmail-server-0

server() { machine ssh server k3s kubectl -n mail exec hopmail-server-0 -- hopmail-server "$@"; }
server account add ada ada@example.org
server account add bob bob@example.org
ada=$(server password add ada cluster)
bob=$(server password add bob cluster)
wait_for 60 "the drain's manifests" apply server drain

wait_for 300 "the relay, ready" pod_ready relay edge mx-relay-0
wait_for 300 "the drain, ready" pod_ready server mail drain-drain-0
admin() { machine ssh relay k3s kubectl -n edge exec mx-relay-0 -- hopmail-relay "$@"; }
admin user add me --target ada@example.org >/dev/null
admin alias add --user local:me shop@example.org >/dev/null
admin alias add --user local:me --target bob@example.org club@example.org >/dev/null
admin alias add --user local:me --target ada@example.org --target bob@example.org both@example.org >/dev/null

# From outside, as a stranger and as a mail program. The server's Service is for the cluster alone, so
# its clients come by way of the node.
service=$(private k3s kubectl -n mail get service hopmail-server -o "'jsonpath={.spec.clusterIP}'")
podman exec -d "$name" machine smtp smtp.sock
podman exec -d "$name" machine forward imap.sock server "$service" 993
podman exec -d "$name" machine forward jmap.sock server "$service" 443

server edge check mx.example.org >"$run/edge-check.eml"

no_keys() {
  local root logs at pod pods
  root=$(<"$keys/offline/root.key")
  for at in server:mail relay:edge; do
    pods=$(machine ssh "${at%:*}" k3s kubectl -n "${at#*:}" get pods -o name)
    [[ -n $pods ]] || fail "there are no pods in ${at#*:}"
    for pod in $pods; do
      logs=$(machine ssh "${at%:*}" k3s kubectl -n "${at#*:}" logs "$pod" --all-containers)
      [[ -n $logs ]] || fail "$pod has no log"
      for secret in HOPRECOVERY1- HOPROOT1- "${recovery#*-}" "${root#*-}"; do
        ! grep -qF -- "$secret" <<<"$logs" || fail "a key is in the log of $pod"
      done
    done
  done
}
no_keys

# What k3s wrote so far, it may not have synced, and a power cut would leave it with empty keys. That
# says nothing about hopmail, so the machines begin the test with it on their disks.
for each in relay server drain; do machine ssh "$each" sync; done
(umask 077 && jq -n --arg container "$name" --arg ada "$ada" --arg bob "$bob" \
  '{container: $container, passwords: {"ada@example.org": $ada, "bob@example.org": $bob}}' >"$run/lab.json")
say "installed after ${SECONDS}s"
