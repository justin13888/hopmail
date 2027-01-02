#!/usr/bin/env bash
# Installs all of hopmail on three virtual machines, then breaks them again and again while mail flows,
# and counts the mail. `mise run test:cluster` runs this. CONTRIBUTING.md says what it needs.
#
#   cluster/run.sh [--rounds N] [--seed N] [--fault NAME]... [--keep] [--plant]
#   cluster/run.sh clean      removes what's kept between runs: downloads, images, caches, old runs
#
# One at a time for each user, whatever the checkout: the images have the same names in all of them.
#
#   --rounds   how many faults; by default each once and a fifth more
#   --seed     repeats the order of the faults and the mail, not the timing
#   --fault    only this one, or these
#   --keep     leaves the machines running, and says how to reach them
#   --plant    takes an fsync out of the server's image first, and passes only if the test then finds
#              mail missing, or a journal that the server can't read any more, in a round that cut the
#              server's power. So add --fault power-server
set -euo pipefail
cd "$(dirname "$0")/.."

out=$PWD/target/cluster
say() { echo "cluster: $*"; }

for tool in podman flock; do
  command -v "$tool" >/dev/null || { say "needs $tool" >&2 && exit 2; }
done
# Held until this ends. What's started from here closes it, or whatever outlives this would hold it too.
exec 9>>"/tmp/hopmail-cluster-$UID.lock"
flock -n 9 || { say "another run or \`clean\` of yours is going on, here or in another checkout" >&2 && exit 2; }
mine() { podman ps -a --filter "label=org.hopmail.cluster.checkout=$PWD" --format '{{.Names}}'; }

if [[ ${1:-} == clean ]]; then
  mine | xargs -r podman rm -f -t 0 9>&- >/dev/null
  cluster/build.sh clean 9>&-
  rm -rf "$out"
  say "clean. Images and caches that \`mise run image\` uses too are still there"
  exit
fi

plant='' keep='' arguments=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --plant) plant=--plant ;;
    --keep) keep=1 ;;
    *) arguments+=("$1") ;;
  esac
  shift
done

# What's missing is said at once, rather than after the builds.
for tool in helm openssl jq curl ssh-keygen; do
  command -v "$tool" >/dev/null || { say "needs $tool" >&2 && exit 2; }
done
[[ -r /dev/kvm && -w /dev/kvm ]] || { say "needs /dev/kvm" >&2 && exit 2; }
# They pull from the registry that's about to be filled anew.
left=$(mine)
[[ -z $left ]] || { say "machines of an earlier run are still there. Remove them with: podman rm -f ${left//$'\n'/ }" >&2 && exit 2; }
mkdir -p "$out/runs"
free=$(df --output=avail -BG "$out" | tail -n 1 | tr -dc 0-9)
((free >= 20)) || { say "needs 20 GB of disk, and there are $free" >&2 && exit 2; }

cluster/build.sh $plant 9>&-
cargo build --locked -p hopmail-e2e --bin cluster -p hopmail-reader --bin hopmail-reader 9>&-
target=$(cargo metadata --format-version 1 --no-deps --locked | jq -r .target_directory)
# The builds are done, so their memory is free again.
memory=$(awk '/MemAvailable/ { print int($2 / 1048576) }' /proc/meminfo)
((memory >= 8)) || { say "needs 8 GB of free memory for the machines, and there are $memory" >&2 && exit 2; }

run=$(mktemp -d "$out/runs/$(date +%m%d-%H%M)-XXXX")
name=hopmail-cluster-$(basename "$run")
passed=
# shellcheck disable=SC2329 # the trap calls it
finish() {
  if [[ -n $keep ]]; then
    say "the machines are still there: podman exec $name machine ssh <relay|drain|server> <command>"
    say "remove them with: podman rm -f $name && rm -r $run"
    return
  fi
  podman rm -f -t 0 -i "$name" >/dev/null
  if [[ -n $passed ]]; then rm -rf "$run"; else say "kept in $run"; fi
}
trap finish EXIT
trap 'exit 130' INT TERM

cluster/install.sh "$run" 9>&-
status=0
# By a path from here: the whole one can be longer than a socket's may be.
"$target/debug/cluster" "${run#"$PWD/"}" --reader "$target/debug/hopmail-reader" "${arguments[@]}" 2>&1 9>&- | tee "$run/cluster.log" ||
  status=$?
# Lost mail or a damaged journal, in the round that failed, and only if that one cut the server's power:
# in any other, the missing fsync can't be the reason.
planted() {
  local failure
  failure=$(sed -n '/^cluster: FAILED with seed /,$p' "$run/cluster.log")
  grep -Eq '^cluster: FAILED with seed [0-9]+, round [0-9]+, power-server: ' <<<"$failure" &&
    grep -Eq 'got 250 and isn.t in|the journal is damaged' <<<"$failure"
}
if [[ -z $plant ]]; then
  [[ $status == 0 ]] && passed=1
elif [[ $status != 0 ]] && planted; then
  say "the planted fault was found, as it should be"
  passed=1 status=0
elif [[ $status != 0 ]]; then
  say "the run failed, but not by the planted fault, so it says nothing about it" >&2
else
  say "the server had an fsync taken out, and nothing came of it: this test doesn't find what it should" >&2
  status=1
fi
exit "$status"
