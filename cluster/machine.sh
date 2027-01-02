#!/usr/bin/env bash
# Runs the three machines, inside their container. Everything about them is in /work, which the host
# sees too:
#
#   machine make <name>            its disks, over the image nobody writes to
#   machine start <name>
#   machine kill <name>            SIGKILL to QEMU: the guest's memory is gone, as in a power cut
#   machine link <up|down>         the link between relay and drain
#   machine ssh <name> <command>…  as root, with this command's input and output
#   machine forward <socket> <name> <host> <port>   a socket in /work, and where it leads to from there
#   machine smtp <socket>          the same to the relay's port 25, as a stranger reaches it
#
# Two links, each a pair of sockets between two QEMU processes: relay to drain and drain to server.
# So nothing but the drain reaches both others. Each machine has one more network card, for
# management, whose `restrict` lets it reach nothing but the registry.
set -euo pipefail

work=/work
do=$1 name=${2:-}
case $do in
  forward)
    exec setsid socat "UNIX-LISTEN:$work/$name,fork,unlink-early" \
      "EXEC:machine ssh $3 -W $4\\:$5" </dev/null >/dev/null 2>&1
    ;;
  smtp) exec setsid socat "UNIX-LISTEN:$work/$name,fork,unlink-early" TCP:127.0.0.1:2525 </dev/null >/dev/null 2>&1 ;;
esac

# Megabytes of memory, the port its sshd has in here, and its links as <name>:<its end>:<the other>.
case $name in
  relay) memory=2048 port=2201 links=(edge:edge-relay:edge-drain) ;;
  drain) memory=2048 port=2202 links=(edge:edge-drain:edge-relay lan:lan-drain:lan-server) ;;
  server) memory=2560 port=2203 links=(lan:lan-server:lan-drain) ;;
  up | down) ;;
  *) echo "machine: there's no machine '$name'" >&2 && exit 2 ;;
esac
at=$work/$name

ask() {
  # What QEMU says to a command of its machine protocol; fails if that's an error.
  local answer
  answer=$(printf '%s\n' '{"execute":"qmp_capabilities"}' "$2" | socat -t 5 - "UNIX-CONNECT:/run/$1.qmp")
  [[ $(grep -c '"return"' <<<"$answer") == 2 ]] || { echo "machine: $1 said: $answer" >&2 && return 1; }
}

case $do in
  make)
    mkdir -p "$at/seed"
    qemu-img create -q -f qcow2 -F qcow2 -b "$work/assets/alpine.qcow2" "$at/root.qcow2" 16G
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" >"$at/seed/meta-data"
    printf '#!/bin/sh\nmkdir -p /assets && mount -o ro LABEL=assets /assets && exec sh /assets/setup.sh %s >/dev/console 2>&1\n' \
      "$name" >"$at/seed/user-data"
    xorriso -as mkisofs -quiet -volid cidata -rational-rock -output "$at/seed.iso" "$at/seed" 2>/dev/null
    # What hopmail keeps has a filesystem of its own, small enough to be filled.
    truncate -s 2G "$at/data.raw"
    make2fs -q -t ext4 -L data -m 0 "$at/data.raw"
    ;;
  start)
    smtp=
    # To the address that its cluster gives the load balancer. At any other, k3s would put an address of
    # its own in place of the sender's.
    [[ $name != relay ]] || smtp=,hostfwd=tcp:127.0.0.1:2525-10.9.1.1:25
    args=(
      -name "$name" -machine "q35,accel=kvm" -cpu host -smp 2 -m "$memory" -nodefaults -display none
      -serial "file:$at/console.log" -qmp "unix:/run/$name.qmp,server=on,wait=off" -device virtio-rng-pci
      # cache=none passes the guest's flushes on, and keeps nothing it wrote in the host's memory.
      -drive "file=$at/root.qcow2,if=virtio,format=qcow2,cache=none,discard=unmap"
      -drive "file=$work/assets.raw,if=virtio,format=raw,readonly=on"
      -drive "file=$at/seed.iso,if=virtio,format=raw,readonly=on"
      -drive "file=$at/data.raw,if=virtio,format=raw,cache=none,discard=unmap"
      -netdev "user,id=manage,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22$smtp,guestfwd=tcp:10.0.2.100:5000-cmd:socat - TCP:127.0.0.1:5000"
      -device "virtio-net-pci,netdev=manage,mac=52:54:00:00:00:${port: -2}"
    )
    # Serial logs are kept apart for each start.
    [[ ! -s $at/console.log ]] || cat "$at/console.log" >>"$at/console.old.log"
    for link in "${links[@]}"; do
      IFS=: read -r id mine theirs <<<"$link"
      rm -f "/run/$mine"
      [[ $name == drain ]] && end=02 || end=01
      [[ $id == edge ]] && net=01 || net=02
      args+=(-netdev "dgram,id=$id,local.type=unix,local.path=/run/$mine,remote.type=unix,remote.path=/run/$theirs"
        -device "virtio-net-pci,netdev=$id,mac=52:54:00:01:$net:$end")
    done
    rm -f "/run/$name.qmp"
    setsid qemu-system-x86_64 "${args[@]}" </dev/null >>"$at/qemu.log" 2>&1 &
    echo $! >"/run/$name.pid"
    ;;
  kill)
    pid=$(<"/run/$name.pid")
    kill -KILL "$pid"
    # It's gone once its disks can be locked by the next one.
    for _ in {1..100}; do
      [[ -d /proc/$pid && $(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null) != Z ]] || exit 0
      sleep 0.1
    done
    echo "machine: $name is still there" >&2
    exit 1
    ;;
  link)
    [[ $name == up ]] && up=true || up=false
    ask drain "{\"execute\":\"set_link\",\"arguments\":{\"name\":\"edge\",\"up\":$up}}"
    ;;
  ssh)
    shift 2
    exec ssh -q -i "$work/ssh" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
      root@127.0.0.1 "$@"
    ;;
  *) echo "machine: can't '$do'" >&2 && exit 2 ;;
esac
