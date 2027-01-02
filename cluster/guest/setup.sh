#!/bin/sh
# The first boot of a machine, as root in the guest: its addresses, its disk, and k3s, started again
# by every boot after this. $1 is the machine's name. /assets is a disk that run.sh filled.
set -eu

name=$1
# The link between relay and drain is 10.9.1.0/24, the one between server and drain 10.9.2.0/24.
case $name in
  relay) eth1=10.9.1.1 eth2='' node=10.9.1.1 iface=eth1 ;;
  drain) eth1=10.9.1.2 eth2=10.9.2.2 node=10.9.2.2 iface=eth2 ;;
  server) eth1=10.9.2.1 eth2='' node=10.9.2.1 iface=eth1 ;;
esac

hostname "$name" && echo "$name" >/etc/hostname
# It was up already, by DHCP.
ifdown -f eth0
# The gateway passes nothing on, but without a route out a node can't reach its own Services.
{
  printf 'auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n  address 10.0.2.15/24\n  gateway 10.0.2.2\n'
  for pair in "eth1 $eth1" "eth2 $eth2"; do
    # shellcheck disable=SC2086 # a name and an address
    set -- $pair
    [ -z "${2:-}" ] || printf '\nauto %s\niface %s inet static\n  address %s/24\n' "$1" "$1" "$2"
  done
} >/etc/network/interfaces
printf '127.0.0.1 localhost %s\n' "$name" >/etc/hosts

mkdir -p /root/.ssh /etc/rancher/k3s /var/lib/rancher/k3s/agent/images /data
cp /assets/ssh.pub /root/.ssh/authorized_keys
chmod -R go= /root/.ssh
# sshd takes no key for an account that's locked.
sed -i 's/^root:[^:]*:/root:*:/' /etc/shadow
# What's read from outside comes through it.
sed -i 's/^AllowTcpForwarding no/AllowTcpForwarding local/' /etc/ssh/sshd_config

printf 'LABEL=assets /assets ext4 ro 0 0\nLABEL=data /data ext4 defaults 0 2\n' >>/etc/fstab
mount /data

printf 'overlay\nbr_netfilter\nvxlan\nnf_conntrack\n' >/etc/modules-load.d/k3s.conf
for module in overlay br_netfilter vxlan nf_conntrack; do modprobe "$module"; done
printf 'net.ipv4.ip_forward=1\nnet.bridge.bridge-nf-call-iptables=1\n' >/etc/sysctl.d/k3s.conf
sysctl -q -p /etc/sysctl.d/k3s.conf

install -m 755 /assets/k3s /usr/local/bin/k3s
ln -s /usr/local/bin/k3s /usr/local/bin/kubectl
# The kernel has only nftables, and k3s takes the older iptables from its own set unless it finds these.
# They're there once k3s has unpacked itself, which comes before it looks.
for tool in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do
  ln -s /var/lib/rancher/k3s/data/current/bin/aux/xtables-nft-multi "/usr/sbin/$tool"
done
ln -s /assets/k3s-airgap-images-amd64.tar.zst /var/lib/rancher/k3s/agent/images/
# Every image that's pulled by a name on ghcr.io comes from the registry outside the machines.
cat >/etc/rancher/k3s/registries.yaml <<'EOF'
mirrors:
  ghcr.io:
    endpoint: ["http://10.0.2.100:5000"]
EOF

common="--node-ip $node --flannel-iface $iface"
serve="--disable traefik,metrics-server --disable-helm-controller --default-local-storage-path /data"
case $name in
  relay) run="server $serve $common" ;;
  server) run="server $serve --token-file /assets/token $common" ;;
  # Tainted, so that the server's example for Flux needs no word about where it runs.
  drain) run="agent --server https://10.9.2.1:6443 --token-file /assets/token --node-taint hopmail/drain=only:NoSchedule $common" ;;
esac
cat >/etc/init.d/k3s <<EOF
#!/sbin/openrc-run
description="Kubernetes"
supervisor=supervise-daemon
command=/usr/local/bin/k3s
command_args="$run"
output_log=/var/log/k3s.log
error_log=/var/log/k3s.log
respawn_delay=2
respawn_max=0
rc_ulimit="-n 65536"
depend() {
  need net localmount cgroups
  after modules sysctl
}
EOF
chmod 755 /etc/init.d/k3s

ifup -a || true
for service in cgroups sshd k3s; do rc-update -q add "$service" default; done
for service in cgroups sshd k3s; do rc-service "$service" restart; done
echo "setup: $name is done"
