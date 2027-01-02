# Deploy

> Kubernetes is the path we test. Anything that keeps OPS.1 to OPS.5 works.

```mermaid
flowchart LR
  subgraph pub[Public host or cluster]
    r[hopmail-relay]
  end
  subgraph priv[Private cluster]
    i{{Ingress<br>SNI passthrough}} --> f[Front ends<br>any number]
    f --> s[Store<br>one, handed over]
    s --- v[(Volume<br>one node at a time)]
    d[hopmail-drain] --> f
    m[Outbound MTA]
    s -.-> m
  end
  d -->|dials| r
```

## hopmail-server

| | | Because |
| --- | --- | --- |
| **OPS.1** | The ingress passes TLS through by SNI, for every protocol | [TLS ends in hopmail](../security/network.md) |
| **OPS.2** | The volume attaches to one node at a time, enforced by the storage, and is a local filesystem on a block device. Not NFS, SMB or CephFS | UPG.1, UPG.3 |
| **OPS.3** | The root key comes from a secret mount, separate from the volume and its backup | KEY.1 |
| **OPS.4** | Containers run without root, capabilities, shell or a writable root filesystem; hosts without swap | |
| **OPS.5** | The clock is synchronised. Hardened hosts use NTS | Certificates, tokens and DKIM all depend on it |

**Today** one pod holds everything, and the old one ends before the new one starts: [the chart](deploy-server.md#the-chart) does that, and no other shape is safe. The picture and the two workloads below are where it's going.

| Workload, not there yet | Shape |
| --- | --- |
| Front ends | A Deployment, two replicas or more, spread over nodes, with time to drain long connections |
| Store | A Deployment of one with surge 1 and unavailable 0, required to land on the node the old one is on; volume `ReadWriteOnce`, not `ReadWriteOncePod`. A StatefulSet stops the old pod first, so it can't [hand over](../architecture/upgrades.md) |
| Network policy | Ingress → front ends; drain → `lmtp`; front ends → store; only `egress` → resolvers, provider, push services and MTA |

If that node is gone, the pod waits: delete the node object, or let the storage move the volume, once you're sure the node is down.

### First start

The commands are in [In a container](deploy-server.md#first-start), which also keeps the recovery key out of its log.

1. Create the volume. Make the root key somewhere else, and keep a copy apart from the backups.
2. Fill in the config and check it.
3. Have hopmail make the volume. It shows the recovery key once: write it down and type it back. Nothing is served until you have (KEY.5). Take it offline.
4. Sign in, send yourself a message, then [restore a backup](../storage/backup.md#restoring) elsewhere before moving anyone in.

### Try it

> [!WARNING]
> This is an alpha: [the format](../storage/schema.md) may still change, with no way to take mail along. Nobody's only copy belongs in it.

From a clone of this repository, with [Rust](https://rustup.rs) and OpenSSL 3. The last command asks for the recovery key it shows.

```sh
cargo build --release -p hopmail-server && export PATH="$PWD/target/release:$PATH"
mkdir ~/hopmail-try && sed "s|/var/lib/hopmail|$HOME/hopmail-try/volume|; s|/etc/hopmail|$HOME/hopmail-try|g; s|/run/hopmail|$HOME/hopmail-try/run|; s|\[::\]:\(...\?\)\"|127.0.0.1:10\1\"|; s|\[::\]|127.0.0.1|" examples/server.toml > ~/hopmail-try/server.toml
cd ~/hopmail-try && mkdir tls && export HOPMAIL_CONFIG="$PWD/server.toml"
openssl req -x509 -newkey ed25519 -nodes -subj /CN=try -keyout ca.key -out tls/service-ca.crt
sign() { openssl req -x509 -CA tls/service-ca.crt -CAkey ca.key -newkey ed25519 -nodes -subj "/CN=$1" -addext "subjectAltName=DNS:$1" -addext basicConstraints=critical,CA:FALSE -keyout "$2.key" -out "$2.crt"; }
sign mail.example.org tls/tls && sign edge.example.org edge
hopmail-server config check && hopmail-server init
```

Then run it, make an account and an app password, deliver a message as `edge.example.org`, and read it. The server runs on even once the terminal is closed: `kill %1` in the same one stops it.

```sh
hopmail-server run 2> server.log & sleep 2
hopmail-server account add ada ada@example.org && password=$(hopmail-server password add ada laptop)
printf '%s\r\n' 'LHLO edge.example.org' 'MAIL FROM:<bob@shop.example>' 'RCPT TO:<ada@example.org>' DATA 'Subject: It works' '' 'Hello, Ada.' . QUIT | openssl s_client -quiet -connect 127.0.0.1:1024 -cert edge.crt -key edge.key -CAfile tls/service-ca.crt
curl --cacert tls/service-ca.crt --connect-to ::127.0.0.1: --user "ada@example.org:$password" 'imaps://mail.example.org:10993/INBOX;MAILINDEX=1'
curl --cacert tls/service-ca.crt --connect-to ::127.0.0.1:10443 --user "ada@example.org:$password" https://mail.example.org/.well-known/jmap  # where a JMAP client begins
```

## Relay and drain

| What | Where |
| --- | --- |
| Binaries, `x86_64` and `aarch64` Linux | [Releases](https://github.com/hopmail/hopmail/releases). Check one: `gh attestation verify <file> --repo hopmail/hopmail` |
| Images, multi-arch | `ghcr.io/hopmail/hopmail-relay:<version>`, `ghcr.io/hopmail/hopmail-drain:<version>`. The server's is [on its own page](deploy-server.md) |
| Charts | `oci://ghcr.io/hopmail/charts/hopmail-relay`, `…/hopmail-drain`, [`…/hopmail-server`](deploy-server.md#the-chart) |
| Up to 0.1.0-alpha.6 | Images and charts are under `ghcr.io/justin13888` instead |
| Source | `cargo install hopmail-relay --locked`, `cargo install hopmail-drain --locked` |

Binaries need glibc 2.35 or newer. Images are distroless (glibc, CA certificates, no shell), uid 65532, read-only root. There's no static build because musl's allocator slows under many threads; the [Containerfile](../../Containerfile) has the reasoning.

**Memory** follows from the config: on the relay, SMTP sessions and `inflight_memory`; on the drain, `concurrency` messages of `max_message_size`, each held whole while received and delivered. `size` adds it up: at the defaults about 210 MiB and 380 MiB. Each warns at startup (kind `memory`) when its cgroup's limit is lower.

**Outbound:** the relay makes DNS queries and connects to the OIDC provider. Nothing else.

### On two hosts

```sh
# Private site. Keep recovery.key offline.
hopmail-drain keygen --out /etc/hopmail/keys/drain.key          # prints age1pq1…
hopmail-drain keygen --out recovery.key                         # prints age1pq1…
hopmail-drain link-key --out /etc/hopmail/keys/drain-link.key   # → the relay's link.drain_key
# Public host. Back up directory.key apart from data_dir.
hopmail-relay link-key --out /etc/hopmail/keys/relay-link.key   # → the drain's link.relay_key
hopmail-relay directory-key --out /etc/hopmail/keys/directory.key
```

Fill in [`relay.toml`](../../examples/relay.toml) and [`drain.toml`](../../examples/drain.toml), with a certificate for the relay's `hostname` from a public CA. `config check` each, open the relay's link port (UDP) and port 25, `run` each. Then make the addresses:

```sh
hopmail-relay user add me --target me@mail.internal
hopmail-relay alias add --user local:me hello@example.org
hopmail-relay token create --user local:me --scope create bitwarden   # optional
```

Send a test straight to the relay and see it arrive. Only then point the [MX](dns.md) at it: mail for an address that doesn't exist yet is refused for good.

`mise run dev` runs it all on loopback, with Dex for sign-in and Mailpit as the mail server.

[On Kubernetes →](deploy-edge.md)

---
<small>Related: [Upgrades](../architecture/upgrades.md) · [Certificates](../identity/certificates.md) · [Observing](observe.md) · [Backup](../storage/backup.md)</small>
