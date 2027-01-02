# hopmail-server in a container

> A first start is a conversation: the server waits for it, and the recovery key never reaches a log.

> [!WARNING]
> This is an alpha: [the format](../storage/schema.md) may still change, with no way to take mail along. Nobody's only copy belongs in it until its cryptography has been reviewed.

## The image

`ghcr.io/hopmail/hopmail-server:<version>`, for `amd64` and `arm64`, holds the binary, glibc and CA certificates: no shell. Check one:

```sh
gh attestation verify oci://ghcr.io/hopmail/hopmail-server:<version> --repo hopmail/hopmail
```

It runs as uid 65532 with a read-only root, no capabilities and no new privileges. The node needs Linux 5.13 or newer with Landlock on (ARC.14).

| Mount | | |
| --- | --- | --- |
| `/etc/hopmail/server.toml` | Read-only | The [config](configuration.md), such as [this one](../../examples/server.toml) |
| `/etc/hopmail/tls` | Read-only | Certificates and the service CA |
| `/etc/hopmail/keys` | Read-only | The root key, from a place of its own (KEY.1) |
| `/var/lib/hopmail` | Writable | The volume: a local filesystem (OPS.2) |
| `/run/hopmail` | Writable, in memory | The socket that administrators' commands use. With Podman, give it a `mode`, or it isn't writable after a restart |

Ports 993, 443 and 24 are below 1024. Where the runtime doesn't let every user open those, set the sysctl `net.ipv4.ip_unprivileged_port_start=0` for the container or pod, or `listen` on higher ones.

`/healthz` and `/readyz` are at `telemetry.listen`, port 9092 in the example. Probe liveness with the first and readiness with the second: a server without its volume is healthy but not ready.

## First start

Container runtimes keep what a container's **main process** prints, with a terminal or without one. So `init`, which shows the recovery key, is never the main process of a container that has a log. What `exec` prints isn't kept.

`run` waits for a volume that isn't made yet: it serves nothing, logs that `init` is needed, and goes on by itself once the recovery key has been typed back (KEY.5).

Whichever way, have paper at hand. Afterwards take the recovery key offline, and keep a copy of the root key apart from the backups.

### With Podman

In a directory with `server.toml` and `tls/`. Each container gets the same mounts:

```sh
mkdir keys volume
image=ghcr.io/hopmail/hopmail-server:<version>
hopmail() {
  podman run --userns=keep-id:uid=65532,gid=65532 --read-only --cap-drop=all --security-opt=no-new-privileges \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 --tmpfs /run/hopmail:mode=1777 \
    -v ./server.toml:/etc/hopmail/server.toml:ro,Z -v ./tls:/etc/hopmail/tls:ro,Z \
    -v ./keys:/etc/hopmail/keys:ro,Z -v ./volume:/var/lib/hopmail:Z "$@"
}
podman run --rm --userns=keep-id:uid=65532,gid=65532 -v ./keys:/keys:Z $image root-key --out /keys/root.key
hopmail --rm -it --log-driver=none $image init    # without --log-driver=none, the recovery key is in the log
hopmail -d --name hopmail -p 993:993 -p 443:443 -p 24:24 $image
podman exec hopmail hopmail-server account add ada ada@example.org
podman exec hopmail hopmail-server password add ada laptop
```

### In a cluster

With [the chart](#the-chart) or [Flux](#with-flux), in a namespace of its own, `mail` here:

1. Make the root key on a workstation, and keep a copy. It's mounted read-only, so `init` couldn't make it there.

   ```sh
   mkdir -p keys
   podman run --rm --userns=keep-id:uid=65532,gid=65532 -v ./keys:/keys:Z ghcr.io/hopmail/hopmail-server:<version> root-key --out /keys/root.key
   ```
2. Make the three Secrets, as below or in Git, encrypted with SOPS or the like:

   ```sh
   kubectl create namespace mail
   kubectl -n mail create secret generic hopmail-root-key --from-file=root.key=keys/root.key
   kubectl -n mail create secret tls hopmail-tls --cert=tls/tls.crt --key=tls/tls.key  # or cert-manager's
   kubectl -n mail create secret generic hopmail-service-ca --from-file=ca.crt=tls/service-ca.crt
   ```

3. Install. The pod stays up and isn't ready. A config corrected now still reaches it.
4. Make the volume beside the server that waits: `kubectl -n mail exec -it hopmail-server-0 -- hopmail-server init`.
5. The pod becomes ready within seconds. The same `exec` runs every other [command](configuration.md), such as `account add`.

Don't make `init` a Job, an init container or the pod's own command: the recovery key would be in the node's log files.

## The chart

Write `server.toml` and the values from [its example](../../charts/hopmail-server/ci/server-values.yaml); [every value](../../charts/hopmail-server/values.yaml) is explained there. Leave out `serviceMonitor` and `prometheusRule` unless the cluster has the Prometheus Operator: without its CRDs the install fails. The config listens on ports above 1024, which the Services map. Don't add `--wait`: nothing is ready before step 4. Name the version, since Helm skips pre-releases:

```sh
helm install hopmail oci://ghcr.io/hopmail/charts/hopmail-server --version <version> -n mail --set-file config=server.toml -f values.yaml
```

| You get | |
| --- | --- |
| One pod, `<release>-server-0` | All of the server. On an upgrade the old one ends before the new one starts: a pause of seconds. There's no `replicas` |
| A claim, `<release>-server` | Uninstalling leaves it, and a release of the same name finds its mail again. **Deleting the namespace deletes it**: use a storage class with `reclaimPolicy: Retain`, or your own claim as `persistence.existingClaim` |
| Service `<release>-server` | IMAP at 993 and JMAP at 443, for clients. Make it a `LoadBalancer`, or pass TLS through to it by SNI (OPS.1) |
| Service `<release>-server-internal` | LMTP at 24, and metrics. Whoever delivers checks that the certificate is for the name it dials: give `lmtp.tls` one for this Service, through `volumes`, or make `hostname` lead here inside the cluster |
| Optional | NetworkPolicy, which lets only the peers you list reach LMTP, or the metrics (list Prometheus), and nothing out; ServiceMonitor; alerts on errors, on a part or all of the server being down, and on a certificate's last 7 days |

What it can't do for you: a local filesystem on a block device (OPS.2), and nodes with Landlock, without swap (OPS.4) and with a synchronised clock (OPS.5).

### With Flux

[This example](../../charts/hopmail-server/examples/flux.yaml) has the namespace, the claim, the chart's source and the `HelmRelease`.

- **`Ready` on the release doesn't mean that mail is served.** The example turns waiting off (`disableWait`), or the first install would fail before anyone could run `init`. Watch the pod, or the alerts.
- Nothing is uninstalled or rolled back on a failure (`retries: 0`). After one, correct what's in Git.
- The claim is outside the release. `prune: disabled`, on it **and on the namespace**, keeps both when they leave Git. If your namespace is declared elsewhere, annotate it there: pruning it deletes the claim. Deleting the namespace or the claim by hand still deletes the mail if the storage class reclaims volumes. A class with `reclaimPolicy: Retain` is the last safeguard.

## When it doesn't go through

| | |
| --- | --- |
| The connection broke before the key was typed back | Run `init` again. It shows another key; the one you wrote down is worthless |
| "another process holds the volume" | An earlier `init` is still there, or another pod. Restart the pod, then run `init` again |
| `init` says that the volume is ready | It is: nothing was changed |
| "there are accounts here, but no FORMAT" | It was made once, and has lost a file. Nothing makes it again: [restore it](../storage/backup.md#restoring) |
| The log asks for `init`, but there was a volume | Its disk isn't mounted. **Don't run `init`**: it would make a new volume in the empty directory. Mount the disk, then restart the container, which doesn't see it before |

---
<small>Related: [Deploy](deploy.md) · [Configuration](configuration.md) · [Keys](../storage/keys.md) · [Backup](../storage/backup.md)</small>
