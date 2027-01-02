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

There's no chart for the server yet. Any pod with the mounts above will do, as the only one on its volume, with `fsGroup: 65532` so that it may write there.

1. Make the root key on a workstation, with the `root-key` line above, and a Secret of it: `kubectl create secret generic hopmail-root-key --from-file=root.key=keys/root.key`. It's mounted read-only, so `init` couldn't make it there.
2. Start the pod. It stays up and isn't ready.
3. Make the volume beside the server that waits: `kubectl exec -it <pod> -- hopmail-server init`.
4. The pod becomes ready. The same `exec` runs every other [command](configuration.md).

Don't make `init` a Job, an init container or the pod's own command: the recovery key would be in the node's log files.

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
