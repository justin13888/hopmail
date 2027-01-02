# Configuration

> A setting exists because two real deployments need different answers.

## Rules

| | | Because |
| --- | --- | --- |
| **CFG.1** | A key is added only for a difference between deployments, or to turn on something optional. Never to choose cryptography, or to undo a protection. Two exceptions, both the relay's or drain's: `seal.none`, for a disk you trust, and `sandbox.enabled`, for debugging | ARC.8, CRY.2 |
| **CFG.2** | One TOML file per program. Unknown keys are errors | A typo in a security setting must not pass |
| **CFG.3** | Every default is the one we'd deploy | Most people never change it |
| **CFG.4** | Secrets are named by file, never written in the config or passed on a command line | Configs get copied and pasted |
| **CFG.5** | `config check` reports everything wrong at once, without starting | |
| **CFG.6** | Durations `30s` `5m` `7d` · sizes `25MiB` · rates `20/min` | |
| **CFG.7** | A renamed or removed key says what to use now | |

## Where

| Program | File, unless `-c` or `HOPMAIL_CONFIG` |
| --- | --- |
| hopmail-relay | `/etc/hopmail/relay.toml` · [settings](relay-config.md) · [example](../../examples/relay.toml) |
| hopmail-drain | `/etc/hopmail/drain.toml` · [settings](drain.md#settings-drain) · [example](../../examples/drain.toml) |
| hopmail-server | `/etc/hopmail/server.toml` · [settings](#hopmail-server) · [example](../../examples/server.toml) |

## Shared tables

| Key | Default | |
| --- | --- | --- |
| `log.level` | `info` | A `tracing` filter. Bare `debug` or `trace` apply to hopmail only. `RUST_LOG` and `-v`/`-q` override it |
| `log.format` | `json` | One object per line, or `pretty` |
| `log.refusals` | `info` | Level for the relay's SMTP refusals, `info` or `debug`. At most ten lines a minute per source |
| `telemetry.listen` | off | `/metrics`, `/healthz`, `/readyz`. Unauthenticated: keep it private |
| `telemetry.otlp_endpoint` | off | OTLP/HTTP traces, e.g. `http://otel-collector:4318` |
| `telemetry.otlp_sample_ratio` | `1.0` | Fraction of traces kept |
| `sandbox.enabled` | `true` | Landlock; off only to rule it out while debugging |
| `sandbox.read` | `[]` | More paths to allow reading, beyond the files the config names |

hopmail-server has no `sandbox` table: its roles are always [confined](../architecture/processes.md), and it doesn't start on a kernel without Landlock. Nor does it take the `otlp` keys yet, since none of its processes may open a connection, or use `log.refusals`.

## hopmail-server

| `server.` | Default | |
| --- | --- | --- |
| `hostname` | required | The name clients connect to. `server.tls` must be for it |
| `domains` | required | The domains accounts here have addresses in |
| `volume` | required | The volume's directory |
| `root_key` | required | The root key's file, never on the volume (KEY.1). `init` makes it |
| `tls.cert`, `tls.key` | required for `imap` and `jmap` | PEM. Reloaded when they change (NET.5) |
| `service_ca` | required for `lmtp` | The CAs of the certificates LMTP peers present |
| `control` | `/run/hopmail/server.sock` | The socket of the administrator's commands. Only the server's own user can open it |
| `max_message_size` | `50MiB` | `1MiB` to `1GiB`, in and out |
| `max_connections` | `1024` | Open at once, for each front end. One account may have [32 sessions](../mail/access.md#limits) of its own at each. A connection whose client vanished is closed within 7 minutes; behind an ingress, noticing that is the ingress's part |
| `imap.listen` | `[::]:993` | |
| `jmap.listen` | `[::]:443` | JMAP sends its clients to `https://` and `hostname`, so whatever is in front has to be at port 443 |
| `lmtp.listen` | `[::]:24` | |
| `lmtp.tls.cert`, `lmtp.tls.key` | `server.tls` | A certificate of its own for LMTP, such as one from the service CA |
| `[[lmtp.peer]]` `name`, `role` | at least one | Who may deliver, by the one name in its certificate that's listed here, as `edge`, `drain` or `mta` ([INB.30](../mail/inbound.md#bring-your-own-mta) to INB.32) |

Each of the tables `imap`, `jmap` and `lmtp` runs that front end, even when it's empty. There must be one.

Every path is written whole, from `/`. A front end may read all of the directory that each certificate, key and CA file is in, and of the one it leads to if it's a link, so that a renewed file is found. Neither the root key nor the volume may be in one of those, at any depth, nor one of those on the volume: `config check` refuses it (ARC.10). Mount the root key apart from the certificates.

| Command | |
| --- | --- |
| `init` | The [first start](deploy-server.md#first-start) |
| `root-key --out <file>` | Makes a root key and nothing else, where `init` can't write one. Never over a file |
| `restore` | [Puts a backup into use](../storage/backup.md#restoring) that was copied to `volume`, with the server stopped. `--accept-damage` goes on without files that are lost, `--yes` doesn't ask first |
| `config check` | CFG.5. It can't see whether the root key fits the volume: only the store reads those |
| `run` | SIGTERM finishes what's in hand, within 30 seconds. SIGHUP looks for new certificates at once rather than within a minute |
| `account add`, `list`, `set-addresses`, `suspend`, `resume` | To the running server, as its user, like those below |
| `password add`, `list`, `revoke` | `add` prints the [app password](../identity/app-passwords.md), once. `--for` says what it's for, `mail` unless given |
| `edge check`, `edge status` | INB.25. `check` prints a message with a planted result: send it through that edge to an address here |

## What hopmail-server has to be told

| | Differs because |
| --- | --- |
| Domains, host names, certificates | Always |
| Identity provider: issuer, client, which groups are what | Always |
| Root key file; device and internal CA files | Always |
| Resolvers, and private suffixes | Networks |
| Proxies whose client addresses count, for rate limits and logs only (NET.7) | Networks |
| Outbound MTA; who may deliver by LMTP | Topology |
| Which roles run here, and where the others are | Topology |
| Quotas and size limits | Hardware |
| Spam scoring; web; holiday calendars; push | ![may](../badges/may.svg) |

---
<small>Related: [Principles](../architecture/overview.md#principles) · [Deploy](deploy.md)</small>
