# Drain

> Fetches sealed mail, opens it beside your mail server, and lets go only when that server has it.

```mermaid
flowchart LR
  r[Relay] -->|sealed| c[(Custody<br>still sealed)]
  c -->|open, add headers| m[Mail server]
  m -->|5xx| f[Fallback mailbox]
  f -->|also refuses| c
  m -->|2xx, every recipient| x((deleted))
```

## Guarantees

| | | Because |
| --- | --- | --- |
| **DRN.1** | It answers `durable` once the message is fsynced in custody, still sealed, and deletes it only after downstream's `2xx` for every recipient | |
| **DRN.2** | Each accepted recipient is recorded before the next is tried | A crash repeats at most the one in hand |
| **DRN.3** | A message carries the same `X-Hopmail-Id` every time | The server or client can drop the duplicate |
| **DRN.4** | It adds headers on top (`Received`, `Authentication-Results`, `X-Hopmail-*`) and changes nothing else | DKIM and S/MIME still verify |
| **DRN.5** | If the server lacks `8BITMIME` and a message needs it, the drain defers and alerts. `SMTPUTF8` is asked for when the sender, the target or the original address is beyond ASCII, or a header is in mail [marked as internationalized](relay.md#checks-at-the-earliest-stage-that-can-make-them). If it's missing, that counts as a refusal, except for the original address: the headers the drain adds then name it in ASCII, with `?` for the rest. Raw 8-bit headers without the mark go as they came | Never sent altered |
| **DRN.6** | What downstream refuses for good stays in custody and alerts, or goes to `deliver.fallback`. Nothing is dropped unless `refused_max` is set | |

## The mail server

Give the drain its own listener, reachable by nothing else: LMTP for hopmail-server, Stalwart, Dovecot or Cyrus; SMTP otherwise.

- hopmail-server takes mail only over TLS from the first byte, from a client certificate: use the drain version that ships with it, and set `tls = true`, `cert` and `key`. The name in the certificate must equal the relay's [`hostname`](relay-config.md), or hopmail-server won't trust the relay's results. List that name in its [`lmtp.peer`](configuration.md) with the role `drain`.
- Aliases needn't exist there. Mail goes to each alias's target, a real mailbox.
- It sees the drain as the client, so its own SPF result is meaningless; ours is in `Authentication-Results`.
- Spam scoring and Sieve still apply, and belong there.
- If its `EHLO` or `LHLO` reply doesn't list `SMTPUTF8`, set [`fallback`](#fallback) before upgrading to 0.1.0-alpha.7 or later. From then on, marked mail with a header beyond ASCII is refused for such a server (DRN.5), even if the server took it before. The fallback mailbox gets it as an attachment; without one it stays in custody and alerts.

## Settings: `[drain]`

`/etc/hopmail/drain.toml` · [an example](../../examples/drain.toml) · [shared tables](configuration.md#shared-tables)

| Key | Default | |
| --- | --- | --- |
| `data_dir` | required | `custody/`, `custody.redb`, and `hash.key`, its own key for hashed recipients in logs. Where fsync means durable |
| `identities` | required | Files of `AGE-SECRET-KEY-PQ-1…` keys |
| `expect_stanzas` | required | Recipients every message is sealed to: `2`, or `[2, 3]` during a [rotation](edge-sealing.md#rotate) |
| `seal_recipients` | unset | The relay's `seal.recipients`, keys or files. Stored fields are sealed again to these when the relay's change; unset, the drain refuses |
| `concurrency` | `4` | Deliveries at once, and offers taken at once. Shared by new mail and retries; from 2 up, retries always leave one free |
| `max_message_size` | `25MiB` | Set it to the relay's. Larger is rejected, and memory is sized from it |
| `retry_interval` | `1m` | After downstream defers, doubling per attempt up to an hour. While it can't be reached at all, one message asks at this interval, no attempt counts, and all that waited go out once it answers. Refused or unopenable messages: hourly |
| `deferred_max` | `1d` | [With a fallback](#fallback) |
| `deferred_limit` | `5d` | [With a fallback](#fallback). Versions before 0.1.0-alpha.7 don't know this setting and won't start with it: remove it before going back to one |
| `deferred_room` | `256MiB` | [With a fallback](#fallback) |
| `refused_max` | unset | [With a fallback](#fallback) |
| `junk_header` | `X-Spam-Flag: YES` | Added for `disabled` aliases, and to mail the relay [marked as junk](relay.md#checks-at-the-earliest-stage-that-can-make-them) for failing DMARC. Empty adds none. Versions before 0.1.0-alpha.7 add it for aliases only: upgrade the drain before the relay |

> [!CAUTION]
> Never delete `custody.redb` or replace it with an older copy: the drain deletes files in `custody/` it doesn't know. If it's missing while `custody/` holds mail, the drain doesn't start, and says to move those files to `return/`. With nothing in `custody/`, as on a first start, it makes a new one.

**`[drain.link]`**

| Key | Default | |
| --- | --- | --- |
| `relay` | required | The relay's link address, `host:port` |
| `key` | required | The drain's link key, from `hopmail-drain link-key` |
| `relay_key` | required | The relay's link public key, `ed25519:…` |
| `initial_mtu` | unset | [See the link](relay.md#the-link) |

**`[drain.deliver]`**

| Key | Default | |
| --- | --- | --- |
| `lmtp` or `smtp` | required | `host:port` |
| `tls` | `false` | `true` starts TLS with the first byte, as hopmail-server expects. Versions before 0.1.0-alpha.7 don't know this setting and won't start with it: remove it before going back to one |
| `starttls` | `off` | `require` insists on STARTTLS, for a server that begins in the clear. Not together with `tls` |
| `ca` | system roots | With `tls` or `starttls`, the server's certificate must be for the host in `lmtp` or `smtp`, and is verified against this CA (PEM) |
| `cert`, `key` | none | The client certificate to show, with its chain, and its key (PEM). Both or neither, and only with `tls` or `starttls`. [More](#client-certificate) |
| `timeout`, `helo` | `2m`, `hopmail-drain` | |
| `fallback` | none | A mailbox for what the server refuses for good |
| `add_headers` | `{}` | Extra `Name = "value"` headers on every message |

With either kind of TLS, the drain offers the post-quantum hybrid X25519MLKEM768 first, the only one hopmail-server takes from it ([NET.2](../security/network.md#tls)), and the classical groups after it, for other servers.

## Client certificate

With `cert` and `key` set:

| | |
| --- | --- |
| **TLS** | 1.3 only. Mail waits in custody while the server offers less, or its certificate isn't for the host in `lmtp` or `smtp` |
| **Renewal** | Replace both files. They're looked at every minute, and at a SIGHUP. What can't be loaded is an error with `kind="tls"`, and the old pair stays in use. `ca` is read at the start only, and its own expiry isn't watched: restart the drain after changing it |
| **Expiry** | An error with `kind="certificate"`, daily, from 14 days ahead, or a third of its life if shorter ([NET.6](../security/network.md)) |

The sandbox lets the drain read the directory each file is in, so a renewed one may be moved into place.

## Fallback

| Setting | Does | Never counts |
| --- | --- | --- |
| `deliver.fallback` | Takes any `5xx`, a full mailbox or content filter included. Tries in turn: as it came, with `X-Hopmail-Fallback: refused; code=…` (codes only); from the empty sender with `X-Hopmail-Original-From`; as `message.eml` attached to a plain message | |
| `deferred_max` | One message deferred this long counts as refused | Time in which that mailbox took no other mail, so an outage never does; full mailbox or server (`452`, `x.2.2`, `x.3.1`) |
| `deferred_limit` | One message answered `4xx` for this long in all counts as refused, whatever the reason and whatever other mail the server takes. So none waits for ever because its mailbox gets no other mail, or is full | Time in which the server couldn't be reached, except up to an hour if the drain is restarted meanwhile |
| `deferred_room` | Once messages the server itself deferred 3 times or more exceed this together, the next deferral of one counts as refused, whatever the reason. A full fallback mailbox counts as a deferral too | A server that's down. One answering every delivery `4xx` for long can reach it |
| `refused_max` | Caps mail that server **and** fallback refuse in every form. The next one is deleted, once the fallback mailbox has taken a notice with sender, recipients, time and size (without addresses, if it refuses them). While it takes none, nothing is deleted | Any reply that wasn't `5xx`, or that said full (`x.2.2`, `x.3.1`, or `552` alone) |

Whoever reads the fallback mailbox may see other people's mail. Set `deferred_room` to about a fifth of the volume, and well above the size you're alerted at.

---
<small>Standards: [LMTP](../../references/smtp/rfc2033.txt) · [8BITMIME](../../references/smtp/rfc6152.txt) · [SMTPUTF8](../../references/smtp/rfc6531.txt) · [Status codes](../../references/smtp/rfc3463.txt) · Related: [Relay](relay.md) · [Sealing and keys](edge-sealing.md) · [Upgrade](edge-upgrade.md)</small>
