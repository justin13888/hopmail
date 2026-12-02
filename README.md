# hopmail

A small inbound mail relay. hopmail answers for your domain on port 25, accepts mail only for addresses you created, and holds each message in a queue it can't read. A drain running next to your real mail server later takes the message off the queue. The queue deletes its copy only after that server confirms it has the message.

It's for a mail server that sits somewhere private (at home, behind NAT, sometimes offline) while a small public host takes mail on its behalf. The public host never stores readable mail.

> **Status: design only. There is no code yet.** This README is the specification the first release is built against. Anything marked *to be measured* or *to be chosen* is open.

## Why

The missing piece is a public mail edge that:

1. keeps accepting mail while the real server is unreachable, for hours or weeks;
2. encrypts every message, headers included, before it first touches the edge's disk, to a key the edge doesn't hold;
3. hands mail over only when the real server confirms it has it;
4. creates aliases from a password manager's generator, with no new app;
5. runs in tens of megabytes.

| Project | What it is | Why it isn't this |
| --- | --- | --- |
| [Postfix](https://www.postfix.org/), [OpenSMTPD](https://www.opensmtpd.org/), [chasquid](https://blitiri.com.ar/p/chasquid/) | General or minimal MTAs | Queue plaintext and push to the next hop. A filter can encrypt, but the queue still holds plaintext metadata, and there's no alias API |
| [Haraka](https://haraka.github.io/) | Plugin-based SMTP server | The closest in spirit; sealing, a pull drain and aliases would all be plugins, on a Node runtime |
| [maddy](https://maddy.email/), [mox](https://www.xmox.nl/), [Stalwart](https://stalw.art/) | Complete mail servers | Much more than an edge needs. Stalwart's [encryption at rest](https://stalw.art/docs/encryption/at-rest/) leaves From, To and Subject readable |
| [addy.io](https://addy.io/), [SimpleLogin](https://simplelogin.io/) | Alias services | Forward by re-sending, so they need outbound mail and hold plaintext; full web stacks |

## Architecture

```mermaid
flowchart LR
  S[Sending servers] -- "SMTP :25, STARTTLS" --> Q
  F["Forwarding services, e.g. DuckDuckGo"] -- "SMTP :25" --> Q
  PM["Password manager generator"] -- "HTTPS alias API" --> Q
  subgraph Public host
    Q["hopmail queue<br/>recipients, policy, limits<br/>seals in memory"] --> SP[("Sealed spool<br/>ciphertext only")]
  end
  subgraph Private site
    D["hopmail drain<br/>holds the private key"] -- "LMTP or SMTP" --> M["Mail server<br/>IMAP, JMAP, storage, spam"]
  end
  D -- "pull over a private network, mutual TLS" --> Q
  M --> C[Mail clients]
```

One binary, two roles:

- **`hopmail queue`** runs on the public host. It speaks SMTP, checks recipients and policy, seals each message, writes only ciphertext, and serves the alias API and the drain's pull API. It never sends mail and never decrypts.
- **`hopmail drain`** runs beside the mail server. It connects out to the queue, takes sealed messages, decrypts them, and delivers them by LMTP or SMTP. It then tells the queue to delete each one, but only after the mail server has accepted it.

The drain connects out, so the private site needs no open port, and the queue holds no credential for the private site.

### One message, start to finish

```mermaid
sequenceDiagram
  participant S as Sender
  participant Q as hopmail queue
  participant D as hopmail drain
  participant M as Mail server
  S->>Q: EHLO, STARTTLS, MAIL FROM, RCPT TO
  Q-->>S: 250, or 4xx/5xx refused in session
  S->>Q: DATA (streamed, sealed chunk by chunk)
  Q->>Q: verify SPF, DKIM, DMARC; enforce limits; fsync the ciphertext
  Q-->>S: 250 queued
  D->>Q: lease next message
  Q-->>D: sealed message, lease id
  D->>D: open seal, check integrity
  D->>M: LMTP or SMTP delivery
  M-->>D: 250
  D->>Q: ack lease id
  Q->>Q: delete ciphertext
```

## Guarantees

- **`250` means durable.** The queue answers `250` only after the sealed message is on disk and fsynced. A crash before then leaves no file, and the sender retries.
- **Plaintext never touches the queue's disk.** The message is sealed while it streams in. Envelope addresses and authentication results go inside the seal. On disk outside the seal: an internal id, size, arrival time, a keyed hash of the recipient, and the counters the limits need.
- **Nothing is deleted until downstream says `250`.** A lease that isn't acknowledged expires, and the message is offered again.
- **At-least-once.** A crash between the mail server's `250` and the ack can deliver a message twice. Each message carries a stable id header so the mail server or a client can recognise the duplicate.
- **No bounces.** Every refusal happens during the SMTP session, so the sender's own server reports it. Once accepted, a message is never dropped by age; it alerts instead.

## Handoff modes

| Mode | Behaviour | Use when |
| --- | --- | --- |
| `queue` (default) | Accept, seal, spool; the drain pulls | The private site is sometimes offline |
| `proxy` | During DATA, relay to the drain or downstream in the same session, and answer the sender with downstream's reply. Nothing is stored | You want a pure proxy, like HAProxy, and accept refusing mail while downstream is down |
| `proxy-then-queue` | `proxy` while downstream answers, `queue` when it doesn't | You want minimal storage normally, and continuity during outages |

Transport between queue and drain is **pull** by default. **Push** is an option: the queue connects to a listener on the drain, still sending only sealed messages, for sites that prefer inbound connections.

## Recipients and aliases

There is no catch-all and no subaddressing. An address exists only if it's in the recipient directory.

- **Address:** the full address, matched exactly and case-insensitively.
- **Class:**
  - `direct` (anyone may send);
  - `handoff` (only an authenticated forwarding service may send, see below);
  - `system` (`postmaster`, which [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.1) requires).
- **State**, following JMAP MaskedEmail (below), plus one extension:
  - `pending`: just created; becomes `enabled` on its first message, and is deleted if none arrives within `pending_ttl`;
  - `enabled`: delivered normally;
  - `disabled`: accepted, and delivered marked for the junk folder;
  - `deleted`: refused with `550`;
  - `paused` (hopmail only): refused with `450`, so senders keep the mail and retry.
- **Limits:** optional expiry date, maximum messages and rate.
- **Delivery target:** the downstream mailbox, defaulting to one per instance. The original recipient goes inside the seal.
- **`forDomain`, `description`, `url`:** what the alias is for. Sealed to the drain key when written, so the queue never stores them readable.

### Alias APIs

Bitwarden's username generator talks to six alias services, each with its own API ([SDK](https://github.com/bitwarden/sdk-internal/tree/main/crates/bitwarden-generators/src/username_forwarders)):

| Service | Request | Auth | Site name sent as | Custom server URL |
| --- | --- | --- | --- | --- |
| addy.io | `POST /api/v1/aliases` `{domain, description}` | `Bearer` | Text inside `description` | **Yes** |
| SimpleLogin | `POST /api/alias/random/new?hostname=` `{note}` | `Authentication:` header | Query string | **Yes** |
| Fastmail | JMAP: session discovery, then `MaskedEmail/set` | `Bearer` | `forDomain` field | No |
| Forward Email | `POST /v1/domains/{domain}/aliases` `{labels, description}` | Basic | `labels` | No |
| Firefox Relay | `POST /api/v1/relayaddresses/` `{enabled, generated_for, description}` | `Token` | `generated_for` | No |
| DuckDuckGo | `POST /api/email/addresses`, no body | `Bearer` | Not sent | No |

That's six different APIs and one standard. Five are vendor REST shapes. Fastmail's is a [JMAP](https://jmap.io/) capability, [MaskedEmail](https://www.fastmail.com/dev/), and the only one with a published data model: an explicit lifecycle, a structured `forDomain`, server-set `createdAt`, `createdBy` and `lastMessageAt`, and batch create, update and query. Only addy.io and SimpleLogin can be pointed at another server, in the web, desktop, extension, Android and iOS clients ([iOS](https://github.com/bitwarden/ios)).

hopmail therefore uses two:

- **Native API: JMAP MaskedEmail.** `GET /.well-known/jmap` and `POST /jmap/api/`, with `MaskedEmail/get`, `/set`, `/changes` and `/query`, for the CLI and any client. Its lifecycle is the state list above. Clients built for Fastmail's masked email work against it, given a configurable server URL.
- **Bitwarden ingress: the addy.io endpoint**, translated to `MaskedEmail/set` (`create`, `state: pending`, `forDomain` parsed from the description). It's chosen over SimpleLogin's because it uses standard `Bearer` auth, chooses the domain, and keeps the site out of the URL and so out of access logs.

```
POST {server}/api/v1/aliases
Authorization: Bearer <token>
{"domain": "example.org", "description": "Website: shop.example. Generated by Bitwarden."}

201 {"data": {"email": "quiet-otter-lamp-42@example.org"}}
```

In Bitwarden, set Username → Forwarded email alias → **Addy.io**, with the server URL, a `create` token and the domain. One tap at sign-up creates the alias. Names are three words and two digits, never derived from the site.

Limits of this route:

- A generic forwarder for Bitwarden exists only as a [community proposal](https://community.bitwarden.com/t/generic-forwarded-email-service-api-specification/94686). If Fastmail's URL becomes configurable, the addy.io shim can go.
- Bitwarden sends the site's name; hopmail seals it at once, but the queue host sees it in memory.
- Each tap creates an alias, saved or not. `pending` deletes those that never receive mail.
- The device must reach the API when you tap.
- A web vault whose content security policy blocks other origins may refuse the call; the extension and the apps aren't affected. *To be checked.*

Tokens are scoped: `create` (generators), `manage` (everything in MaskedEmail) and `drain`. Revocable, stored hashed.

### Forwarding services (e.g. DuckDuckGo Email Protection)

A forwarding service sends everything to one destination you give it. Make that destination a `handoff` address used for nothing else. Only the forwarder itself may then deliver to it:

- the session must authenticate as the forwarder: SPF passing for its domain, or an aligned DKIM signature from it, checked live and never as a copied IP list;
- anything else is refused with `550`, so knowing the destination isn't enough to inject mail;
- the original sender's DKIM is verified again where it survived forwarding. The result goes inside the seal, so downstream can tell "authenticated original" from "vouched for by the forwarder only".

Which forwarded alias a message arrived on is only as reliable as the headers the forwarder adds. DuckDuckGo doesn't document them; *to be measured* from real forwarded mail.

## Policy

Each check runs at the earliest stage that has its information.

| Stage | Checks | Possible results |
| --- | --- | --- |
| Connect | PROXY header from a trusted proxy only; concurrency and rate per source (an IPv4 address or IPv6 /64) | Accept, delay, `421` |
| EHLO | Syntax; STARTTLS offered | Continue |
| MAIL | TLS required unless the policy exempts the source; size declared against limits | `530`, `552` |
| RCPT | Directory lookup, class, state, per-recipient rate; repeated unknown recipients slow, then cut off the source | `250`, `450`, `550` |
| DATA | Line endings (bare CR or LF refused, against [SMTP smuggling](https://www.postfix.org/smtp-smuggling.html)); size; SPF, DKIM, DMARC and ARC; handoff authentication; queue limits | `250`, `451`, `452`, `550`, `552` |

DMARC `p=reject` failures are refused; other results are recorded inside the seal for downstream. hopmail doesn't score content, run Sieve or query blocklists: content filtering belongs to the mail server, which can read the message.

## Queue limits

The queue protects itself, and never by dropping accepted mail:

| Limit | When reached |
| --- | --- |
| `max_message_size` | `552` at MAIL (declared size) or during DATA |
| `max_bytes`, `max_messages` | Above the high-water mark, new mail gets `452`, so senders keep it and retry. Accepting resumes below the low-water mark |
| `share.per_recipient`, `share.per_sender_domain` | One recipient or sending domain may use at most this fraction of the queue, so one flood can't fill it for everyone |
| `max_age` | Alert only. Mail is never dropped for age |
| `max_concurrency`, `per_source` | `421` or delayed greeting |

Memory is bounded by concurrency times a fixed per-session buffer, not by message size: messages are sealed as they stream.

## Sealing and keys

- **What's sealed:** the complete message as received, byte for byte, so DKIM still verifies downstream. With it: envelope, connection facts, authentication results and the alias note.
- **To whom:** every key in the `recipients` list: normally the drain's key plus an offline recovery key. Any one of them opens the message.
- **Format:** *to be chosen.* The requirement is a maintained Rust implementation, streaming, multi-recipient, and a post-quantum hybrid KEM (ML-KEM-768 with X25519); age-style and OpenPGP v6 are the candidates. A `none` mode exists for operators who trust the queue host's disk.
- **Rotation:** add the new key to `recipients`, deploy the drain with both private keys, remove the old one once the queue holds nothing sealed to it.
- **Pinning:** the drain is configured with the recipient set it expects, and refuses and alerts on any message sealed to an unexpected key.

## Threat model

The queue host is semi-trusted: assume its provider can read its disk and memory, and that it may be compromised.

| Who | Can | Can't |
| --- | --- | --- |
| Someone who copies the disk or backups | See sizes, arrival times, counts, hashed recipients | Read any message, header or alias note |
| Root on the running queue host | Read mail as it arrives; drop, delay or forge mail; add aliases; seal to a key of its own | Read mail already queued; reach the private site through the drain |
| A network attacker on port 25 | Strip STARTTLS from a sender that doesn't require it (that sender is then refused); see that mail flows | Read or alter mail sent with TLS |
| A forwarding service | Read the mail it forwards | Inject mail to `direct` aliases as anyone but itself |

Residual: TLS between senders and the queue is only as post-quantum as the sender's TLS. A drain that pins its key set detects a compromised queue sealing to a new key, but not one that only reads arriving mail.

## Configuration sketch

Keys and structure only.

```toml
[queue]
hostname = "mx.example.org"
listen = "[::]:2525"                        # behind a TCP proxy
proxy_protocol = { trusted = ["10.0.0.0/8"] }
tls = { cert = "/run/tls/tls.crt", key = "/run/tls/tls.key", require = true }
mode = "queue"                              # queue | proxy | proxy-then-queue
spool = "/var/lib/hopmail/spool"

[queue.limits]
max_message_size = "25MiB"
max_bytes = "4GiB"
max_messages = 50000
high_water = 0.9
low_water = 0.8
share = { per_recipient = 0.25, per_sender_domain = 0.25 }
max_age = "30d"
max_concurrency = 32
per_source = { connections = 4, rate = "20/min" }

[queue.seal]
recipients = ["/etc/hopmail/keys/drain.pub", "/etc/hopmail/keys/recovery.pub"]

[queue.api]
listen = "[::]:8080"
bitwarden_addy = true

[[class]]
name = "handoff-duck"
kind = "handoff"
require = { spf_domain = "duck.com", or_dkim_domain = "duck.com" }

[drain]
queue = "https://queue.internal.example.org"
identity = "/etc/hopmail/keys/drain.key"
expect_recipients = ["<fingerprint>", "<fingerprint>"]
deliver = { lmtp = "mail.internal.example.org:24" }
```

Recipients live in the queue's own store and change through the API or CLI, not the config file.

## Operations

- **Metrics:** Prometheus. Sessions and refusals by reason, queue bytes and messages against limits, oldest message age, lease and ack counts, seal and delivery errors.
- **Traces:** OTLP, one trace per session and per delivery.
- **Logs:** structured JSON. Addresses and subjects never appear; recipients are logged as keyed hashes.
- **Health:** `/healthz` (process) and `/readyz` (spool writable, keys loaded, limits below high water).
- **Runtime:** one static binary or container, non-root, read-only root filesystem, no capabilities, no outbound connections except DNS. A Kubernetes example ships with the first release. Memory target: tens of MiB at idle, *to be measured*.
- **Backups:** the spool is ciphertext and safe to back up anywhere. The recovery key belongs offline.

## Non-goals

- Mailbox storage, IMAP, JMAP, POP3 or webmail. The downstream mail server does these.
- Sending mail: no outbound delivery, forwarding to third parties, bounces or autoreplies.
- Calendars and contacts. Invitations arrive as ordinary mail.
- Content spam scoring, Sieve, mailing lists, DNS blocklists.
- Clustering. One queue and one drain per instance.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.
