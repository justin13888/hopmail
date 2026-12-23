# hopmail

A small inbound mail relay. hopmail answers for your domain on port 25, accepts mail only for addresses you created, and seals each message to a key it doesn't hold. A drain running next to your real mail server takes the sealed message from the relay over a link it dials itself. The relay deletes its copy only after that server confirms it has the message.

It's for a mail server that sits somewhere private (at home, behind NAT, sometimes offline) while a small public host takes mail on its behalf. The public host never stores readable mail.

> **Status: alpha.** `0.1.0-alpha.N` releases are in production on the author's own domain. [STABILIZATION.md](STABILIZATION.md) says what has to hold before `0.1.0`, and before anyone should call it stable.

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

Against [anonaddy](https://github.com/anonaddy/anonaddy)'s self-hosted design, the alias service closest in purpose:

| | anonaddy | hopmail |
| --- | --- | --- |
| Queue | Postfix's, then the app's own job queue | Sealed before the disk; usually held only in memory until the drain has it |
| Unknown recipients | Refused at RCPT (SQL lookup and a policy service) | Refused at RCPT, with one reply for every refusal so states can't be probed |
| Sender checks | Rspamd (SPF, DKIM, DMARC), Spamhaus DNSBLs, reverse DNS must resolve | SPF, DKIM, DMARC and ARC in-process; reverse DNS and HELO recorded, not enforced; no DNSBLs ([non-goals](#non-goals)) |
| Delivery | Re-sent from the alias service, so it needs outbound port 25 and its own reputation | Delivered to your own mail server through the drain; nothing outbound |
| Refused mail | Parsed from Postfix's log and shown to the user | Refused in the SMTP session; not in the owner's history (a gap) |

## Architecture

![The relay on a public host takes SMTP and alias requests and keeps only sealed messages; the drain at the private site dials it over a QUIC link with pinned keys, receives the sealed messages, and delivers them to the mail server.](docs/diagrams/architecture.svg)

Two binaries, each with its own image and chart:

- **`hopmail-relay`** runs on the public host. It speaks SMTP, checks recipients and policy, seals each message, writes only ciphertext, serves the alias APIs, and offers sealed mail to the drain over the link. It never sends mail and never decrypts.
- **`hopmail-drain`** runs beside the mail server. It dials the relay, receives sealed messages, opens them, and delivers them by LMTP or SMTP. Only after the mail server accepts a message does it tell the relay to delete it.

The drain dials out, so the private site needs no open port.

### One message, start to finish

![Sequence: at the end of DATA the relay offers the sealed message to the drain, which fsyncs it into custody and answers durable, and only then does the sender get 250; without a drain or an answer in time, the relay fsyncs it to its spool instead and offers it later. The drain then opens and delivers it at its own pace.](docs/diagrams/message-flow.svg)

## Guarantees

- **`250` means durable.** The relay answers `250` only once the sealed message is fsynced, file and directory, somewhere: in the drain's custody, or, when the drain doesn't take it within `link.handoff_timeout`, in the relay's own spool. A crash before then leaves nothing, and the sender retries.
- **Plaintext never touches the relay's disk, and usually nothing does.** The message is sealed while it streams in, held in memory, and handed to the drain at the end of DATA; the relay writes it only when the drain is away or slow. Envelope addresses and authentication results go inside the seal. On disk outside the seal: a random id, the size, the arrival time rounded to the minute, and the message's ledger number. Which recipient or sending domain a message is for is counted in memory only.
- **Always on disk somewhere.** The relay deletes a message only when the drain answers `durable`: it's fsynced in the drain's custody, still sealed. The drain deletes it only after the mail server accepted it for every recipient. A broken link, or no answer within `link.timeout`, and the relay offers it again; the drain recognises a repeat.
- **At-least-once.** Each recipient the mail server accepts is recorded before the next is tried, so a crash re-delivers at most to the recipient in hand. Each message carries the same `X-Hopmail-Id` every time, so the mail server or a client can drop the duplicate.
- **Byte for byte.** The drain prepends its headers (`Received`, `Authentication-Results`, `X-Hopmail-*`) and changes nothing else, so DKIM and S/MIME signatures still verify downstream. If the mail server lacks `8BITMIME` and a message needs it, the drain defers and alerts rather than send it altered; a missing `SMTPUTF8` counts as a refusal.
- **No bounces.** Every refusal happens during the SMTP session, so the sender's own server reports it. A message downstream refuses permanently stays in custody and alerts; nothing accepted is dropped, by age or otherwise, unless you set [`drain.refused_max`](#configuration). With [`drain.deliver.fallback`](#configuration) set, it goes to that mailbox instead.

## The link

The drain dials the relay over QUIC and keeps the connection up; the relay hands over each new message, and each spooled one, on its own stream, so one slow message never holds up the rest. Each side has an Ed25519 link key and pins the other's public key (raw public keys, RFC 7250): no certificates, no CA, and a peer with any other key fails the handshake. The cryptography is fixed: TLS 1.3 with `TLS_AES_256_GCM_SHA384`, post-quantum hybrid key exchange `X25519MLKEM768`, Ed25519 signatures.

The link key only proves who is talking; it can't open mail. Whoever steals the relay's key can pose as the relay to the drain, and whoever steals the drain's can receive sealed mail, still unopenable without the sealing key.

**The ledger** catches a message lost anyway, by a bug or a disk. Each message the relay accepts gets the next number in its epoch (one per relay start, no gaps), recorded by the drain as it takes custody. Every 30 seconds the relay sends the numbers it still holds and those whose sender got a `4xx`; any other number the drain doesn't have is an accepted message neither side has, logged as an error of kind `lost`. A number handed out just as the relay crashed is only a warning: that sender most likely never got its `250`.

The path MTU is discovered as QUIC runs, so nothing needs tuning. `link.initial_mtu` only skips the probing on a path known to carry larger datagrams, such as a WireGuard tunnel (1380).

## Recipients and aliases

There is no catch-all and no subaddressing. An address exists only if it's in the relay's directory.

- **Address:** the full address, matched exactly and case-insensitively. Generated ones are three words and two digits (`quiet-otter-lamp-42@example.org`), never derived from the site.
- **Class:** `direct` (anyone may send), a `handoff` class (only that forwarding service may send, [below](#forwarding-services-eg-duckduckgo-email-protection)), or `system`: `postmaster@` every domain, which [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.1) requires, delivered to `default_target`.
- **State**, following JMAP MaskedEmail, plus one extension:
  - `pending`: just created; becomes `enabled` on its first message, and is deleted if none arrives within `pending_ttl`;
  - `enabled`: delivered normally;
  - `disabled`: accepted, and delivered with the junk header (`drain.junk_header`) so the mail server files it as junk;
  - `deleted`: refused with `550`;
  - `paused` (hopmail only): refused with `450`, so senders keep the mail and retry.
- **Limits:** optional expiry (`550` after), maximum messages (`550` once reached) and rate (`450` over it).
- **Owner and target:** every alias belongs to a user. Mail goes to the alias's own target, else its owner's, else `default_target`. An admin can give an alias up to 8 inboxes, each getting every message: they're sealed apart and delivered, retried and recorded apart, so one that refuses never costs another its copy. Targets are sealed to `seal.recipients` (the drain's key and the recovery key) when set, like notes: the relay passes them on but can't read them back, and the API shows only whether there is one. The original recipient travels inside the seal and arrives as `X-Hopmail-Original-To`.
- **Note:** `forDomain`, `description` and `url` say what the alias is for, and `tag` labels it for filing. `forDomain` holds up to 255 bytes, `description` and `url` 2048 each, since the note travels with the mail. They're sealed to `seal.recipients` when written, so the relay never stores them readable; the drain adds `forDomain` as `X-Hopmail-Alias-For` and `tag` as `X-Hopmail-Tag` (match it in Sieve: `header :is "X-Hopmail-Tag" "shopping"`).

Users come from OpenID Connect sign-in (`oidc:<subject>`), or from `hopmail-relay user add` (`local:<name>`). Admins are the members of `oidc.admin_group`, or users added with `--admin`; they see the spool and all users in the web UI, but not other people's aliases.

**Delegates:** a person sees and changes only their own aliases, and so does each of their API tokens. To help someone with theirs, an admin names a delegate, in the web UI or with `hopmail-relay user delegate add OWNER DELEGATE`. The delegate then switches to that person's aliases in the web UI, to create them and change their state, note and limits; not to their inboxes, tokens, account key or history, and never through an API token. Both people see the delegation in the web UI. Every change is logged with the delegate's id, and recorded in the owner's history with their name once the owner has an account key. The delegate sees the addresses made from then on, each sealed to their own account key as well. Removing the delegation stops their next change, even one in a request already running, and deletes those copies.

### Alias APIs

Bitwarden's username generator talks to six alias services, each with its own API ([SDK](https://github.com/bitwarden/sdk-internal/tree/main/crates/bitwarden-generators/src/username_forwarders)). Only one has a published data model, Fastmail's [JMAP](https://jmap.io/) [MaskedEmail](https://www.fastmail.com/dev/): an explicit lifecycle, a structured `forDomain`, and batch create, update and query. Only two, addy.io and SimpleLogin, can be pointed at another server in every Bitwarden client. hopmail therefore serves two:

- **Native API: JMAP MaskedEmail.** `GET /.well-known/jmap` and `POST /jmap/api/` with `MaskedEmail/get`, `/set`, `/changes` and `/query`, plus `Core/echo`. Extension properties: `class`, `messageCount`, `expiresAt`, `maxMessages`, `rate`, `email` to choose an address, and for admins `target`, one inbox or a list. The note fields are write-only: they're sealed, so `get` returns them empty. Result references aren't supported.
- **Bitwarden: the addy.io endpoint**, `POST /api/v1/aliases`, which creates a `pending` alias with `forDomain` parsed from the description. Chosen over SimpleLogin's because it uses standard `Bearer` auth, takes the domain, and keeps the site out of the URL and so out of access logs. Turn it off with `api.bitwarden_addy = false`.

In Bitwarden: Generator → Username → Forwarded email alias → **Addy.io**, with your `public_url` as the server URL, a `create` token, and one of your alias domains. One tap at sign-up creates the alias.

Limits of this route:

- Bitwarden sends the site's name; hopmail seals it at once, but the relay host sees it in memory.
- Each tap creates an alias, saved or not. `pending` deletes the ones that never receive mail.
- The device must reach the API when you tap.
- A web vault whose content security policy blocks other origins may refuse the call; the extension and the apps aren't affected. *To be checked* ([STABILIZATION.md](STABILIZATION.md)).

**Tokens** (`Authorization: Bearer hmc_…` or `hmm_…`) are per user and scoped: `create` may only create aliases, `manage` may do everything in MaskedEmail for that user's aliases. Only a hash is stored; the secret is shown once. Tokens never carry admin rights. Make them in the web UI or with `hopmail-relay token create`.

The OpenAPI 3.1 document is [`openapi/public.openapi.json`](openapi/public.openapi.json), and `hopmail-relay openapi` prints it.

### Web UI

Set `api.web_ui = true` and configure `api.oidc` to serve a small UI at `/` (78 KB of script gzipped, compiled into the binary): your aliases with search, state changes and creation; your API tokens and the Bitwarden settings; your account key; and for admins, the spool's fill, the users and their delegates.

The relay keeps an alias's address only sealed to its owner's **account key**, a post-quantum age key the browser makes and unlocks with a passphrase, or with a recovery key shown once. The relay can't open it and can't reset it. The web UI creates aliases only once you have the key. API tokens (a password manager, a JMAP client) may create them without one, since the client keeps the address it gets back; such aliases keep no address on the relay until you type it back in the web UI once you have the key. API clients get `sealedEmail` rather than `email` for existing aliases. The same key opens your **history**: each alias's creation (how, with which token, for which site), its changes, and hourly counts of the mail it accepted with their DMARC results, for the last `history_days` active days. The relay writes it sealed, keeping each day's key only in memory. Sign-in is OpenID Connect with PKCE, handled by the server: the browser holds only an HttpOnly, `SameSite=Strict` session cookie. Register `{public_url}/auth/callback` as the redirect URI.

### Forwarding services (e.g. DuckDuckGo Email Protection)

A forwarding service sends everything to one destination you give it. Make that destination an alias of a `handoff` class, used for nothing else. Only the forwarder may then deliver to it:

- the session must authenticate as the forwarder: SPF passing for its domain, or a valid DKIM signature from it (`[[relay.class]] require`), checked live, never against a copied IP list;
- anything else is refused with `550`, so knowing the destination isn't enough to inject mail. The `refused` log line with `reason` `handoff` says what the sender did present (`spf`, `spf_domain`, and at DATA `dkim_pass`), which is what `require` should name;
- the original sender's DKIM is verified again where it survived forwarding. The result goes inside the seal and arrives in `Authentication-Results` and `X-Hopmail-Handoff`, so the mail server can tell "authenticated original" from "vouched for by the forwarder only".

Which forwarded alias a message arrived on is only as reliable as the headers the forwarder adds. DuckDuckGo doesn't document them; *to be measured* from real forwarded mail.

A forwarder's reply feature (DuckDuckGo's "Duck Address replies") needs the destination's domain to send mail, as the destination address. hopmail's domains send nothing, so replies through the forwarder aren't available with hopmail alone; receiving is unaffected.

## Policy

Each check runs at the earliest stage that has its information.

| Stage | Checks | Possible results |
| --- | --- | --- |
| Connect | PROXY header from `proxy_protocol.trusted` networks only; `max_concurrency`; `per_source` sessions and rate (an IPv4 address or IPv6 /64); a client that talks before the greeting, which waits `banner_delay` | Accept, `421`, `554` |
| EHLO | Syntax; STARTTLS offered when `tls` is set | Continue |
| MAIL | TLS required (unless `tls.exempt`); declared size against `max_message_size` and the spool | `530`, `552`, `452` |
| RCPT | Directory, class, state, alias limits; `max_recipients`; repeated unknown recipients slow, then cut off the source ([`max_unknown_recipients`](#configuration)) | `250`, `450`, `452`, `550`, `421` |
| DATA | Line endings (bare CR or LF refused and the session closed, against [SMTP smuggling](https://www.postfix.org/smtp-smuggling.html)); size; SPF, DKIM, DMARC and ARC; handoff authentication; spool limits | `250`, `451`, `452`, `550`, `552` |

DMARC failures under `p=reject` are refused (`auth.enforce_dmarc_reject`); every other result goes inside the seal for downstream, in the `Authentication-Results` header: SPF, DKIM, DMARC, ARC, `iprev` (forward-confirmed reverse DNS), and whether the EHLO name resolves to the client. hopmail doesn't score content, run Sieve or query blocklists: content filtering belongs to the mail server, which can read the message. Reply texts don't say why an address was refused, so addresses can't be probed for their state.

## Queue limits

The relay protects itself, and never by dropping accepted mail:

| Limit | When reached |
| --- | --- |
| `max_message_size` | `552` at MAIL (declared size) or during DATA |
| `max_bytes`, `max_messages` | Above `high_water` of either, new mail gets `452`, so senders keep it and retry. Accepting resumes below `low_water`. Messages still arriving count toward it |
| `min_free` | A message that would leave the spool's disk with less than this free gets `452` |
| `share.per_recipient`, `share.per_sender_domain` | One recipient or sending domain may hold at most this fraction of the spool, so one flood can't fill it for everyone |
| `max_age` | Alert only. Mail is never dropped for age |
| `max_concurrency`, `per_source` | `421` |

Memory is bounded by concurrency times a fixed per-session buffer, not by message size: messages are sealed as they stream.

## Sealing and keys

- **What's sealed:** the complete message as received, byte for byte, so DKIM still verifies downstream; with it the envelope, connection facts, TLS details, authentication results and the handoff verdict.
- **Format:** [age](https://age-encryption.org), with post-quantum hybrid recipients (ML-KEM-768 with X25519, `age1pq1…` keys, stanza type `mlkem768x25519`). It streams, takes several recipients, and has a maintained Rust implementation by one of its designers. `seal.none = true` stores plaintext, for operators who trust the relay host's disk.
- **To whom:** every key in `seal.recipients`: normally the drain's key plus an offline recovery key. Any one of them opens the message. `hopmail-drain keygen --out drain.key` writes a private key (mode 0600) and prints its public key.
- **Pinning:** `drain.expect_stanzas` is how many recipients a message must be sealed to, or a list of counts while keys rotate. A message sealed to any other count is refused and alerted on: the relay may be sealing to a key of its own. It stays in custody for you to look at. Targets and alias notes are checked the same way.
- **Stored fields:** each user's and alias's target and each alias note sit in the relay's `state.redb`, sealed to `seal.recipients`; the relay can't open them. When it starts with a different set, it sends them over the link to the drain, which seals them again to `drain.seal_recipients` (the same keys, listed in the drain's own config so the relay can't choose them). Until every one is done it warns (`kind="seal"`) every 5 minutes.
- **Rotation:**
  1. On the drain, add the new private key to `identities` beside the old one, list the old and new counts in `expect_stanzas` (e.g. `[2, 3]`), set `seal_recipients` to the new set, and restart it.
  2. Set the relay's `seal.recipients` to the new set and restart it. New mail is sealed to it, and the stored fields are sealed again.
  3. The old key is no longer needed once the relay logs `every stored target and note is sealed to the current seal.recipients`, and both `hopmail_relay_spool_oldest_seconds` and `hopmail_drain_custody_oldest_seconds` are shorter than the time since step 2. Messages still held, such as ones downstream refused, were sealed to the old set.
  4. Remove the old key from `identities` and set `expect_stanzas` to the new count.
- **Taking messages out of custody:** move `custody/<id>.hop` elsewhere and restart the drain, which forgets each one whose file is gone and logs it as `lost`. The copies stay sealed. To deliver one after all, copy it whole into `data_dir/return/`, readable and deletable by the drain, and restart it again. One that doesn't open, or is another message than its name says, stays there as `<id>.taking` until you rename or remove it. It then goes to all its recipients, also to any that had it before.
- **Recovery:** the recovery key opens any message, in the relay's `data_dir/spool/<id>.hop` or the drain's `data_dir/custody/<id>.hop`, with an `age` CLI that knows `mlkem768x25519` (Go age 1.3.0 or later): `age -d -i recovery.key <id>.hop > frame`. Files in either `tmp/` are unfinished writes, deleted at startup. The frame is `HOPMAIL1`, the message exactly as received, the metadata as JSON, its length (u32, big-endian) and `HOPMEND1`; splitting it is up to you, starting from the length just before `HOPMEND1`. In the metadata's `recipients`, `target` is set only when it's `default_target`; an alias's or owner's target is in `sealed_target`, and the alias note in `note`, each base64 of another such frame whose message is the address, or the note as JSON. Decode and open them with the same key. `age-inspect` before 1.4.0 reports these files' post-quantum status as unknown: the age crate adds a random `*-grease` stanza to each, which wraps no key and which pinning skips.

## Threat model

The relay host is semi-trusted: assume its provider can read its disk and memory, and that it may be compromised.

| Who | Can | Can't |
| --- | --- | --- |
| Someone who copies the disk or backups | See how many aliases each user has, in which states; with the directory key too, test whether a guessed address is an alias. Sizes and counts of spooled messages, and when they arrived (to the minute in hopmail's records, exactly in the files' inode ctime, which no filesystem lets a process set: put `data_dir` on an encrypted filesystem) | Read any message, header, alias note or target; tell who a spooled message is for |
| Root on the running relay host | Read mail as it arrives, and see which alias it's for; read the day's history; drop, delay or forge mail; add aliases; serve a web UI that takes an account key the next time it's unlocked | Read mail already spooled, or earlier days' history; seal to an extra key unnoticed; reach the private site through the drain |
| Another unprivileged user on the relay or drain host | See that `data_dir` exists | Read anything in it: both binaries create its files 0600 and its directories 0700, whatever the umask |
| A network attacker on port 25 | Strip STARTTLS from a sender that doesn't require it (that sender is then refused with `530`); see that mail flows | Read or alter mail sent with TLS |
| A forwarding service | Read the mail it forwards | Inject mail to `direct` aliases as anyone but itself |

The "Can't" column assumes the recovery key stays offline: it opens every message on either disk, and every target and note in `state.redb`.

Hiding mail from someone watching the running relay is out of scope: whoever controls it sees each message on its way in. What hopmail limits is what they get by coming later, or by taking a copy.

Residual: TLS between senders and the relay is only as post-quantum as the sender's TLS. Pinning detects a compromised relay sealing to an extra key, but not one that only reads arriving mail. [SECURITY.md](SECURITY.md) covers the web UI's sign-in and how to report a vulnerability.

## Install

| What | Where |
| --- | --- |
| Binaries, `x86_64` and `aarch64` Linux | [Releases](https://github.com/justin13888/hopmail/releases), with build provenance |
| Container images | `ghcr.io/justin13888/hopmail-relay:<version>` and `ghcr.io/justin13888/hopmail-drain:<version>`, multi-arch |
| Helm charts | `oci://ghcr.io/justin13888/charts/hopmail-relay` and `…/hopmail-drain` |
| From source | `cargo install hopmail-relay --locked`, `cargo install hopmail-drain --locked` |

**Runtime assumptions.** The binaries link glibc dynamically and need glibc 2.35 or newer; the images are distroless (glibc, CA certificates, no shell) and run as uid 65532 with a read-only root. glibc's allocator is fine at the expected scale (tens of concurrent sessions, tens of MiB); musl's degrades under multi-threaded load, which is why there's no static build. The relay's `data_dir` must be on a local filesystem where fsync means durable. The [Containerfile](Containerfile) has the reasoning.

**Memory** follows from the config: SMTP sessions and `inflight_memory` on the relay; on the drain, `concurrency` messages of up to `max_message_size`, each held whole while it's received and while it's delivered. `size` adds it up; at the defaults, about 210 MiB for the relay and 380 MiB for the drain. Each warns at startup (kind `memory`) when its cgroup's limit is lower.

**Hardening.** Both binaries turn off core dumps and make themselves undumpable before reading a key, abort on panic (logging where, never what), and confine themselves with Landlock (Linux 5.13+) to their own files and `data_dir`. Plaintext and keys in memory are zeroed when dropped. Run hosts without swap: memory hopmail can't reach (a dependency's buffers, the kernel's) could otherwise be paged to disk.

### Quickstart

1. On the private site, make the keys, and a recovery key to keep offline:
   ```sh
   hopmail-drain keygen --out /etc/hopmail/keys/drain.key  # prints age1pq1…
   hopmail-drain keygen --out recovery.key                 # prints age1pq1…; store offline
   ```
2. Make the link keys, one per side (each prints the public key the other side pins), and the relay's directory key:
   ```sh
   hopmail-relay link-key --out /etc/hopmail/keys/relay-link.key  # prints ed25519:…, for the drain's link.relay_key
   hopmail-drain link-key --out /etc/hopmail/keys/drain-link.key  # prints ed25519:…, for the relay's link.drain_key
   hopmail-relay directory-key --out /etc/hopmail/keys/directory.key  # back it up apart from data_dir
   ```
3. Configure the relay from [`examples/relay.toml`](examples/relay.toml) and the drain from [`examples/drain.toml`](examples/drain.toml), then check each with `hopmail-relay config check` and `hopmail-drain config check`.
4. Start them: `hopmail-relay run` on the public host, `hopmail-drain run` beside the mail server. They log JSON to stdout and stop cleanly on SIGTERM.
5. Point your domain's MX record at the relay, open its link port to the drain (UDP), and make an address:
   ```sh
   hopmail-relay user add me --target me@mail.internal
   hopmail-relay alias add --user local:me hello@example.org
   ```
6. Optional: set up `[relay.api]` and a token for Bitwarden (`hopmail-relay token create --user local:me --scope create bitwarden`).

Try the whole thing locally with `mise run dev`: relay, drain, Dex for sign-in and Mailpit as the mail server, on loopback ([compose.dev.yaml](compose.dev.yaml)).

### Kubernetes

Install one chart per side, usually in different clusters. Make the keys on a workstation with the release binaries (the images are distroless, and files they write belong to uid 65532), one directory per Secret:

```sh
mkdir relay-keys drain-keys
hopmail-drain keygen --out drain-keys/drain.key > relay-keys/drain.pub
hopmail-drain keygen --out recovery.key > relay-keys/recovery.pub  # keep recovery.key offline
hopmail-drain link-key --out drain-keys/link.key   # prints the relay's link.drain_key
hopmail-relay link-key --out relay-keys/link.key   # prints the drain's link.relay_key
hopmail-relay directory-key --out relay-keys/directory.key  # back it up apart from data_dir
cp relay-keys/drain.pub relay-keys/recovery.pub drain-keys/  # the drain's seal_recipients
kubectl create secret generic hopmail-keys --from-file=relay-keys        # relay's cluster
kubectl create secret generic hopmail-drain-keys --from-file=drain-keys  # drain's cluster
```

Write `relay.toml` and `drain.toml` from the charts' `ci/` examples with those files under `/etc/hopmail/keys/` (`seal.recipients` and the drain's `seal_recipients` list both `.pub` files, so `expect_stanzas = 2`). Each config's `telemetry.listen` must use the chart's `metrics` port, which the probes use. Then install, naming the version while it's a pre-release (Helm skips those otherwise):

```sh
helm install mx oci://ghcr.io/justin13888/charts/hopmail-relay --version 0.1.0-alpha.1 --set-file config=relay.toml -f relay-values.yaml
helm install drain oci://ghcr.io/justin13888/charts/hopmail-drain --version 0.1.0-alpha.1 --set-file config=drain.toml -f drain-values.yaml
```

The relay runs as a one-replica StatefulSet with its `data_dir` on a volume, SMTP on a LoadBalancer Service (port 25 to the chart's `smtp` port) with `externalTrafficPolicy: Local` (so the client's address, which SPF and rate limits need, survives; leave `proxy_protocol` unset then), and the link on its own UDP LoadBalancer Service, which may get a different address. Mount the SMTP certificate's Secret through `volumes` too; certificates reload when the files change. The charts have no Ingress: route `public_url`'s host and each `mta-sts.<domain>` over HTTPS to the relay's ClusterIP Service, port `api`. Run the management commands with `kubectl exec mx-relay-0 -- hopmail-relay user add …` (the pod is `<release>-relay-0`). The chart can add a NetworkPolicy, a ServiceMonitor and alerting rules for [what to watch](#what-to-watch). Each chart's `values.yaml` ([relay](charts/hopmail-relay/values.yaml), [drain](charts/hopmail-drain/values.yaml)) documents every value.

Without a LoadBalancer, a TCP proxy on a node can take port 25 and forward to the relay with PROXY v2: set `smtpService.type: ClusterIP` with a fixed `smtpService.clusterIP` for it to forward to, set `relay.proxy_protocol.trusted` to the proxy's source address as the pod sees it, and limit `networkPolicy.ingress.smtp` to that address. `hostPorts` binds a port on the node itself, with `hostIP` to keep the link on one interface, such as a private network that reaches the drain's site.

### DNS

Besides the MX record for the relay's `hostname`, with `A`/`AAAA` records for that name at the SMTP Service's address (and a name for the link Service's address, for the drain's `link.relay`, if it differs):

- **MTA-STS** tells senders to require TLS with a valid certificate. Set `api.mta_sts`, serve the API as `https://mta-sts.<domain>` for each domain (a certificate for that name), and publish `_mta-sts.<domain> TXT "v=STSv1; id=…"` with the id the relay logs at startup; it changes when the policy does. Start with `mode = "testing"`.
- **TLS-RPT**: `_smtp._tls.<domain> TXT "v=TLSRPTv1; rua=mailto:…"` asks senders for daily reports of TLS failures. Point it at an alias.
- **DANE**, for senders that validate DNSSEC, needs a signed zone: publish `_25._tcp.<hostname> TLSA 3 1 1 <hash>`, the SHA-256 of the certificate's public key (`openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`). Renew with the same key (certbot `--reuse-key`; cert-manager `privateKey.rotationPolicy: Never`, since newer versions default to `Always`), or publish the next key's record a few TTLs before switching. A record that doesn't match makes those senders defer, never fall back to plaintext; the relay checks hourly and warns (kind `tls`). A sender whose own resolver fails DNSSEC defers only its own mail.
- **No sending**: hopmail never sends, so a domain that only receives through it says so, and receivers refuse mail forged from it. Publish `<domain> TXT "v=spf1 -all"`, `_dmarc.<domain> TXT "v=DMARC1; p=reject"` (add `rua=mailto:…` pointing at an alias on the same domain for aggregate reports), and either no DKIM key or the null key `*._domainkey.<domain> TXT "v=DKIM1; p="`. Skip these for a domain that also sends from elsewhere.

### The mail server

Give the drain a listener of its own, reachable only from the drain (LMTP for Stalwart, Dovecot or Cyrus; SMTP otherwise). Aliases needn't exist on the mail server: the drain delivers to each alias's target, a real mailbox, and `X-Hopmail-Original-To` and `X-Hopmail-Tag` say which alias it came through, for filing rules. The mail server sees the drain as the client, so its own SPF checks are meaningless on that listener; hopmail's `Authentication-Results` carries the real ones. Its content filtering (spam scoring, Sieve) still applies, and is where that belongs.

## Configuration

One TOML file per binary, `/etc/hopmail/relay.toml` or `/etc/hopmail/drain.toml` unless `-c` or `HOPMAIL_CONFIG` says otherwise. Unknown keys are errors. Durations are like `30s`, `5m`, `7d`; sizes like `25MiB`; rates like `20/min`. In the tables below, a key `a.b` is TOML's dotted key: `b` under `[table.a]`. [`examples/`](examples) has every table.

**`[log]`, `[telemetry]`, `[sandbox]`** (both)

| Key | Default | |
| --- | --- | --- |
| `log.level` | `info` | A `tracing` filter. Bare `debug`/`trace` apply to hopmail only. `RUST_LOG` and `-v`/`-q` override it |
| `log.format` | `json` | `json` (one object per line) or `pretty` |
| `log.refusals` | `info` | The level the relay logs SMTP refusals at: `info` or `debug`. At most ten lines a minute per source |
| `telemetry.listen` | off | `/metrics`, `/healthz`, `/readyz`. Unauthenticated: keep it private |
| `telemetry.otlp_endpoint` | off | OTLP/HTTP traces, e.g. `http://otel-collector:4318` |
| `telemetry.otlp_sample_ratio` | `1.0` | Fraction of traces kept |
| `sandbox.enabled` | `true` | Landlock; turn off only to rule it out while debugging |
| `sandbox.read` | `[]` | Extra paths to allow reading, beyond the files the config names |

**`[relay]`**

| Key | Default | |
| --- | --- | --- |
| `hostname` | required | Greeting, EHLO and `Received:` name; should match the MX record and certificate |
| `domains` | required | Domains answered for; the first is the default for generated aliases |
| `alias_domains` | all of `domains` | Which of `domains` users may make aliases in, the first by default, through every API and the web UI. `alias add` may still use any of `domains`, and aliases already on the others keep delivering |
| `listen` | `[::]:25` | SMTP |
| `proxy_protocol.trusted` | off | CIDRs that must send a PROXY v1/v2 header |
| `tls.cert`, `tls.key` | off | STARTTLS certificate (PEM), reloaded on change |
| `tls.require`, `tls.exempt` | `true`, `[]` | Refuse MAIL before STARTTLS (`530`), except from these CIDRs |
| `data_dir` | required | `spool/`, `state.redb`, `hash.key`, `control.sock` |
| `directory_key_file` | required | Key the alias directory is indexed by, so `state.redb` holds no addresses. Outside `data_dir`, on a secret mount; back it up apart from `data_dir`: without it every alias is unknown |
| `pending_ttl` | `7d` | Unclaimed `pending` aliases are deleted after this |
| `history_days` | `365` | Days of each user's history kept, counting only days with activity (and relay restarts), so `state.redb` holds no dates |
| `chosen_alias_limit` | `10` | Addresses a new user may choose rather than have generated, deleted ones included. An admin changes it per user with `user set-limit` or in the web UI |
| `default_target` | none | Mailbox for aliases whose owner has no target, and for `postmaster@` |
| `seal.recipients` | required | `age1pq1…` keys, or files of them |
| `seal.none` | `false` | Store plaintext instead |
| `auth.resolver` | `system` | DNS for SPF/DKIM/DMARC/ARC: `system`, `cloudflare`, `google`, `quad9` |
| `auth.enforce_dmarc_reject` | `true` | `550` for DMARC `fail` under `p=reject` |

**`[relay.limits]`**

| Key | Default | Key | Default |
| --- | --- | --- | --- |
| `max_message_size` | `25MiB` | `max_age` | `30d` (alert only) |
| `max_bytes` | `4GiB` | `max_concurrency` | `32` |
| `max_messages` | `50000` | `per_source.connections` | `4` |
| `high_water`, `low_water` | `0.9`, `0.8` | `per_source.rate` | `20/min` |
| `share.per_recipient` | `0.25` | `max_recipients` (an alias counts once per inbox) | `50` |
| `share.per_sender_domain` | `0.25` | `max_unknown_recipients` | `10` per hour |
| `idle_timeout` | `5m` | `inflight_memory` | `64MiB` |
| `min_free` | `256MiB` | `banner_delay` | `2s` |
| `session_timeout` | `30m` | `data_timeout` | `20m` |

`session_timeout` caps a whole session and `data_timeout` one message's DATA, against senders that trickle bytes to stay under `idle_timeout`; both end with `421`.

`max_unknown_recipients` counts unknown and malformed recipients per source (an IPv4 address or IPv6 /64), in memory, for an hour from the source's first one; a restart resets the count. Up to the limit each gets its `550` at once; past it, each `550` waits (count − limit) seconds, at most 10. At twice the limit the session ends with `421`, and the source's new connections get `421` until the hour is up. A monitoring probe that checks the `550` for an unknown address must stay under these.

`inflight_memory` is what sessions may hold, together, of sealed messages on their way to the drain; a message that doesn't fit, or would take over a quarter of it, is written to the spool's `tmp/` as it arrives.

**`[[relay.class]]`**: `name`, `kind = "handoff"`, and `require.spf_domain` and/or `require.dkim_domain`; either passing is enough.

**`[relay.api]`**: the public HTTP API. Off if absent. Put TLS in front of it.

| Key | Default | |
| --- | --- | --- |
| `listen` | required | |
| `public_url` | required | `https://…` as clients see it |
| `bitwarden_addy` | `true` | Serve `POST /api/v1/aliases` |
| `web_ui` | `false` | Serve the UI at `/`; needs `oidc` |
| `oidc.issuer`, `oidc.client_id`, `oidc.client_secret_file` | required | `https` unless loopback |
| `oidc.scopes` | `[]` | Beyond `openid email profile` |
| `oidc.groups_claim` | `groups` | An array of names, a string of them split on spaces or commas, or an object whose keys are the names |
| `mta_sts.mode` | off | `testing`, `enforce` or `none`; serves `/.well-known/mta-sts.txt` |
| `mta_sts.mx`, `mta_sts.max_age` | `[hostname]`, `7d` | |
| `oidc.admin_group`, `oidc.user_group` | none | Admins; if set, the only users allowed to sign in |
| `oidc.target_claim` | `email` | A new user's delivery target (only if `email_verified` isn't false) |
| `oidc.target_template` | none | Replaces `target_claim`: a new user's target built from string claims, e.g. `{preferred_username}@mail.example.com`. A missing claim, or a result that isn't one address, leaves them on `default_target`. Use claims users can't choose themselves |
| `oidc.session_ttl` | `12h` | |

**`[relay.link]`**

| Key | Default | |
| --- | --- | --- |
| `listen` | required | UDP address the drain dials |
| `key` | required | The relay's link key; `hopmail-relay link-key` makes one |
| `drain_key` | required | The drain's link public key, `ed25519:…` |
| `initial_mtu` | unset | See [the link](#the-link) |
| `handoff_timeout` | `5s` | How long the session waits at the end of DATA for the drain to take a message before spooling it. Only the sender's wait depends on it |
| `timeout` | `10m` | How long the drain gets to answer for a spooled message before it's held back and offered again |
| `retry_interval` | `1m` | How long a message the drain didn't deliver waits before it's offered again |

**`[drain]`**

| Key | Default | |
| --- | --- | --- |
| `data_dir` | required | Custody: `custody/` (sealed files) and `custody.redb`; `hash.key`, the drain's own key behind the hashed recipients in its logs. Must be a filesystem where fsync means durable. Never delete `custody.redb` or replace it with an older copy: the drain deletes files in `custody/` that it doesn't know (if it's missing or empty, the drain doesn't start) |
| `identities` | required | Files of `AGE-SECRET-KEY-PQ-1…` keys |
| `expect_stanzas` | required | Recipients every message is sealed to, e.g. `2`, or `[2, 3]` during a rotation; see [pinning](#sealing-and-keys) |
| `seal_recipients` | unset | The relay's `seal.recipients` (`age1pq1…` or files), which the drain seals stored targets and notes to again when the relay's keys change. Unset, it refuses; see [stored fields](#sealing-and-keys) |
| `concurrency` | `4` | Deliveries at once, and offers taken from the relay at once. Places are shared between new mail and retries: from 2 up, retries always leave one free |
| `max_message_size` | `25MiB` | Set it to the relay's `limits.max_message_size`. A larger sealed message is rejected, and memory is sized from it |
| `retry_interval` | `1m` | Wait after downstream defers a message, doubling per attempt up to an hour. Refused or unopenable messages are retried hourly |
| `deferred_max` | `1d` | With a `deliver.fallback`: how long the server may defer one message (`4xx`) before that counts as refusing it, so it goes to the fallback mailbox. Only time in which the same mailbox took other mail counts, and a reply that the mailbox or the server is full (`452`, `x.2.2`, `x.3.1`) doesn't, so an outage never does |
| `deferred_room` | `256MiB` | With a `deliver.fallback`: once messages the server itself deferred three times or more take more than this together, the next deferral of one of them counts as a refusal, whatever the reason. A full fallback mailbox counts as a deferral too. A server that answers every delivery with `4xx` for long can reach it; one that is down can't. Whoever reads the fallback mailbox then sees other people's mail, so choose about a fifth of the volume, and well above the size at which you're alerted |
| `refused_max` | unset | How much mail the server and the fallback mailbox both refuse in every form may stay in custody. The next such message is deleted, if every reply to it was `5xx` and none said a mailbox or the server is full (`x.2.2`, `x.3.1`, or `552` alone), once the fallback mailbox has taken a notice with its sender, recipients, time and size (without the addresses, if it refuses them); while it takes none, nothing is deleted. Needs `deliver.fallback`. Unset, there is no limit |
| `junk_header` | `X-Spam-Flag: YES` | Added for `disabled` aliases |

**`[drain.link]`**

| Key | Default | |
| --- | --- | --- |
| `relay` | required | The relay's link address, `host:port` |
| `key` | required | The drain's link key; `hopmail-drain link-key` makes one |
| `relay_key` | required | The relay's link public key, `ed25519:…` |
| `initial_mtu` | unset | See [the link](#the-link) |

**`[drain.deliver]`**

| Key | Default | |
| --- | --- | --- |
| `lmtp` or `smtp` | required | `host:port` |
| `starttls`, `ca` | `off`, system roots | `require` to insist on STARTTLS, verified against `ca` |
| `timeout`, `helo` | `2m`, `hopmail-drain` | |
| `fallback` | none | Mailbox for mail the mail server refuses for good (`5xx`), so it stays readable. It arrives with `X-Hopmail-Fallback: refused; code=…`, the reply's codes only. If the mailbox refuses it as it came, it comes from the empty sender with `X-Hopmail-Original-From`, then as an attachment (`message.eml`) to a plain message. Without a fallback, or if that refuses every form, the message stays in custody, up to `drain.refused_max`. Any `5xx` counts, a full mailbox or a content filter included, so whoever reads this mailbox may see other people's mail |
| `add_headers` | `{}` | Extra `Name = "value"` headers on every message |

## Command line

| Command | |
| --- | --- |
| `hopmail-relay run`, `hopmail-drain run` | Run |
| `hopmail-relay config check`, `hopmail-drain config check` | Validate the config, then exit |
| `hopmail-drain keygen --out FILE` | New age identity; prints the public key |
| `hopmail-relay link-key --out FILE`, `hopmail-drain link-key --out FILE` | Make the link key if missing; print its public key |
| `hopmail-relay directory-key --out FILE` | Make the directory key; never overwrites |
| `hopmail-relay user add\|list\|remove` | Users (`--target`, `--admin`, `--no-admin`). `add` on an existing name updates it: `--target` re-seals its target, and the admin flag changes only with `--admin` or `--no-admin` |
| `hopmail-relay user set-target ID TARGET\|--clear` | Set or clear any user's own target by id, `oidc:` users included; sign-in never overwrites it |
| `hopmail-relay user set-limit ID N` | How many addresses a user may choose, deleted ones included (new users get `chosen_alias_limit`) |
| `hopmail-relay user delegate add\|remove OWNER DELEGATE`, `user delegate list` | Let one user manage another's aliases in the web UI, or end it |
| `hopmail-relay alias add\|list\|set` | Aliases; `set` changes state, by id or address. `list` shows ids, not addresses: the relay keeps those sealed to their owner |
| `hopmail-relay alias set-target ALIAS INBOX…\|--clear` | Give an alias its own inboxes instead of its owner's target, each getting every message (`alias add --target`, repeatable, does it at creation) |
| `hopmail-relay token create\|list\|revoke` | API tokens |
| `hopmail-relay status` | Spool fill and oldest message |
| `hopmail-relay openapi` | Print the public API's OpenAPI document |
| `hopmail-relay size`, `hopmail-drain size` | Memory this config needs, line by line, as a Kubernetes request and limit; asks for what the config file doesn't set |

The user, alias, token and status commands talk to the running relay through `data_dir/control.sock` (mode 0600), so run them on the relay host as its user. Global flags: `-c FILE`, `-v` (more, repeatable), `-q` (less). The first SIGTERM or SIGINT stops gracefully: in-flight SMTP sessions get `421`, and the drain finishes the messages in hand. A second one exits at once.

## Operations

**Logs** are JSON lines on stdout. Every warning and error has a stable `kind` field (`spool_io`, `state_db`, `seal`, `open`, `pinning`, `delivery`, `fallback`, `handoff`, `tls`, `dns`, `oidc`, `queue_age`, `queue_full`, `panic`, `sandbox`, `lost`, `memory`) and the session or message id. Addresses and subjects are never logged; recipients appear as keyed hashes. Each SMTP refusal is a `refused` line with its `stage`, `code` and `reason` (`log.refusals`); `suppressed` counts the ones left out while a source was over its budget. A panic is logged as an error of kind `panic`, with its location only, and the process exits; the orchestrator restarts it.

**Metrics** are on `telemetry.listen` at `/metrics`. **Traces** (OTLP) cover each SMTP session and each delivery. **Health**: `/healthz` is the process; `/readyz` on the relay fails when the spool isn't writable (a full spool stays ready: senders get `452`, and the link that empties it stays up).

### What to watch

| Signal | Means | Do |
| --- | --- | --- |
| `increase(hopmail_errors_total[15m]) > 0`, by `kind` | Something logged an error | Search the logs for that `kind` |
| `hopmail_relay_spool_oldest_seconds > 3600` | The drain isn't taking mail | Check `hopmail_relay_link_up` and the drain's logs |
| `hopmail_relay_spool_refusing == 1` | Spool above high water; senders get `452` | Drain is down or slow, or a flood: `hopmail_relay_smtp_refusals_total` by `reason` |
| `hopmail_drain_link_up == 0` for 10m | The drain can't reach the relay | DNS, UDP blocked, or a link key that doesn't match the other side's pin (`kind="handoff"`) |
| `hopmail_drain_custody_oldest_seconds > 3600` | Something in custody isn't getting delivered | `hopmail_drain_messages_total` by `result`, and the drain's logs |
| `hopmail_drain_messages_total{result="deleted"}` rising | `drain.refused_max` is reached: refused messages are being deleted, each leaving a notice in the fallback mailbox | The notices; look at what's in custody, then make room |
| `hopmail_drain_deliveries_total{result="permfail"}` rising | The mail server refuses a message for good; it stays in custody | The drain logs downstream's reply |
| `hopmail_drain_deliveries_total{result="fallback"}` rising | Refused mail went to the fallback mailbox: an alias points at a mailbox that isn't there | The drain's logs, `kind="fallback"` |
| `hopmail_relay_default_target_total{reason="no_target"}` rising | An alias and its owner have no target, so its mail went to `default_target` | `user set-target`, or `oidc.target_template` |
| `hopmail_drain_ledger_gaps_total{class="lost"}` | An accepted message is gone (also `kind="lost"` errors) | The log names its ledger number; check both disks |
| `hopmail_drain_messages_total{result="unopenable"}` | A message the drain can't open, or sealed to an extra key (`kind="pinning"`) | Treat pinning as a possible relay compromise |
| `rate(hopmail_relay_spills_total[15m]) > 0` with the link up | The drain is slow to take custody; senders wait up to `handoff_timeout` | `hopmail_relay_handoff_seconds`, and the drain's disk |

The charts' `prometheusRule` installs the first eight, and `hopmail_relay_link_up == 0` for 15m. Everything else (`hopmail_relay_smtp_*`, `hopmail_relay_sessions_total{tls,group}`, `hopmail_relay_auth_results_total`, `hopmail_relay_messages_accepted_total`, `hopmail_relay_handoff_total`, `hopmail_relay_aliases_created_total`) is for understanding, not alerting.

**Backups**: the relay's spool and the drain's custody are ciphertext and safe to back up anywhere; the relay's `state.redb` holds aliases (keyed by `directory_key_file`, without their addresses), users and token hashes, and `hash.key` the key behind the hashed recipients in logs. Back up the directory key separately: it's what makes the aliases findable, and what a stolen backup lacks. The recovery key belongs offline. Everything the binaries create is owner-only (files 0600, directories 0700); they don't change the modes of what already exists, so `chmod -R go= DATA_DIR` a tree created by an earlier version, and restore backups the same way.

**Outbound connections**: the relay makes DNS queries and connects to the OIDC provider. It never sends mail, and never connects to the drain; the drain dials it.

## Ideas

Not planned, but in reach:

- **Send as an alias.** Sync aliases into the mail server (Stalwart has a management API) so it accepts them as identities and sends from them directly.
- **REQUIRETLS** ([RFC 8689](https://www.rfc-editor.org/rfc/rfc8689)): advertise it, carry the sender's request inside the seal, and have the drain refuse to hand such a message to a mail server without TLS.

## Non-goals

- Mailbox storage, IMAP, JMAP mail, POP3 or webmail. The downstream mail server does these.
- Sending mail: no outbound delivery, forwarding to third parties, bounces or autoreplies.
- Calendars and contacts. Invitations arrive as ordinary mail.
- Content spam scoring, Sieve, mailing lists, DNS blocklists.
- Clustering. One relay and one drain per instance.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers the tools, the checks, and how releases happen. [DEPENDENCIES.md](DEPENDENCIES.md) lists every dependency and why it's there.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.
