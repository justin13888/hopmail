# Stabilization

How hopmail goes from first deployment to something others can rely on. Each stage has exit criteria; a stage ends when all of them hold, not on a date.

## Stage 1: alpha, on the author's domain (`0.1.0-alpha.N`)

The author's own mail goes through hopmail from the first alpha. A domain that had an MX keeps it as a lower-priority backup until stage 1 ends; one that had none has only senders' own retry queues (typically days) behind an outage, so alerting on [what to watch](README.md#what-to-watch) is set up before the MX record is published. Alphas ship as often as fixes land.

Exit criteria, for `0.1.0`:

- [ ] 30 consecutive days of real mail with no unexplained `hopmail_errors_total`.
- [ ] A drain outage of at least 24 hours, with every message delivered afterwards and none lost.
- [ ] SIGKILL, each time with the outcome matching [the guarantees](README.md#guarantees) (no `250` before the message is durable somewhere, nothing lost after it) and the ledger reporting no `lost`: the relay during DATA, during a spill's fsync, and between the drain's `durable` and the `250`; the drain between its fsync and `durable`, and between a recipient's `2xx` and recording it. Each is tested on loopback (`crates/hopmail-e2e/tests/crash.rs`); this item is for the real deployment.
- [ ] Duplicate deliveries (same `X-Hopmail-Id` twice) counted over those 30 days, and the number written into the README.
- [ ] Resident memory measured idle and under 32 concurrent sessions, against what `size` estimates; its constants corrected to the measurements, and the README's "tens of MiB" replaced with them.
- [ ] An adversarial pass at the relay, every gap fixed: connection floods and slow sessions, pregreeting, SMTP smuggling variants, recipient probing, oversized and trickled messages, a wrong or stolen link key.
- [ ] Bitwarden alias creation tried from the web vault, the browser extension, desktop, Android and iOS, and the README's *to be checked* replaced with the result.
- [ ] DuckDuckGo's forwarding headers measured from real forwarded mail, and the README's *to be measured* replaced with what can be relied on.
- [ ] Both images and charts running on a real cluster on both amd64 and arm64.
- [ ] No cargo-vet exemptions left for direct dependencies.
- [ ] The first fixture set committed (`mise run fixtures` at `0.1.0`), and one more with every release after, so each version is tested against every older one's data.

Then any previous MX is removed and `0.1.0` is released.

## Stage 2: `0.1.x` in production

Other people may run it, with release notes saying what changed in config, `data_dir` and the APIs.

Exit criteria, for 1.0 ("stable"):

- [ ] Six months in production, the last three with no bug that lost or exposed mail.
- [ ] Fuzzing of the SMTP session, the PROXY header parser, the seal frame, the link frames and the message-authentication checks (header section, DKIM, ARC, DMARC) (`mise run fuzz -- <target>`), run continuously, with every finding fixed.
- [ ] An outside review of sealing, pinning and the drain link.
- [ ] Every cargo-vet exemption reviewed: audited, or the publisher trusted with a reason in DEPENDENCIES.md.
- [ ] An upgrade from every `0.1.x` to the release candidate tested with a non-empty spool.
- [ ] The config format, the `v1` APIs and the `data_dir` layout declared stable; changes to them after 1.0 need a major version.
- [ ] The glibc-only, dynamically linked build revisited against measured memory and allocator contention ([Containerfile](Containerfile)).

## Rolling out a release

1. Read the release notes for config, `data_dir` and API changes.
2. Back up `data_dir` (it's ciphertext and the state database; safe to copy anywhere).
3. Upgrade the drain first, then the relay. A drain opens anything an older or newer relay seals: the seal frame is versioned (`HOPMAIL1`), and readers ignore metadata fields they don't know. Each database records its `schema_version` and is migrated forward on start; a database a newer version has touched is refused, so a rollback needs the backup.
4. Watch [what to watch](README.md#what-to-watch) for an hour, and `hopmail_relay_messages_accepted_total` for the first real message.

To roll back: if the release notes say `data_dir` is compatible with the previous version, put the previous binary back and restart. If not, run until `hopmail_relay_spool_messages` is 0 with the drain up, stop the relay (senders retry, or use the backup MX), then restore the previous binary and the `data_dir` backup. Never copy spool files between data directories: at startup the relay deletes any spool file without an index row, as the leftover of an interrupted write.

## What "runtime errors are detectable" means here

Every error that needs a human is logged at `error` with a stable `kind` and counted in `hopmail_errors_total{kind}`; one alert on that counter covers them all ([README](README.md#what-to-watch)). Anything logged at `error` that doesn't need a human is a bug: lower it, or fix its cause. During stage 1 every such event is investigated, which is what "no unexplained errors" means.
