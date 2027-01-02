# Changelog

All notable changes to hopmail are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and hopmail adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.7](https://github.com/hopmail/hopmail/compare/v0.1.0-alpha.6...v0.1.0-alpha.7) - 2027-01-02

### Added

- *(drain)* Show the mail server a client certificate
- *(server)* Run LMTP and IMAP on the volume store, end to end
- *(server)* Count every logged warning and error by kind on /metrics
- *(drain)* Deliver over TLS from the first byte, hybrid group first
- Held mail goes out once downstream answers, and a From without exactly one author domain is refused ([#54](https://github.com/hopmail/hopmail/pull/54))
- *(model)* Add hopmail-server's crates, layer check and store contract
- *(relay)* Follow the inbound design for connections, messages and authentication
- *(drain)* Carry the SMTPUTF8 mark from the relay to the mail server
- *(relay)* Refuse a DMARC failure only if nothing authenticates
- *(repo)* Have mise run dev start hopmail-server, ready to sign in to

### Fixed

- *(core)* Pass clippy without the crash-points feature
- *(release)* Follow the repository to the hopmail organisation ([#59](https://github.com/hopmail/hopmail/pull/59))
- *(relay)* Accept a message whose last line end arrives in two reads

### Documentation

- Design hopmail-server and vendor its standards ([#60](https://github.com/hopmail/hopmail/pull/60))

## [0.1.0-alpha.6](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.5...v0.1.0-alpha.6) - 2026-12-23

### Fixed

- *(smtp)* Only <CR><LF>.<CR><LF> ends a message

## [0.1.0-alpha.5](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.4...v0.1.0-alpha.5) - 2026-12-22

### Fixed

- *(core)* A database newer than hopmail no longer suggests restoring an older copy

## [0.1.0-alpha.4](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.3...v0.1.0-alpha.4) - 2026-12-22

### Added

- *(drain)* More delivery forms for the fallback mailbox, limits for held mail, and returned messages

### Fixed

- *(smtp)* Check sender address syntax

## [0.1.0-alpha.3](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.2...v0.1.0-alpha.3) - 2026-12-22

### Added

- *(relay)* Choose which domains users may make aliases in
- *(drain)* Deliver refused mail to a fallback mailbox
- *(relay)* Deliver one alias to several inboxes
- *(api)* Name a delegate who may manage another person's aliases

### Fixed

- *(drain)* Give the fallback mailbox one copy per message and alias
- *(relay)* Sign out works from the web UI's own form
- *(relay)* Bound what travels with a message, and check delegations and deletes as they're written

## [0.1.0-alpha.2](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.1...v0.1.0-alpha.2) - 2026-12-11

### Added

- Re-seal stored targets and notes through the drain when seal keys rotate
- *(api)* Read an object-valued OIDC groups claim's keys as group names
- *(smtp)* Log refusals at info, with what a refused handoff presented
- Build a new OIDC user's target from oidc.target_template, and let an admin set any user's target
- *(chart)* Let the relay sit behind a node-level TCP proxy with clusterIP, SMTP port and hostPort options
- Log each step of a message's path at info, with its message id
- Show a shown-once address on screen and let its owner keep it by typing it back
- Let users choose an alias's address, held to a per-user chosen-address limit
- Show each alias's pending message count, and when the relay started counting it
- *(relay)* Count sessions by TLS version and key-exchange group

### Fixed

- *(drain)* Hash addresses in downstream reply text before logging it
- *(relay)* Keep a user's admin flag when user add updates them
- Create the data directory, spool, custody and databases owner-only
- Require an account key before the web UI can create an alias
- *(web)* Keep the recovery key card up until it's dismissed
- *(relay)* Check SPF for the MAIL FROM identity, and keep the HELO note off iprev

### Documentation

- A first Kubernetes deployment, start to finish ([#2](https://github.com/justin13888/hopmail/pull/2))
- Say what opening a message with the recovery key takes
- Document the unknown-recipient limit and the drain's link and deliver tables
- Give receive-only domains SPF, DMARC and DKIM records, and say forwarders can't reply

### Dependencies

- *(deps)* Adapt to hmac 0.13, rand 0.10 and ulid 3
- *(deps)* Move the web UI to Solid 2 and TypeScript 7
# Changelog

All notable changes to hopmail are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and hopmail adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
