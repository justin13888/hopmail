# Changelog

All notable changes to hopmail are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and hopmail adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.2.1](https://github.com/justin13888/hopmail/compare/v0.1.0-alpha.2...v0.1.0-alpha.2.1) - 2026-12-23

0.1.0-alpha.2 with two fixes, for relays that can't move to a newer database yet. The first is in 0.1.0-alpha.6 too; the second comes to the main line with 0.1.0-alpha.7.

### Fixed

- *(smtp)* Only `<CR><LF>.<CR><LF>` ends a message
- *(relay)* Every From line before the body counts, and From must name exactly one valid author domain (RFC 9989), or the message gets `550`. Several authors of one domain are fine, and a bounce may have only a name there. `auth.enforce_dmarc_reject = false` turns this off too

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
