# Design

> Mail, calendar and contacts you own, on files that outlive the software.

![Other servers deliver through a replaceable inbound edge; clients reach front ends over TLS that ends inside hopmail; only the store holds keys and writes the volume; outbound mail leaves through a separate MTA.](diagrams/system.svg)

| | Start here | Then |
| --- | --- | --- |
| 🏛️ **Architecture** | [Overview](architecture/overview.md) | [Processes](architecture/processes.md) · [Flows](architecture/flows.md) · [Upgrades](architecture/upgrades.md) |
| 🗄️ **Storage** | [Container](storage/container.md) | [Schema](storage/schema.md) · [Keys](storage/keys.md) · [Journal](storage/journal.md) · [Index](storage/index.md) · [Backup](storage/backup.md) · [Benchmark](storage/benchmark.md) |
| 🛡️ **Security** | [Threat model](security/threat-model.md) | [Cryptography](security/cryptography.md) · [Network](security/network.md) · [Supply chain](security/supply-chain.md) |
| 🪪 **Identity** | [Sign-in](identity/sign-in.md) | [App passwords](identity/app-passwords.md) · [Certificates](identity/certificates.md) · [Groups](identity/groups.md) · [Revocation](identity/revocation.md) |
| ✉️ **Mail** | [Inbound](mail/inbound.md) | [Access](mail/access.md) · [Outbound](mail/outbound.md) · [Filtering](mail/filtering.md) · [Search](mail/search.md) |
| 📅 **Calendar** | [Model](calendar/model.md) | [Scheduling](calendar/scheduling.md) · [Shared](calendar/shared.md) · [Generated](calendar/generated.md) |
| 👤 **Contacts** | [Model](contacts/model.md) | |
| 📱 **Apps** | [Web](apps/web.md) | [Android](apps/android.md) |
| 🔌 **Clients** | [Tested clients](clients/README.md) | [iOS](clients/ios.md) · [macOS](clients/macos.md) · [Linux](clients/linux.md) · [Android](clients/android.md) · [Moving in](clients/migrate.md) |
| ⚙️ **Operating** | [Deploy](operate/deploy.md) | [Server](operate/deploy-server.md) · [Backup and restore](operate/restore.md) · [DNS](operate/dns.md) · [Configuration](operate/configuration.md) · [Observing](operate/observe.md) · [Relay](operate/relay.md) · [Drain](operate/drain.md) · [Stabilization](operate/stabilization.md) |

**[Decisions](decisions.md)** says why, and what would change our mind.

## Reading these pages

| Mark | Means |
| --- | --- |
| **`STO.1`** | An invariant or decision. Code, tests and commits cite the id; an id is never reused |
| ![must](badges/must.svg) ![should](badges/should.svg) ![may](badges/may.svg) | Always on · on by default · opt-in |
| ![accept](badges/accept.svg) ![warn](badges/warn.svg) ![reject](badges/reject.svg) | What happens to input |
| ![tested](badges/tested.svg) ![reported](badges/reported.svg) ![limited](badges/limited.svg) ![no](badges/no.svg) | Client support: by our own run · by others only · partly · not at all |
| ![open](badges/open.svg) | Not settled: measured or reviewed before it's frozen |

Pages say what must stay true and why. How the code does it lives with the code. Standards are vendored in [`references/`](../references), pinned by hash.
