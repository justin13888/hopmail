# hopmail

**Mail, calendar and contacts you own: hardened, standards-first, built to last thirty years.**

![Other servers deliver through a replaceable inbound edge; clients reach front ends over TLS that ends inside hopmail; only the store holds keys and writes the volume; outbound mail leaves through a separate MTA.](docs/diagrams/system.svg)

| | |
| --- | --- |
| 🗄️ **Your files are the truth** | Sealed, documented, and readable [without hopmail](docs/storage/backup.md#reading-it-without-hopmail) |
| 🛡️ **Nothing trusts its position** | Every hop is authenticated; [parsers hold no keys](docs/architecture/processes.md) |
| 🪪 **Your identity provider decides** | OpenID Connect, or an app password per device |
| 🔌 **Standard clients** | JMAP first; IMAP, CalDAV and CardDAV for [the rest](docs/clients/README.md) |

## Where it is

| | | |
| --- | --- | --- |
| **hopmail-relay**, **hopmail-drain** | A public MX that can't read the mail it holds, and the private side that fetches it | Alpha, [usable today](docs/operate/relay.md) |
| **hopmail-server** | Mail, calendars, contacts | [Designed](docs/README.md), being built |

## Go to

**[Design](docs/README.md)** · **[Decisions](docs/decisions.md)** · **[Run the relay and drain](docs/operate/deploy.md)** · **[Threat model](docs/security/threat-model.md)** · **[Contribute](CONTRIBUTING.md)** · **[Report a vulnerability](SECURITY.md)**

```sh
mise install && mise run setup && mise run dev   # all of it on loopback, with a login for your mail client
```

<small>[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Contributions are licensed the same way. Vendored standards keep [their own terms](references/NOTICE).</small>
