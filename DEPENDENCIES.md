# Dependencies

Every direct dependency, what it's for, and why it was picked over the alternatives.
`mise run deps:check` fails when a dependency has no row here, or a row has no dependency.

**Vetting.** Rust crates go through [cargo-vet](https://mozilla.github.io/cargo-vet/) (`supply-chain/`)
and [cargo-deny](https://embarkstudios.github.io/cargo-deny/) (`deny.toml`: licences, RustSec
advisories, crates.io only). A crate counts as vetted when an audit imported from Mozilla, Google,
the Bytecode Alliance, ISRG, Zcash or Embark covers it, or its publisher is trusted here. The trust
rule: at least two of those organisations already trust the publisher, or the publisher maintains
the crate's project (rustls, tokio, RustCrypto, Stalwart, age, hickory) or is this project's owner
(kynos). Everything else is listed as an exemption, the review backlog; docs/operate/stabilization.md says when
it must be empty.

Web packages install through pnpm, which refuses releases younger than a week
(`minimumReleaseAge`) and runs no install scripts (`onlyBuiltDependencies: []`).

## Rust

| Crate | Used for | Why this one | Vet |
|---|---|---|---|
| aes-gcm | Tests and the standalone reader: opening what aws-lc-rs sealed | RustCrypto, unrelated to aws-lc-rs, so two implementations check each other (CRY.9) | trusted |
| age | Sealing every message | The age format with post-quantum hybrid recipients; streaming, so a message is never whole in memory. By str4d, who co-designed age | trusted |
| age-core | The age stanza type, for key pinning | Comes with age; the drain reads stanzas to refuse unexpected recipients | trusted |
| async-trait | The store contract's traits | The traits are held as `dyn`, which a native `async fn` in a trait doesn't allow, and their futures must be `Send` | trusted |
| aws-lc-rs | Generating link keys (Ed25519); in hopmail-server all encryption, key derivation and hashing at rest | The crypto library rustls already runs on; nothing new in the build | exempt |
| base64 | Tokens and ids, JWT segments, sealed alias notes | The ecosystem's standard | exempt |
| bytes | Zero-copy buffers through SMTP and HTTP | tokio's buffer type; what kynos and reqwest take | exempt |
| calcard | iCalendar, vCard, and their JSCalendar and JSContact forms | Stalwart's; the only one with all four and repetition. It brings its own mail-parser 0.11, and chrono and chrono-tz, which are unmaintained (RUSTSEC-2026-0543, -0555): don't depend on those directly | trusted |
| chacha20poly1305 | Sealing history records under each day's key | RustCrypto; already in the build under age, which uses it for the same job | trusted |
| ciborium | CBOR: what's inside every sealed file, and messages between processes | Plain serde, permissive licence. It writes the shortest integers and floats, but keeps maps in the order given and writes an unknown length as indefinite, and it reads any form: sorting keys, known lengths and refusing other forms are ours to do. Its own `canonical` order is the older, length-first one | exempt |
| clap | The command line | Derive API, help text from doc comments, env fallbacks | exempt |
| data-encoding | Base32 for written keys, app passwords and ids | Strict decoding (no stray bits or characters); already in the graph | exempt |
| futures-util | Streams in HTTP bodies, and waiting on several futures | Already in the graph under hyper | trusted |
| hex | Hash and id rendering | Small, no dependencies | audited |
| hkdf | Tests and the standalone reader: deriving the keys aws-lc-rs derived | RustCrypto, for the same reason as aes-gcm | exempt |
| hmac | Keyed hashes of addresses for logs and indexes | RustCrypto | exempt |
| http-body-util | Collecting and limiting DAV request bodies; handing JMAP answers over in pieces | hyper's own | trusted |
| hyper | HTTP for CalDAV and CardDAV | kynos routes only the methods OpenAPI names, so never `PROPFIND` or `REPORT`; it's built on hyper, so nothing new | trusted |
| hyper-util | hyper on tokio, HTTP/1 or 2 on a stream it's handed | hyper's own | trusted |
| imap-codec | The IMAP grammar, both directions | Typed, fuzzed, doesn't own the connection. Has CONDSTORE and QRESYNC only in the 2.0 prereleases, so it's pinned exactly. No ESEARCH, SEARCHRES or LIST-STATUS, and `INTERNALDATE` is a chrono type: both are parsed and written in our crate | exempt |
| kynos | Every HTTP server and its OpenAPI 3.1 document; conformance tests | The owner's framework: one place for routes, schemas and the spec, which CI diffs | trusted |
| landlock | The Landlock sandbox each binary puts itself in at startup (Linux) | By Landlock's own maintainers; best-effort across kernel versions, safe API | exempt |
| mail-auth | SPF, DKIM, DMARC, ARC | The only complete Rust implementation; Stalwart's, in production there | trusted |
| mail-parser | Reading messages in hopmail-server, with its character sets; in the relay tests only | Stalwart's; byte offsets for every part; already in the graph through mail-auth | trusted |
| opentelemetry | Traces, behind the `otlp` feature | The reference API | exempt |
| opentelemetry-otlp | OTLP export | The reference exporter | exempt |
| opentelemetry_sdk | Span processing and sampling | The reference SDK | exempt |
| percent-encoding | DAV paths | Already in the graph under url | audited |
| prometheus-client | `/metrics` | The Prometheus project's own Rust client: typed families, OpenMetrics text | exempt |
| proptest | Tests (dev): random input, shrunk to the smallest failure | The standard; strategies are values, so they compose | exempt |
| quick-xml | DAV's XML | Streaming, and never expands an entity or fetches a DTD; depth and size limits are ours | exempt |
| quinn | The relay–drain link (QUIC) | The mature Rust QUIC stack, on rustls; streams per message, path MTU discovery, keep-alives | trusted |
| rand | Tokens, session ids, PKCE verifiers, alias names | The ecosystem's standard, OS randomness | exempt |
| rcgen | Tests (dev): certificates, good and bad | The rustls project's; signs with aws-lc-rs | trusted |
| redb | The relay's state: aliases, users, tokens, spool index | Pure Rust, ACID, single file, no C; one writer, which the relay is | exempt |
| reqwest | OIDC discovery and token exchange | rustls-only; follows the platform verifier | trusted |
| rustix | Turning off core dumps and making the process undumpable; in hopmail-server also the volume's lock, kernel randomness, passing sockets to roles, and a terminal that doesn't show a typed key (Linux) | Safe wrappers for the system calls, so `unsafe_code` stays forbidden; already in the graph | trusted |
| rustls | Every TLS connection | Memory-safe, aws-lc-rs provider with X25519MLKEM768 key exchange | trusted |
| rustls-platform-verifier | Verifying public servers (OIDC, SMTP STARTTLS) against the system's roots | rustls's own; follows the OS trust store and its revocations | exempt |
| rustls-webpki | Reading the certificate's public key for the DANE check | Already in the build under rustls, which maintains it; parses X.509 without a second parser | trusted |
| ruzstd | Tests and the standalone reader: reading back what zstd wrote | Pure Rust, unrelated to the C library (BEN.1) | exempt |
| seccompiler | Each role's system-call filter (Linux) | The rust-vmm project's, from Firecracker; compiles and installs a filter through a safe API, no C library | exempt |
| secrecy | Keys and passwords in memory: zeroed on drop, no `Debug` | The type age itself returns secrets in; already in the graph | exempt |
| serde | Config, API and control-socket types | The standard | trusted |
| serde_json | JSON APIs, logs, the seal's metadata | The standard | trusted |
| sha2 | Ids, PKCE challenges, the web UI's account ids | RustCrypto | trusted |
| smtp-proto | SMTP and LMTP parsing, both directions | Stalwart's; parses without owning the connection, so the session state machine stays ours | trusted |
| subtle | Constant-time token comparison | The standard for it | audited |
| tempfile | Tests (dev) | The standard | audited |
| thiserror | Error enums | The standard | trusted |
| time | RFC 5322 dates in `Received:` | Formats and parses without a time zone database | exempt |
| tokio | The runtime | The standard; everything else here is built on it | trusted |
| tokio-rustls | STARTTLS on the SMTP session | rustls's | trusted |
| toml | The config file | The standard; `deny_unknown_fields` catches typos | exempt |
| tracing | Structured logs and spans | The standard; spans carry session and message ids | trusted |
| tracing-opentelemetry | Spans to OTLP, behind the `otlp` feature | The bridge the tracing project lists | exempt |
| tracing-subscriber | JSON and pretty log output, filters | tracing's | trusted |
| ulid | Message, session and alias ids | Sortable by time, so the spool lists oldest first | exempt |
| unicode-normalization | Folding accents and width for search; one spelling per mailbox name | The unicode-rs project's; compatibility forms and combining marks. Case is folded with std: upper, then lower | audited |
| unicode-segmentation | Splitting text into words for search | The unicode-rs project's; Unicode's own word rules | audited |
| x509-parser | Names and expiry in certificates | rustls-webpki verifies a certificate but doesn't give its names or dates | exempt |
| zeroize | Zeroing plaintext buffers and keys | RustCrypto; what secrecy builds on | trusted |
| zstd | Compressing what's stored | Bindings to the reference C library (BEN.1), built from its source, without the legacy formats | exempt |

### Considered and rejected

| Crate | For | Why not |
|---|---|---|
| samotop, mailin | SMTP server | Unmaintained; own the connection, so no PROXY protocol or streaming sealing |
| lettre | Delivery | No LMTP |
| mail-send | Delivery | Not needed: smtp-proto is already here, and on it LHLO/EHLO, STARTTLS and per-recipient replies take ~350 lines |
| ring | Crypto provider | No ML-KEM |
| sequoia-openpgp | Sealing | LGPL; OpenPGP's surface is far larger than needed |
| hpke | Sealing | No streaming format; age is one |
| openidconnect | Sign-in | Large graph for one flow; the code flow with PKCE is ~500 lines, with ID token checks per OIDC Core §3.1.3.7 (docs/operate/relay-security.md) |
| figment | Config | Unmaintained |
| rustls-pemfile | PEM | Unmaintained (RUSTSEC-2025-0134); rustls-pki-types parses PEM |
| s2n-quic, quiche | The link | s2n-quic brings its own TLS stack or OpenSSL; quiche is C-shaped (BoringSSL, callbacks). quinn runs on the rustls already here |
| sieve-rs | Sieve | AGPL |
| minicbor | CBOR | Blue Oak licence, which deny.toml doesn't allow |
| chrono, chrono-tz | Dates and zones | Unmaintained; `time` is here. calcard and imap-codec still bring them |
| tantivy | Search | Waits for measurements (docs/mail/search.md) |
| mimalloc, jemallocator | Allocator | Not needed on glibc at this scale (Containerfile) |

## Web UI

| Package | Used for | Why this one |
|---|---|---|
| solid-js | The UI | Fine-grained reactivity, with async reads and optimistic writes built in; ~23 KB with its renderer |
| @solidjs/web | Solid's DOM renderer and JSX types | Solid's own; split out of solid-js in 2.0 |
| age-encryption | Account keys: hybrid post-quantum identities, opening what the relay sealed to them | typage, age's own TypeScript implementation by its author; interoperates with the Rust `age` the relay seals with. Most of the UI's 78 KB (gzipped) |
| @noble/hashes | Argon2id and HKDF for wrapping the account key | Audited, no dependencies; already under age-encryption |
| @noble/ciphers | XChaCha20-Poly1305 for the wrappings | Audited, no dependencies; already under age-encryption |
| openapi-fetch | API calls | Types from the committed OpenAPI document; 6 KB, no runtime validation weight |
| @biomejs/biome | Lint and format (dev) | One fast binary instead of ESLint plus Prettier and their plugins |
| openapi-typescript | Generating `api.gen.ts` (dev, in `web/gen/`) | The companion to openapi-fetch. It drives the TypeScript 5 compiler API, so it lives in a workspace package of its own with `typescript` 5.x |
| typescript | Type-checking (dev) | 7.x, the native compiler; 5.x only in `web/gen/`, for openapi-typescript |
| vite | Dev server and build (dev) | The standard; Solid's plugin targets it |
| vite-plugin-solid | Solid's JSX compiler (dev) | Solid's own. A 3.0 prerelease, the first line that compiles Solid 2 |
| vitest | Component tests (dev) | Runs on the build's own Vite config and Solid plugin, so tests compile as the UI does |
| @solidjs/testing-library | Rendering components in tests (dev) | Solid's own binding of Testing Library. A 1.0 release candidate, the first line for Solid 2 |
| jsdom | The DOM tests render into (dev) | The environment vitest and Testing Library are tested against |
