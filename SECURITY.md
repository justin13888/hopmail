# Security

## Reporting a vulnerability

Use GitHub's [private vulnerability reporting](https://github.com/justin13888/hopmail/security/advisories/new). Please don't open a public issue. You'll get an answer within a week; fixes go into the next release, and the advisory is published with it.

Only the latest release is supported.

## Design decisions a reviewer should know

The README's [threat model](README.md#threat-model) covers mail. This covers the choices around it that aren't obvious from the outside.

### Sealing and pinning

Messages are sealed with age to post-quantum hybrid recipients before any byte reaches the relay's disk ([README](README.md#sealing-and-keys)). The drain refuses a message sealed to a number of recipients `expect_stanzas` doesn't list, because a compromised relay's cheapest attack is adding its own key. It doesn't compare fingerprints: age stanzas don't reveal which key they're for, by design. Counting them is what the format allows. During a key rotation `expect_stanzas` lists two counts, and a relay could add its key to mail sealed to the smaller set; keep the window short.

Targets and alias notes in `state.redb` are sealed to the same keys. When those change, the relay asks the drain to seal them again, and the drain seals only to its own `drain.seal_recipients`: a relay that could name the keys could have every target sealed to one of its own. The drain also refuses a `seal_recipients` whose count `expect_stanzas` doesn't accept, or that holds none of its own keys, so nothing it seals again becomes unopenable. The old private key may leave `identities` only once nothing still held is sealed to it; the README's [rotation](README.md#sealing-and-keys) steps say how to check.

### OpenID Connect sign-in

- **Authorization code with PKCE (S256)**, a `state` and a `nonce` per attempt. The `state` is bound to the browser that started the login by a `__Host-` cookie, so a callback URL can't be replayed in someone else's browser, and each `state` works once.
- **The ID token's signature isn't verified.** [OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) allows this when the token comes straight from the token endpoint over TLS the client verified, with client authentication, which is the only way hopmail receives one. hopmail still checks `iss`, `aud`, `exp` and `nonce`. Skipping JWKS removes key fetching, caching, rotation and algorithm handling, the parts where ID token bugs usually are. The issuer must be `https` (loopback excepted, for development); certificates are checked against the system roots, and redirects aren't followed.
- **The server holds the session.** The browser gets an opaque 256-bit session id in an HttpOnly, Secure, `SameSite=Strict`, `__Host-` cookie; only its SHA-256 is stored. No provider tokens are kept after sign-in.

### Account keys

Each user's account key is an age hybrid identity (ML-KEM-768 + X25519) made in the browser with [typage](https://github.com/FiloSottile/typage). The relay stores its public half and two wrappings of the private half, and opens neither:

- under the passphrase: Argon2id (64 MiB, 3 passes, a 16-byte salt; the parameters are stored with it so they can rise), then XChaCha20-Poly1305;
- under the recovery key: 256 random bits shown once as Crockford base32, through HKDF-SHA256, then XChaCha20-Poly1305.

Both bind the public key as associated data. The unwrapped key lives in the page's memory only; a reload locks it. The public half can't be replaced once set (`409`), since what was sealed to it would become unreadable; the wrappings can, to change the passphrase or the recovery key.

History is sealed per user under a random key per day (and per relay start), itself sealed to the account key; records are XChaCha20-Poly1305 with the user and key id as associated data. The relay holds the day's key in memory, so a live compromise reads that day's history as it would read the mail; a copy of the disk reads none. Arrival counts are kept in memory for an hour before they're written, so the disk shows at most one record per user per hour.

A session thief can't read sealed addresses, but can replace both wrappings with ones it made, locking the owner out of what's already sealed. The relay serves the script that unwraps the key, so a compromised relay can also serve a script that sends the key away the next time it's unlocked. The account key protects against the disk being copied and the relay's operator browsing it, not against a relay that is compromised while the owner keeps using it.

### Cross-site requests without CSRF tokens

Cookie-authenticated requests are refused unless `Sec-Fetch-Site` is `same-origin` or `none` and `Origin`, when present, is exactly `public_url`'s origin. The exception is `Origin: null` with `Sec-Fetch-Site: same-origin`, which is what a browser sends with the UI's own sign-out form under `Referrer-Policy: no-referrer`; a sandboxed frame's `null` comes marked `cross-site`. Every browser that supports `SameSite=Strict` sends Fetch Metadata, so the header check is the primary defence and the cookie attribute the backstop. A request carrying neither header (an old browser, or not a browser) passes this check, and then has no cookie to send cross-site anyway. Bearer tokens aren't affected: browsers don't attach them on their own.

The UI is served with a same-origin Content Security Policy and `X-Frame-Options: DENY`.

### API tokens

`hmc_` (create) and `hmm_` (manage) followed by 256 random bits; only the SHA-256 is stored, and comparison is by that digest. Tokens never carry admin rights: administration needs a signed-in admin or the control socket.

### Who may touch an alias

An alias belongs to one user, and every API call names whose aliases it's about. The account must be the caller's own, or, for a web session only, one an admin made them a delegate of. That is looked up again for every method call, and once more in the transaction that makes each change, so ending a delegation also stops a call that is under way, and an account that isn't the caller's is refused with the same `accountNotFound` whether it exists or not. Every change a delegate makes is logged with their id and the alias's. Being an admin gives no access to other people's aliases, but an admin can name themself a delegate: that is logged, shown to the owner, and recorded in the owner's history if they have an account key.

A delegate can't touch the owner's inboxes (even as an admin), tokens, account key or history. Each address made during the delegation is sealed to the delegate's account key too, as a separate copy that is deleted with the delegation; what the delegate read or wrote down before that can't be taken back.

Each owner has their own change counter (JMAP `state`), so it doesn't show how busy anyone else's aliases are.

### Local and private surfaces

- **Control socket** (`data_dir/control.sock`, mode 0600): full administration for whoever can open it, which is the relay's own user.
- **The link** (UDP): QUIC with TLS 1.3, each side pinning the other's raw Ed25519 public key; anyone else fails the handshake before any hopmail code reads a byte. The relay grants the drain no streams of its own, so a stolen drain key gets sealed mail and nothing else. Only `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768` and Ed25519 are offered (QUIC's Initial packets use AES-128-GCM, as RFC 9001 requires, and carry only the handshake).
- **Ops listener** (`/metrics`, `/healthz`, `/readyz`): unauthenticated. Bind it to a private address.

### The processes

Both binaries set `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 before reading a key, so a crash writes nothing and same-uid processes can't attach or read their memory. They then confine themselves with Landlock to the files their config names, the system files they need, and `data_dir`; a warning of kind `sandbox` says when the kernel can't enforce it. Panics abort and log only their location: a panic message can carry whatever the code held. Keys are `secrecy` types and plaintext buffers are zeroed on drop and on growth (`hopmail_core::secret`); what remains in dependencies' buffers is why hosts should run without swap.

### Supply chain

Every Rust dependency is checked by cargo-deny and cargo-vet, and every direct dependency is justified in [DEPENDENCIES.md](DEPENDENCIES.md). Web packages must be a week old before pnpm installs them, and none may run install scripts. GitHub Actions are pinned by commit and checked by zizmor. Release binaries and images carry build provenance attestations: `gh attestation verify <file> --repo justin13888/hopmail`.
