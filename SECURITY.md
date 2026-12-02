# Security

## Reporting a vulnerability

Use GitHub's [private vulnerability reporting](https://github.com/justin13888/hopmail/security/advisories/new). Please don't open a public issue. You'll get an answer within a week; fixes go into the next release, and the advisory is published with it.

Only the latest release is supported.

## Design decisions a reviewer should know

The README's [threat model](README.md#threat-model) covers mail. This covers the choices around it that aren't obvious from the outside.

### Sealing and pinning

Messages are sealed with age to post-quantum hybrid recipients before any byte reaches the relay's disk ([README](README.md#sealing-and-keys)). The drain refuses a message sealed to more recipients than `expect_stanzas`, because a compromised relay's cheapest attack is adding its own key. It doesn't compare fingerprints: age stanzas don't reveal which key they're for, by design. Counting them is what the format allows.

### OpenID Connect sign-in

- **Authorization code with PKCE (S256)**, a `state` and a `nonce` per attempt. The `state` is bound to the browser that started the login by a `__Host-` cookie, so a callback URL can't be replayed in someone else's browser, and each `state` works once.
- **The ID token's signature isn't verified.** [OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) allows this when the token comes straight from the token endpoint over TLS the client verified, with client authentication, which is the only way hopmail receives one. hopmail still checks `iss`, `aud`, `exp` and `nonce`. Skipping JWKS removes key fetching, caching, rotation and algorithm handling, the parts where ID token bugs usually are. The issuer must be `https` (loopback excepted, for development); certificates are checked against the system roots, and redirects aren't followed.
- **The server holds the session.** The browser gets an opaque 256-bit session id in an HttpOnly, Secure, `SameSite=Strict`, `__Host-` cookie; only its SHA-256 is stored. No provider tokens are kept after sign-in.

### Cross-site requests without CSRF tokens

Cookie-authenticated requests are refused unless `Sec-Fetch-Site` is `same-origin` or `none` and `Origin`, when present, is exactly `public_url`'s origin. Every browser that supports `SameSite=Strict` sends Fetch Metadata, so the header check is the primary defence and the cookie attribute the backstop. A request carrying neither header (an old browser, or not a browser) passes this check, and then has no cookie to send cross-site anyway. Bearer tokens aren't affected: browsers don't attach them on their own.

The UI is served with a same-origin Content Security Policy and `X-Frame-Options: DENY`.

### API tokens

`hmc_` (create) and `hmm_` (manage) followed by 256 random bits; only the SHA-256 is stored, and comparison is by that digest. Tokens never carry admin rights: administration needs a signed-in admin or the control socket.

### Local and private surfaces

- **Control socket** (`data_dir/control.sock`, mode 0600): full administration for whoever can open it, which is the relay's own user.
- **The link** (UDP): QUIC with TLS 1.3, each side pinning the other's raw Ed25519 public key; anyone else fails the handshake before any hopmail code reads a byte. The relay grants the drain no streams of its own, so a stolen drain key gets sealed mail and nothing else. Only `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768` and Ed25519 are offered (QUIC's Initial packets use AES-128-GCM, as RFC 9001 requires, and carry only the handshake).
- **Ops listener** (`/metrics`, `/healthz`, `/readyz`): unauthenticated. Bind it to a private address.

### The processes

Both binaries set `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 before reading a key, so a crash writes nothing and same-uid processes can't attach or read their memory. They then confine themselves with Landlock to the files their config names, the system files they need, and `data_dir`; a warning of kind `sandbox` says when the kernel can't enforce it. Panics abort and log only their location: a panic message can carry whatever the code held. Keys are `secrecy` types and plaintext buffers are zeroed on drop and on growth (`hopmail_core::secret`); what remains in dependencies' buffers is why hosts should run without swap.

### Supply chain

Every Rust dependency is checked by cargo-deny and cargo-vet, and every direct dependency is justified in [DEPENDENCIES.md](DEPENDENCIES.md). Web packages must be a week old before pnpm installs them, and none may run install scripts. GitHub Actions are pinned by commit and checked by zizmor. Release binaries and images carry build provenance attestations: `gh attestation verify <file> --repo justin13888/hopmail`.
