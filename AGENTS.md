# Notes for coding agents

Read README.md for what hopmail is, CONTRIBUTING.md for tools and conventions, and SECURITY.md before touching sign-in, tokens, sealing or the drain link.

## Layout

| Path | |
| --- | --- |
| `crates/hopmail` | The binary: CLI and signal handling; end-to-end tests in `tests/e2e.rs` |
| `crates/hopmail-core` | Config, sealing, TLS loading, telemetry, the shared HTTP server, ids and hashing |
| `crates/hopmail-queue` | SMTP session, policy and limits, spool, the directory (redb), drain API, push client, public API, OIDC, control socket |
| `crates/hopmail-drain` | Pull loop, push listener, opening and pinning, header prepending, LMTP/SMTP delivery |
| `web/` | The web UI (Solid, Vite, pnpm); builds into `crates/hopmail-queue/web-dist/` |
| `charts/hopmail`, `Containerfile`, `compose.dev.yaml`, `dev/` | Deployment, and the local stack |
| `openapi/`, `docs/diagrams/` | Generated from the code and the `.d2` sources |

## Rules that aren't enforced by a tool

- `250` only after the sealed message is fsynced and indexed; an ack only after downstream's `2xx`. Nothing accepted is ever dropped or bounced.
- Plaintext mail, addresses and alias notes never reach the queue's disk or any log. Log recipients as keyed hashes (`hopmail_core::hash`).
- Warnings and errors carry a `kind` from `hopmail_core::telemetry::kind`, and errors are things a human must act on.
- HTTP handlers use kynos; the guard argument comes first. Changing an endpoint changes `openapi/`: run `mise run openapi`, and `mise run web:build` if the public API changed.
- A new dependency needs a DEPENDENCIES.md row and a cargo-vet entry.
- README lines must each earn their place; code-level detail goes in doc comments.

## Before committing

The hooks run fmt and clippy over the staged files. For the crate you changed, also run `cargo nextest run -p <crate>`. Commit messages are Conventional Commits with a scope from `cog.toml`, or no scope when a change spans several.
