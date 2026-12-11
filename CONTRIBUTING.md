# Contributing

## Setup

[mise](https://mise.jdx.dev) installs every tool at a pinned version (`mise.toml`, checksums in `mise.lock`); Rust comes from rustup, on stable (`rust-toolchain.toml`).

```sh
mise install
mise run setup      # toolchain, git hooks, the web UI's packages
mise run dev        # relay, drain, Dex and Mailpit on loopback
```

## Checks

Hooks run on every commit, over the staged files only: rustfmt, clippy, taplo, typos, shellcheck, actionlint, zizmor, biome, and the commit message convention. Everything else is a task, and CI runs the same tasks.

| Task | |
| --- | --- |
| `check`, `clippy`, `test`, `doc` | Build, lint (warnings denied), nextest and doctests, docs |
| `fmt`, `lint`, `fix` | Format everything; run every hook linter over the tree, checking or fixing |
| `deny`, `vet`, `deps:check` | Licences and advisories; audits; DEPENDENCIES.md complete |
| `openapi`, `web:build`, `diagrams` | Regenerate what's committed from source; each has a `:check` that CI runs |
| `chart`, `msrv`, `semver` | Helm lint and kubeconform; the MSRV build; cargo-semver-checks |
| `ci:light`, `ci:full` | What pull requests run; what release pull requests and nightly add |
| `fixtures` | Write this version's fixture set (relay and drain data, keys, sealed history) to `crates/hopmail-e2e/fixtures/<version>/`, once per release; a test opens every committed set with the current code |
| `fuzz -- <target>` | cargo-fuzz on nightly: `smtp_session`, `proxy_header`, `seal_frame`, `link_frames`, `auth_verify`. `fuzz/` is a workspace of its own, so libfuzzer-sys stays out of the build and its supply-chain checks |

Generated and committed: `openapi/*.json` (from the code), `web/src/api.gen.ts` and `crates/hopmail-relay/web-dist/` (from `web/`, so the crate on crates.io embeds the UI), and `docs/diagrams/*.svg` (from the `.d2` sources). Don't edit them by hand.

## Changes

- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org) with the scopes in `cog.toml`. Pull requests are squash-merged, so the title becomes the commit and the changelog entry: write it for users.
- **Dependencies**: a new Rust crate needs a row in DEPENDENCIES.md and a cargo-vet audit, trust entry or exemption (`cargo vet` says which). Prefer what's already in the graph. Web packages need a row too.
- **Advisories**: a new RustSec advisory fails `deny` on master and every branch alike, so fix it on the branch that meets it, as a commit of its own, rather than waiting for a separate fix to land first. When the fixed crate is vetted through a trusted publisher, only its `[[publisher.*]]` record in `supply-chain/imports.lock` should move; `cargo vet regenerate imports` can rewrite unrelated exemptions and policy too.
- **Docs**: the README describes the service, entirely; anything about one piece of code lives with that code. Every README line should give a reader something they need.
- **Logs**: warnings and errors carry a `kind` from `hopmail_core::telemetry::kind`; addresses and subjects never appear. `println!` is reserved for the CLI's output.

## CI

`ci-success` is the only required check; it passes when every job that ran passed.

- **Pull requests**: the light tier: hook linters over the tree, cargo-deny, cargo-vet, the dependency ledger, diagram drift, commit messages, and the pull request title.
- **Release pull requests** (`release-plz-*`) and **nightly**: the full tier on top: clippy, tests, docs, OpenAPI drift, the web UI, the chart, MSRV and semver. Nightly runs on master only when master changed since the last passing nightly and nothing has landed for two hours.

## Releases

[release-plz](https://release-plz.dev) keeps a release pull request open on master, with the next version and its CHANGELOG.md section. Merging it publishes the three crates to crates.io and pushes the `v<version>` tag, and the tag's workflow builds and publishes the binaries, the two images and the two charts, then the GitHub release.

Versions: `0.1.0-alpha.N` while [STABILIZATION.md](STABILIZATION.md) stage 1 runs (release-plz bumps `N`), then `0.1.0`. To leave alpha, run `release-plz set-version hopmail-core@0.1.0 hopmail-relay@0.1.0 hopmail-drain@0.1.0` on the release branch.

### Before the first release

Releases are off: release-plz runs only when the repository variable `HOPMAIL_RELEASES` is `true`. To turn them on:

1. **crates.io**: publish each crate once by hand, in order `hopmail-core`, `hopmail-relay`, `hopmail-drain`. Then add a trusted publisher on crates.io for each (this repository, workflow `release-plz.yml`, environment `crates-io`), and create that environment here. No registry token is stored.
2. **GitHub App**: release-plz opens the release pull request and pushes the tag with an App's token, because events made with `GITHUB_TOKEN` start no workflows. Create an App under your account's developer settings with the webhook off and two repository permissions, Contents and Pull requests, both read and write. Install it on this repository only. Put its client ID (`Iv23…`, on its General page) in the repository variable `HOPMAIL_APP_CLIENT_ID`, and a private key generated there in the secret `HOPMAIL_APP_PRIVATE_KEY`.
3. Set `HOPMAIL_RELEASES` to `true`.
4. **Packages**: after the first release, set the `hopmail-relay` and `hopmail-drain` images and the `charts/hopmail-relay` and `charts/hopmail-drain` packages on GHCR to public and link them to this repository.
