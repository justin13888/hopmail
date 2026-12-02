# Contributing

## Setup

[mise](https://mise.jdx.dev) installs every tool at a pinned version (`mise.toml`, checksums in `mise.lock`); Rust comes from rustup, on stable (`rust-toolchain.toml`).

```sh
mise install
mise run setup      # toolchain, git hooks, the web UI's packages
mise run dev        # queue, drain, Dex and Mailpit on loopback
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

Generated and committed: `openapi/*.json` (from the code), `web/src/api.gen.ts` and `crates/hopmail-queue/web-dist/` (from `web/`, so the crate on crates.io embeds the UI), and `docs/diagrams/*.svg` (from the `.d2` sources). Don't edit them by hand.

## Changes

- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org) with the scopes in `cog.toml`. Pull requests are squash-merged, so the title becomes the commit and the changelog entry: write it for users.
- **Dependencies**: a new Rust crate needs a row in DEPENDENCIES.md and a cargo-vet audit, trust entry or exemption (`cargo vet` says which). Prefer what's already in the graph. Web packages need a row too.
- **Docs**: the README describes the service, entirely; anything about one piece of code lives with that code. Every README line should give a reader something they need.
- **Logs**: warnings and errors carry a `kind` from `hopmail_core::telemetry::kind`; addresses and subjects never appear. `println!` is reserved for the CLI's output.

## CI

`ci-success` is the only required check; it passes when every job that ran passed.

- **Pull requests**: the light tier: hook linters over the tree, cargo-deny, cargo-vet, the dependency ledger, diagram drift, commit messages, and the pull request title.
- **Release pull requests** (`release-plz-*`) and **nightly**: the full tier on top: clippy, tests, docs, OpenAPI drift, the web UI, the chart, MSRV and semver. Nightly runs on master only when master changed since the last passing nightly and nothing has landed for two hours.

## Releases

[release-plz](https://release-plz.dev) keeps a release pull request open on master, with the next version and its CHANGELOG.md section. Merging it publishes the four crates to crates.io and pushes the `v<version>` tag, and the tag's workflow builds and publishes the binaries, image and chart, then the GitHub release.

Versions: `0.1.0-alpha.N` while [STABILIZATION.md](STABILIZATION.md) stage 1 runs (release-plz bumps `N`), then `0.1.0`. To leave alpha, run `release-plz set-version hopmail@0.1.0 hopmail-core@0.1.0 hopmail-queue@0.1.0 hopmail-drain@0.1.0` on the release branch.

### One-time repository setup

1. **A GitHub App** for release-plz. Pull requests and tags made with the default `GITHUB_TOKEN` start no workflows, so CI wouldn't run on release pull requests and tags wouldn't release.
   - Create it under the owner's settings → Developer settings → GitHub Apps, with no webhook and repository permissions **Contents: read and write** and **Pull requests: read and write**.
   - Install it on this repository only.
   - Add repository secrets `HOPMAIL_APP_ID` (the App ID) and `HOPMAIL_APP_PRIVATE_KEY` (a generated private key, the whole PEM).
2. **crates.io**: publish each crate once by hand, in order `hopmail-core`, `hopmail-queue`, `hopmail-drain`, `hopmail`. Then add a trusted publisher on crates.io for each (this repository, workflow `release-plz.yml`, environment `crates-io`), and create that environment here. No registry token is stored.
3. **Packages**: after the first release, set the `hopmail` image and `charts/hopmail` packages on GHCR to public and link them to this repository.
4. **Branch protection on master**: require `ci-success`, allow squash merging only, and enable private vulnerability reporting.
