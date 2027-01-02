# Contributing

## Setup

[mise](https://mise.jdx.dev) installs every tool at a pinned version (`mise.toml`, checksums in `mise.lock`); Rust comes from rustup, on stable (`rust-toolchain.toml`).

```sh
mise install
mise run setup      # toolchain, git hooks, the web UI's packages
mise run dev        # relay, drain, server, Dex and Mailpit on loopback; prints a login
mise run dev:reset  # removes them, with the mail
```

## Checks

Hooks run on every commit, over the staged files only: rustfmt, taplo, typos, shellcheck, actionlint, zizmor, biome, and the commit message convention. Clippy compiles the workspace, so it runs once per branch instead: `mise run lint` has it beside the hook linters, and `mise run clippy` alone. Everything else is a task. CI makes the same checks through [vibe-check](#ci).

| Task | |
| --- | --- |
| `check`, `clippy`, `test`, `doc` | Build, lint (warnings denied), nextest and doctests, docs |
| `fmt`, `lint`, `fix` | Format everything; run every hook linter and clippy over the tree, checking or fixing |
| `deny`, `vet`, `deps:check` | Licences and advisories; audits; DEPENDENCIES.md complete |
| `layers` | Every crate depends only on crates in lower layers, and a published one never on an unpublished one. A new crate says its layer in its `[package.metadata.hopmail]`; the rules are in `scripts/layers.sh` |
| `docs:check`, `references:check` | Pages are consistent; vendored specs match their hashes |
| `openapi`, `web:build`, `diagrams` | Regenerate what's committed from source; each has a `:check` that CI runs |
| `image`, `image:check` | Build the three images with Podman; go through a first start and a delivery with the server's. CI runs neither |
| `test:cluster` | Break [a whole install](#a-whole-install-on-virtual-machines) and count the mail. CI doesn't run it |
| `chart`, `msrv`, `semver` | Helm lint and kubeconform; the MSRV build; cargo-semver-checks |
| `ci:light`, `ci:full` | What pull requests are checked for; nearly all that release pull requests and nightly are |
| `fixtures` | Write this version's fixture set (relay and drain data, keys, sealed history) to `crates/hopmail-e2e/fixtures/<version>/`, once per release; a test opens every committed set with the current code |
| `fuzz -- <target>` | cargo-fuzz on nightly: `smtp_session`, `proxy_header`, `seal_frame`, `link_frames`, `auth_verify`. `fuzz/` is a workspace of its own, so libfuzzer-sys stays out of the build and its supply-chain checks |

Generated and committed: `openapi/*.json` (from the code), `web/src/api.gen.ts` and `crates/hopmail-relay/web-dist/` (from `web/`, so the crate on crates.io embeds the UI), and `docs/diagrams/*.svg` (from the `.d2` sources). Don't edit them by hand.

### A whole install on virtual machines

```sh
mise run test:cluster                                   # every fault once, and four more
mise run test:cluster -- --rounds 100 --seed 7          # longer, in an order that can be repeated
mise run test:cluster -- --rounds 2 --fault power-server
mise run test:cluster -- --plant --rounds 2 --seed 1 --fault power-server
mise run test:cluster -- clean                          # removes what it keeps between runs
```

It builds the images and charts of your checkout, starts three machines with k3s, and has Flux install the relay on one and the server and the drain on the other two, as the docs describe. Then, while mail flows, each round kills a program, replaces a pod, cuts a machine's power or the link, fills the server's disk, or upgrades. After each one, every message that got a `250` has to be there, unchanged, by IMAP and by JMAP, and `hopmail-reader` has to find the volume whole.

- **Needs** Linux on x86_64 with a `/dev/kvm` you can write to, rootless Podman, OpenSSL, curl, jq, `flock` and `ssh-keygen`; 8 GB of free memory, 20 GB of disk, and the internet for the first build. No root. The default run takes about 40 minutes after the builds.
- **When it fails**, it prints the seed, the round and the fault, and keeps the ledger, logs, keys and disks in `target/cluster/runs/`. When it passes, it removes them. `--keep` leaves the machines running.
- **`--plant`** takes an fsync out of the server first, and passes only if the test notices in a round that cut the server's power. Use it after changing the test.
- **What a power cut proves:** QEMU is killed, so what a machine hadn't written to its disk is gone. What it wrote without flushing may survive, which on real hardware it might not.
- **One at a time:** a second run or `clean` of yours stops at once, in any checkout. `clean` removes this checkout's machines, files and Cargo's cache for the images, and the images of every checkout, unless another's machines are still there. It leaves what `mise run image` uses too: the images it builds on, and Cargo's downloads.

## Changes

- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org) with the scopes in `cog.toml`. Pull requests are squash-merged, so the title becomes the commit and the changelog entry: write it for users.
- **Dependencies**: a new Rust crate needs a row in DEPENDENCIES.md and a cargo-vet audit, trust entry or exemption (`cargo vet` says which). Prefer what's already in the graph. Web packages need a row too.
- **Advisories**: a new RustSec advisory fails `deny` on master and every branch alike, so fix it on the branch that meets it, as a commit of its own, rather than waiting for a separate fix to land first. When the fixed crate is vetted through a trusted publisher, only its `[[publisher.*]]` record in `supply-chain/imports.lock` should move; `cargo vet regenerate imports` can rewrite unrelated exemptions and policy too.
- **Docs**: `docs/` says what must stay true and why, diagram first, in tables, under 120 lines a page, and never names code. Anything about one piece of code lives with it. Rules and decisions have ids (`STO.1`): never reused, defined once. `docs:check` checks all that.
- **Standards**: a spec we implement is vendored in `references/`, pinned in `references/<area>.pkl`, and cited by a page. `references:outdated` lists what's been replaced.
- **Logs**: warnings and errors carry a `kind` from `hopmail_core::telemetry::kind`; addresses and subjects never appear. `println!` is reserved for the CLI's output.

## CI

`ci-success` is the only required check; it passes when every job that ran passed.

[vibe-check](https://github.com/getkono/vibe-check) runs the checks configured in `vibe-check.toml`; `cog check` is a step of its own in `ci.yml`, because vibe-check caches a command's pass on file contents and would miss a reworded commit. A gate of our own is a `[[repo.command]]` there. To gate pull requests on a check as well, add it to the `light` job's list in `ci.yml` and to the `ci:light` task. With vibe-check installed, `vibe-check run --check <id>` repeats one check locally.

- **Pull requests**: the light tier: hook linters and clippy over the tree, cargo-deny, cargo-vet, the dependency ledger, the crate layers, diagram drift, the docs and vendored specs, commit messages, and the pull request title.
- **Release pull requests** (`release-plz-*`) and **nightly**: the full tier on top: clippy, tests, docs, OpenAPI drift, the web UI, the chart, MSRV, semver against both crates.io and the merge base, commit messages again (`repo.commits`) and a second vulnerability scan (dependable). `ci:full` lacks the last two and the merge-base comparison. Nightly runs on master only when master changed since the last passing nightly and nothing has landed for two hours.

## Releases

[release-plz](https://release-plz.dev) keeps a release pull request open on master, with the next version and its CHANGELOG.md section. Merging it publishes `hopmail-core`, `hopmail-relay` and `hopmail-drain` to crates.io (every other crate is `publish = false` and `release = false`) and pushes the `v<version>` tag, and the tag's workflow builds and publishes the binaries, the three images (`hopmail-server` has an image, but no crate or binary of its own there) and their charts, then the GitHub release.

Versions: `0.1.0-alpha.N` while [Stabilization](docs/operate/stabilization.md) stage 1 runs (release-plz bumps `N`), then `0.1.0`. To leave alpha, run `release-plz set-version hopmail-core@0.1.0 hopmail-relay@0.1.0 hopmail-drain@0.1.0` on the release branch.

### Before the first release

Releases are off: release-plz runs only when the repository variable `HOPMAIL_RELEASES` is `true`. To turn them on:

1. **crates.io**: publish each crate once by hand, in order `hopmail-core`, `hopmail-relay`, `hopmail-drain`. Then add a trusted publisher on crates.io for each (owner `hopmail`, repository `hopmail`, workflow `release-plz.yml`, environment `crates-io`), and create that environment here. No registry token is stored.
2. **GitHub App**: release-plz opens the release pull request and pushes the tag with an App's token, because events made with `GITHUB_TOKEN` start no workflows. Create an App under the `hopmail` organisation's developer settings with the webhook off and two repository permissions, Contents and Pull requests, both read and write. Install it on the organisation, for this repository only: a private App owned by a personal account can't be installed there. Put its client ID (`Iv23…`, on its General page) in the repository variable `HOPMAIL_APP_CLIENT_ID`, and a private key generated there in the secret `HOPMAIL_APP_PRIVATE_KEY`.
3. Set `HOPMAIL_RELEASES` to `true`.
4. **Packages**: after the first release, set the `hopmail-relay`, `hopmail-drain` and `hopmail-server` images and the `charts/hopmail-relay`, `charts/hopmail-drain` and `charts/hopmail-server` packages on GHCR to public and link them to this repository. A new package starts out private, so one that a later release adds needs this too.
