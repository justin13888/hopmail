# hopmail's two container images, one per target: `--target relay` (hopmail-relay, the public
# side) and `--target drain` (hopmail-drain, beside the mail server). Each holds only its binary.
#
# Choices, and the assumptions behind them:
#
# - glibc, dynamically linked, on distroless/cc. hopmail is a tokio server with a few dozen
#   concurrent sessions at most; glibc's allocator handles that well. musl's allocator degrades
#   under multi-threaded load, and fixing that means adding mimalloc or jemalloc: one more
#   dependency to vet for no gain at this scale. Revisit if measured RSS or allocator contention
#   says otherwise (docs/operate/stabilization.md).
# - distroless/cc adds glibc, libgcc and CA certificates to an otherwise empty image: no shell,
#   no package manager. Debugging uses `kubectl debug` with an ephemeral container.
# - Built on Debian 12 to match the runtime's glibc (2.36). The release tarballs are built
#   separately on Ubuntu 22.04, so they run on glibc 2.35 and newer.
# - Runs as uid 65532 (`nonroot`). State lives in /var/lib/hopmail; mount a volume there.
#
# Both bases are pinned by digest; Dependabot proposes updates.

FROM docker.io/library/rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
# .containerignore leaves out rust-toolchain.toml, so this is the image's compiler.
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p hopmail-relay -p hopmail-drain \
 && cp target/release/hopmail-relay target/release/hopmail-drain /

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS base
LABEL org.opencontainers.image.source="https://github.com/hopmail/hopmail" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
USER 65532:65532
WORKDIR /var/lib/hopmail

FROM base AS drain
LABEL org.opencontainers.image.title="hopmail-drain" \
      org.opencontainers.image.description="The private side of hopmail: opens sealed mail from the relay and delivers it to your mail server"
COPY --from=build /hopmail-drain /usr/local/bin/hopmail-drain
ENV HOPMAIL_CONFIG=/etc/hopmail/drain.toml
# Metrics. The drain dials out; it listens for nothing else.
EXPOSE 9091
ENTRYPOINT ["/usr/local/bin/hopmail-drain"]
CMD ["run"]

# Last, so a build without --target gives the relay.
FROM base AS relay
LABEL org.opencontainers.image.title="hopmail-relay" \
      org.opencontainers.image.description="The public side of hopmail: an inbound MX that seals every message to a key the public host doesn't hold"
COPY --from=build /hopmail-relay /usr/local/bin/hopmail-relay
ENV HOPMAIL_CONFIG=/etc/hopmail/relay.toml
# SMTP, public API, metrics, and the link (UDP).
EXPOSE 2525 8080 9090 4433/udp
ENTRYPOINT ["/usr/local/bin/hopmail-relay"]
CMD ["run"]
