# hopmail's three container images, one per target: `--target relay` (hopmail-relay, the public
# side), `--target drain` (hopmail-drain, beside the mail server) and `--target server`
# (hopmail-server, which is one). Each holds only its binary.
#
# Choices, and the assumptions behind them:
#
# - glibc, dynamically linked, on distroless/cc. The relay is a tokio server with a few dozen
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

FROM docker.io/library/rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src
# .containerignore leaves out rust-toolchain.toml, so this is the image's compiler.
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p hopmail-relay -p hopmail-drain -p hopmail-server \
 && cp target/release/hopmail-relay target/release/hopmail-drain target/release/hopmail-server /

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

FROM base AS server
LABEL org.opencontainers.image.title="hopmail-server" \
      org.opencontainers.image.description="Mail on files that outlive the software. An alpha: nobody's only copy belongs in it"
COPY --from=build /hopmail-server /usr/local/bin/hopmail-server
ENV HOPMAIL_CONFIG=/etc/hopmail/server.toml
# IMAP, JMAP, LMTP and metrics. Ports under 1024 need net.ipv4.ip_unprivileged_port_start=0, which
# not every runtime sets by itself. /run/hopmail has to be writable: the control socket is there.
EXPOSE 993 443 24 9092
ENTRYPOINT ["/usr/local/bin/hopmail-server"]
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
