# hopmail's container image: one binary, both roles (`hopmail queue`, `hopmail drain`).
#
# Choices, and the assumptions behind them:
#
# - glibc, dynamically linked, on distroless/cc. hopmail is a tokio server with a few dozen
#   concurrent sessions at most; glibc's allocator handles that well. musl's allocator degrades
#   under multi-threaded load, and fixing that means adding mimalloc or jemalloc: one more
#   dependency to vet for no gain at this scale. Revisit if measured RSS or allocator contention
#   says otherwise (STABILIZATION.md).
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
    cargo build --release --locked -p hopmail \
 && cp target/release/hopmail /hopmail

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.title="hopmail" \
      org.opencontainers.image.description="Inbound mail relay that seals every message to a key the public host doesn't hold" \
      org.opencontainers.image.source="https://github.com/justin13888/hopmail" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=build /hopmail /usr/local/bin/hopmail
USER 65532:65532
WORKDIR /var/lib/hopmail
ENV HOPMAIL_CONFIG=/etc/hopmail/hopmail.toml
# SMTP, public API, drain API (or push listener), metrics.
EXPOSE 2525 8080 8443 9090
ENTRYPOINT ["/usr/local/bin/hopmail"]
CMD ["queue"]
