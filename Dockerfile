# trishool-proxy, headless: the Local API in a container, with dstack-verifier bundled.
#   docker build --platform linux/amd64 -t trishool-proxy .
#   docker run -d --name trishool-proxy -p 127.0.0.1:8787:8787 -v trishool-proxy:/data \
#     -e TRISHOOL_API_KEY=... trishool-proxy
# Resellers: README, "Run it as a reseller" (TRISHOOL_RESELLER=1).
# Secrets live in /data/credentials.json (owner-only); there is no keychain in a container.
# linux/amd64: the bundled dstack-verifier is an x86-64 binary.

# dstack-verifier, pinned by digest: checks each box's TDX quote, event log and OS image. It runs
# on the container's loopback, started by the entry point.
FROM ghcr.io/dstack-tee/dstack-verifier:0.6.6@sha256:ad0c3a2e26a966b42889cc52d74b1e8d391640b5910b2e12ee4af3ef7fc3e8e6 AS verifier

# Base images pinned by digest (the multi-arch index) so a rebuild starts from the same bytes.
# Same tags as before; to move up, resolve the tag's new digest and change it here on purpose.
# rust:1-slim-bookworm = Rust 1.100.1 (image of 19 Dec 2026).
FROM rust:1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY vectors vectors
# The desktop app is a workspace member but isn't built here: its manifest and empty stubs
# keep the workspace (and Cargo.lock) whole.
COPY app/src-tauri/Cargo.toml app/src-tauri/Cargo.toml
RUN mkdir -p app/src-tauri/src && touch app/src-tauri/src/lib.rs && echo 'fn main() {}' > app/src-tauri/src/main.rs \
 && cargo build --release --locked -p trishool-proxy-cli --no-default-features \
 && cp target/release/trishool-proxy /trishool-proxy

# debian:bookworm-slim of 18 Dec 2026.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# Still drifts: `apt-get update` takes whatever ca-certificates bookworm serves on the build day
# (the root CA list). Left unpinned on purpose: Debian drops old package versions, so a pinned
# version would break the build; a CA update is also wanted.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data trishool \
 && mkdir /data && chown trishool /data
COPY --from=build /trishool-proxy /usr/local/bin/trishool-proxy
COPY --from=verifier /usr/local/bin/dstack-verifier /usr/local/bin/dstack-verifier
COPY docker/dstack-verifier.toml /etc/trishool/dstack-verifier.toml
COPY docker/entrypoint.sh /usr/local/bin/trishool-entrypoint
USER trishool
ENV TRISHOOL_PROXY_HOME=/data \
    TRISHOOL_SECRETS=file \
    TRISHOOL_LISTEN=0.0.0.0 \
    TRISHOOL_ALLOW_NETWORK_ACCESS=1 \
    TRISHOOL_PORT=8787
VOLUME /data
EXPOSE 8787
# Healthy only while protected: the key works, the gateway answers, the approved release is set
# and box trust is a known value (an unknown or conflicting TRISHOOL_BOX_TRUST /
# TRISHOOL_TEE_ONLY stops protection).
# Protected does not mean a box is proven: each request proves its own box before anything is
# sent, and is refused if none can be. `trishool-proxy doctor` proves one box.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["trishool-proxy", "status"]
ENTRYPOINT ["trishool-entrypoint"]
CMD ["serve"]
