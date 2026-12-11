# trishool-proxy, headless: the Local API in a container.
#   docker build -t trishool-proxy .
#   docker run -d --name trishool-proxy -p 127.0.0.1:8787:8787 -v trishool-proxy:/data \
#     -e TRISHOOL_API_KEY=... -e TRISHOOL_ADMISSION_OS_IMAGE_HASH=... (etc.) trishool-proxy
# Secrets live in /data/credentials.json (owner-only); there is no keychain in a container.

FROM rust:1-slim-bookworm AS build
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

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data trishool \
 && mkdir /data && chown trishool /data
COPY --from=build /trishool-proxy /usr/local/bin/trishool-proxy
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
ENTRYPOINT ["trishool-proxy"]
CMD ["serve"]
