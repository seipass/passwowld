# syntax=docker/dockerfile:1.7
# Multi-stage, multi-arch (linux/amd64, linux/arm64) Dockerfile for Passwowld.
#
# Targets:
#   - server : Minimal non-root Passwowld API & SSE server (Axum + SQLx / PostgreSQL 17+)
#   - web    : Caddy 2 serving the built Web Vault static bundle + reverse proxy
#
# Examples:
#   docker build --target server -t passwowld-server:local .
#   docker build --target web    -t passwowld-web:local .
#   docker buildx build --platform linux/amd64,linux/arm64 --target server \
#     -t ghcr.io/seipass/passwowld-server:latest --push .

# ------------------------------------------------------------------------------
# Stage 0: Build Rust WASM module for Web Vault (runs once on $BUILDPLATFORM)
# ------------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS wasm-builder

WORKDIR /build

RUN rustup target add wasm32-unknown-unknown

COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/

# Match wasm-bindgen-cli version to the exact version pinned in Cargo.lock so
# JS glue and .wasm bindings are always compatible across amd64/arm64.
RUN WASM_BINDGEN_VER="$(awk '$0 == "name = \"wasm-bindgen\"" { getline; if ($0 ~ /^version = "/) { sub(/^version = "/, ""); sub(/".*$/, ""); print; exit } }' Cargo.lock)" \
    && test -n "${WASM_BINDGEN_VER}" \
    && cargo install --locked wasm-bindgen-cli --version "${WASM_BINDGEN_VER}" \
    && cargo build --release --locked -p passwowld-bindings-wasm --target wasm32-unknown-unknown \
    && mkdir -p /out/pkg \
    && wasm-bindgen \
        --target web \
        --out-dir /out/pkg \
        --out-name passwowld_bindings_wasm \
        target/wasm32-unknown-unknown/release/passwowld_bindings_wasm.wasm

# ------------------------------------------------------------------------------
# Stage 1: Build Web Vault static bundle (runs once on $BUILDPLATFORM)
# ------------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM oven/bun:1-alpine AS web-builder

WORKDIR /app/apps/web

COPY apps/web/package.json apps/web/bun.lock ./
RUN bun install --frozen-lockfile

COPY apps/web/ ./
COPY --from=wasm-builder /out/pkg ./pkg

RUN bun run build

# ------------------------------------------------------------------------------
# Stage 2: Build Rust server release binary (multi-arch via target platform)
# ------------------------------------------------------------------------------
FROM rust:1-bookworm AS rust-builder

WORKDIR /build

# Cache workspace dependencies separately from application source changes.
COPY Cargo.toml Cargo.lock ./
COPY crates/core-crypto/Cargo.toml crates/core-crypto/Cargo.toml
COPY crates/core-vault/Cargo.toml crates/core-vault/Cargo.toml
COPY crates/core-sync/Cargo.toml crates/core-sync/Cargo.toml
COPY crates/bindings-wasm/Cargo.toml crates/bindings-wasm/Cargo.toml
COPY crates/bindings-uniffi/Cargo.toml crates/bindings-uniffi/Cargo.toml
COPY crates/server/Cargo.toml crates/server/Cargo.toml

RUN mkdir -p \
        crates/core-crypto/src \
        crates/core-vault/src \
        crates/core-sync/src \
        crates/bindings-wasm/src \
        crates/bindings-uniffi/src/bin \
        crates/server/src \
        crates/server/migrations \
    && printf '' > crates/core-crypto/src/lib.rs \
    && printf '' > crates/core-vault/src/lib.rs \
    && printf '' > crates/core-sync/src/lib.rs \
    && printf '' > crates/bindings-wasm/src/lib.rs \
    && printf '' > crates/bindings-uniffi/src/lib.rs \
    && printf 'fn main() {}\n' > crates/bindings-uniffi/src/bin/uniffi-bindgen.rs \
    && printf '' > crates/server/src/lib.rs \
    && printf 'fn main() {}\n' > crates/server/src/main.rs \
    && cargo build --release --locked -p passwowld-server

# Replace dummy stubs with real sources (including SQLx migrations) and rebuild.
RUN rm -rf crates/
COPY crates/ ./crates/
RUN touch \
        crates/core-crypto/src/lib.rs \
        crates/core-sync/src/lib.rs \
        crates/server/src/lib.rs \
        crates/server/src/main.rs \
    && cargo build --release --locked -p passwowld-server

# ------------------------------------------------------------------------------
# Stage 3: Runtime image for passwowld-server (minimal non-root Debian slim)
# ------------------------------------------------------------------------------
FROM debian:bookworm-slim AS server

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 passwowld \
    && useradd --system --uid 10001 --gid passwowld --no-create-home --shell /usr/sbin/nologin passwowld

COPY --from=rust-builder /build/target/release/passwowld-server /usr/local/bin/passwowld-server

ENV BIND_ADDR=0.0.0.0:8080 \
    RUST_LOG=passwowld_server=info,tower_http=info

EXPOSE 8080

USER passwowld:passwowld

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/passwowld-server"]

# ------------------------------------------------------------------------------
# Stage 4: Web Vault static server + reverse proxy (Caddy 2 with SSE support)
# ------------------------------------------------------------------------------
FROM caddy:2-alpine AS web

COPY --from=web-builder /app/apps/web/dist /usr/share/caddy
COPY deploy/Caddyfile /etc/caddy/Caddyfile

# In standalone container mode, default upstream to passwowld-server:8080.
# docker-compose.prod.yml overrides this to server:8080.
ENV PASSWOWLD_DOMAIN=:80 \
    PASSWOWLD_SERVER_UPSTREAM=passwowld-server:8080

EXPOSE 80 443 443/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:80/healthz >/dev/null 2>&1 || exit 1
