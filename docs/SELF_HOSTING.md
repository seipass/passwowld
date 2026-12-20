# Passwowld Self-Hosting & Operations Guide

This runbook covers deploying **Passwowld** in production using Docker Compose, PostgreSQL 17+, and either Caddy 2 (automatic HTTPS) or Nginx, along with multi-arch image builds, client setup, and PostgreSQL backup/restore procedures.

> [!IMPORTANT]
> Passwowld is strictly **zero-knowledge**. The server never sees plaintext passwords, Secret Keys (`PW1-...`), Vault names, item titles, URLs, or private keys. Operators must protect server availability, TLS, and persistent secrets (`OPAQUE_SERVER_SETUP_B64`, `SERVER_KMS_KEY_B64`), while **every user** must safeguard their own Master Password and Emergency Kit.

---

## 1. Architecture Overview

```text
Internet (HTTPS :443 / HTTP :80)
          │
          ▼
┌───────────────────┐
│  proxy (Caddy 2   │  TLS, HSTS, CSP ('wasm-unsafe-eval'),
│  or Nginx)        │  Static Web Vault SPA, SSE flush_interval -1
└─────────┬─────────┘
          │  frontend network (internal HTTP :8080, not exposed to host)
          ▼
┌───────────────────┐
│  server           │  passwowld-server (non-root uid 10001, read-only rootfs)
│  (Axum + SQLx)    │  REST /v1/* + SSE /v1/events + /healthz
└─────────┬─────────┘
          │  backend network (internal: true, port 5432 NOT exposed to host)
          ▼
┌───────────────────┐
│  postgres:17      │  PostgreSQL 17-alpine + named volume passwowld_pgdata
└───────────────────┘
```

- **Exposed host ports**: only `80/tcp`, `443/tcp`, and `443/udp` (HTTP/3) on `proxy`.
- **PostgreSQL (`5432`)** and **`passwowld-server` (`8080`)** are **never** published to the host network.

---

## 2. Prerequisites

- Linux server (x86_64 / `amd64` or ARM64 / `arm64`) with at least 1 vCPU, 1 GiB RAM, and persistent SSD storage.
- **Docker Engine 24+** and **Docker Compose v2** (`docker compose version`).
- A DNS `A` / `AAAA` record pointing your domain (e.g. `vault.example.com`) to the server.
- Inbound firewall rules allowing only `22/tcp` (SSH), `80/tcp` (ACME challenge / redirect), `443/tcp`, and optionally `443/udp` (QUIC/HTTP3). Block port `5432` and `8080` externally.
- `openssl` for generating random secrets.

---

## 3. Generate Production Secrets

> [!CAUTION]
> **Persist `OPAQUE_SERVER_SETUP_B64` and `SERVER_KMS_KEY_B64` permanently!**
> - Changing or losing **`OPAQUE_SERVER_SETUP_B64`** invalidates every stored OPAQUE password file — **no existing account will be able to log in** until passwords are reset (which is impossible in a zero-knowledge system without recreating accounts).
> - Changing or losing **`SERVER_KMS_KEY_B64`** makes all encrypted account 2FA TOTP secrets undecryptable (users would need recovery codes or operator intervention).
> - Back up `.env.prod` (encrypted) in a separate location from your database backups.

Generate `.env.prod` (never commit this file to Git):

```bash
cp .env.example .env.prod
chmod 600 .env.prod
```

Generate each secret value:

```bash
# 1. PostgreSQL password (hex so special characters never break DATABASE_URL)
openssl rand -hex 24

# 2. JWT_SECRET (HS256 access token signing key, >= 16 bytes; 32 random bytes base64)
openssl rand -base64 32

# 3. SERVER_KMS_KEY_B64 (MUST decode to exactly 32 bytes; wraps account 2FA TOTP secrets only)
openssl rand -base64 32
```

### Generating a persistent `OPAQUE_SERVER_SETUP_B64`

Unlike `JWT_SECRET` and `SERVER_KMS_KEY_B64`, **`OPAQUE_SERVER_SETUP_B64` is NOT arbitrary random bytes**. It is a canonical serialized `opaque-ke` `ServerSetup` (Ristretto255 OPRF seed + TripleDH static keypair), validated strictly by `OpaqueServerSetup::deserialize()` on boot (`crates/core-crypto/src/opaque.rs`). Passing `openssl rand -base64 32` will fail startup validation.

Generate a valid persistent value once from the repository (requires Rust):

```bash
# Creates a tiny temporary Cargo project that calls OpaqueServerSetup::generate().serialize()
TMP_GEN="$(mktemp -d)"
cat > "${TMP_GEN}/Cargo.toml" <<EOF
[package]
name = "gen-opaque-setup"
version = "0.1.0"
edition = "2024"

[dependencies]
base64 = "0.22"
passwowld-core-crypto = { path = "${PWD}/crates/core-crypto" }
EOF
mkdir -p "${TMP_GEN}/src"
cat > "${TMP_GEN}/src/main.rs" <<'EOF'
use base64::{Engine, engine::general_purpose::STANDARD};
use passwowld_core_crypto::OpaqueServerSetup;

fn main() {
    let setup = OpaqueServerSetup::generate();
    println!("{}", STANDARD.encode(setup.serialize()));
}
EOF
cargo run --quiet --manifest-path "${TMP_GEN}/Cargo.toml"
rm -rf "${TMP_GEN}"
```

Store the printed Base64 string as `OPAQUE_SERVER_SETUP_B64` in `.env.prod`.

### Example `.env.prod`

```dotenv
PASSWOWLD_DOMAIN=vault.example.com

# PostgreSQL (use hex password generated above)
POSTGRES_USER=passwowld
POSTGRES_PASSWORD=<output-of-openssl-rand-hex-24>
POSTGRES_DB=passwowld

# Required server secrets (keep stable across restarts & upgrades!)
JWT_SECRET=<output-of-openssl-rand-base64-32>
OPAQUE_SERVER_SETUP_B64=<output-of-OpaqueServerSetup-generator>
SERVER_KMS_KEY_B64=<output-of-openssl-rand-base64-32>

# Allowed CORS origins (comma-separated). Include your Web Vault origin.
# If your browser extension requires explicit CORS allowlisting, add its origin too.
CORS_ALLOWED_ORIGINS=https://vault.example.com

# Start with true ONLY to create your initial account(s), then set back to false!
REGISTRATION_ENABLED=true

# Maximum encrypted attachment payload size in bytes (default: 10 MiB)
ATTACHMENT_MAX_BYTES=10485760

# Auth endpoint rate limit (per IP and per email, per minute; 0 disables)
AUTH_RATE_LIMIT_PER_MINUTE=60

# Argon2id parameters advertised to newly registered accounts
ARGON2_MEMORY_KIB=65536
ARGON2_ITERATIONS=3
ARGON2_PARALLELISM=4

RUST_LOG=passwowld_server=info,tower_http=info
```

---

## 4. Zero-to-Running Deployment (`docker-compose.prod.yml`)

### Step 1: Build (or pull) images and start the stack

If building directly from source on your server (recommended until you publish/mirror images):

```bash
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build
```

If using prebuilt multi-arch images from GHCR (`ghcr.io/seipass/passwowld-server:latest` and `ghcr.io/seipass/passwowld-web:latest`):

```bash
docker compose --env-file .env.prod -f docker-compose.prod.yml pull
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d
```

Database migrations in `crates/server/migrations/` run **automatically** when `passwowld-server` starts.

### Step 2: Verify health

```bash
docker compose --env-file .env.prod -f docker-compose.prod.yml ps

# Verify HTTPS, reverse proxy, and PostgreSQL connectivity (SELECT 1)
curl -fsS https://vault.example.com/healthz
# Expected: {"status":"ok","database":"connected"}

curl -fsS https://vault.example.com/v1/status
# Expected: {"service":"passwowld-server","version":"...","protocol_version":1,"database_backend":"postgresql","registration_enabled":true}
```

### Step 3: Create your account and lock down registration

1. Open `https://vault.example.com` in your browser and register your account.
2. **Download and safely store your Emergency Kit** (contains your `PW1-...` Secret Key + QR code; it never contains your Master Password).
3. Disable public registration in `.env.prod`:
   ```dotenv
   REGISTRATION_ENABLED=false
   ```
4. Recreate only the `server` container to apply the change:
   ```bash
   docker compose --env-file .env.prod -f docker-compose.prod.yml up -d server
   ```
5. Confirm `registration_enabled` is now `false`:
   ```bash
   curl -fsS https://vault.example.com/v1/status
   ```

### Upgrading

1. Back up PostgreSQL first (see [Section 8](#8-postgresql-17-backup--restore-runbook)).
2. Pull or rebuild images and restart:
   ```bash
   git pull
   docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build
   ```
   Never delete the `passwowld_pgdata`, `passwowld_caddy_data`, or `passwowld_caddy_config` volumes during upgrades.

---

## 5. Building Multi-Arch Images (`linux/amd64`, `linux/arm64`)

The root `Dockerfile` has 4 stages:
- `wasm-builder`: builds `crates/bindings-wasm` on `$BUILDPLATFORM` using the exact `wasm-bindgen` version pinned in `Cargo.lock`.
- `web-builder`: installs `apps/web` deps with `bun install --frozen-lockfile`, injects the real WASM package into `apps/web/pkg`, and runs `bun run build`.
- `rust-builder` → **`server` target**: minimal non-root `debian:bookworm-slim` image running `/usr/local/bin/passwowld-server` as uid `10001`.
- **`web` target**: lightweight `caddy:2-alpine` image serving `/usr/share/caddy` with `deploy/Caddyfile` and proxying `/v1/*` + `/healthz` to `passwowld-server:8080` (overridden to `server:8080` in `docker-compose.prod.yml`).

Create a Buildx builder once and publish both architectures:

```bash
docker buildx create --name passwowld-builder --use
docker buildx inspect --bootstrap

# Build & push server image for amd64 + arm64
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --target server \
  -t ghcr.io/seipass/passwowld-server:latest \
  -t ghcr.io/seipass/passwowld-server:0.1.0 \
  --push .

# Build & push web/proxy image for amd64 + arm64
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --target web \
  -t ghcr.io/seipass/passwowld-web:latest \
  -t ghcr.io/seipass/passwowld-web:0.1.0 \
  --push .
```

To build locally for your host architecture without pushing, replace `--push` with `--load` and specify a single `--platform`.

---

## 6. Reverse Proxy Configuration (Caddy & Nginx)

> [!WARNING]
> **Critical SSE Buffering Requirement (`/v1/events`)**:
> Passwowld uses Server-Sent Events (`GET /v1/events`) to push real-time `sync_available` notifications to connected clients. If your reverse proxy buffers or gzips this endpoint, live sync events stall until the connection closes!
> - **Caddy**: keep `flush_interval -1` in the `handle /v1/events` block.
> - **Nginx**: keep `proxy_buffering off;`, `proxy_cache off;`, `gzip off;`, `proxy_http_version 1.1;`, `proxy_set_header Connection "";`, `proxy_read_timeout 3600s;`, and `add_header X-Accel-Buffering no always;` in `location = /v1/events`.

### Option A: Caddy 2 (Default — Automatic HTTPS)

Used out of the box by `docker-compose.prod.yml` via [`deploy/Caddyfile`](../deploy/Caddyfile):
- Automatic Let's Encrypt / ZeroSSL TLS issuance and renewal (persisted in `passwowld_caddy_data`).
- Request body cap of `16MB` (accommodates 10 MiB binary encrypted attachments encoded in Base64 + JSON envelope overhead).
- Strict security headers including `Content-Security-Policy` with `'wasm-unsafe-eval'` (required for Rust WASM) and `img-src 'self' data:` (required for Emergency Kit & 2FA QR codes).
- Immutable caching for `/assets/*` and `Cache-Control: no-cache` for `/index.html`.
- For local non-HTTPS evaluation, avoid reusing a production domain name so HSTS does not pin HTTPS in your browser.

### Option B: Nginx (Existing Reverse Proxy / Certbot)

Copy [`deploy/nginx.conf`](../deploy/nginx.conf) into `/etc/nginx/sites-available/passwowld.conf`, adjust:
1. `server_name vault.example.com;`
2. `ssl_certificate` and `ssl_certificate_key` paths
3. `upstream passwowld_server` (`server:8080`, `passwowld-server:8080`, or `127.0.0.1:8080`)
4. Copy the built `apps/web/dist` files to `/usr/share/nginx/html`.

Validate and reload:

```bash
sudo ln -s /etc/nginx/sites-available/passwowld.conf /etc/nginx/sites-enabled/passwowld.conf
sudo nginx -t
sudo systemctl reload nginx
```

Verify SSE streams immediately without buffering:

```bash
# Should return HTTP 200 (or 401 without Bearer token); with a valid token it stays open
# and emits `event: sync_available` immediately followed by keepalives every 15s.
curl -i -N -H "Authorization: Bearer <ACCESS_TOKEN>" https://vault.example.com/v1/events
```

> [!TIP]
> **CSP customization**: Both `deploy/Caddyfile` and `deploy/nginx.conf` default to `connect-src 'self'`. If you host the Web Vault and API on different domains, or if you enable browser-side HIBP k-Anonymity checks (`https://api.pwnedpasswords.com`), append those origins to `connect-src`.

---

## 7. Connecting Clients

All clients share the exact same Rust Core (`bindings-wasm` or `bindings-uniffi`) and connect over HTTPS to `https://vault.example.com`:

| Client | Configuration | Notes |
| :--- | :--- | :--- |
| **Web Vault** | Open `https://vault.example.com` and set Server URL to `https://vault.example.com` | Served directly from the `proxy` container (same-origin `/v1/*` and `/v1/events`). |
| **Browser Extension** (`apps/extension`, Chrome / Firefox MV3) | Open the extension popup/unlock screen and enter Server URL `https://vault.example.com` | WASM, decryption, and keys stay isolated in the Background Service Worker. If your browser sends an extension `Origin` header blocked by CORS, add the exact `chrome-extension://<id>` / `moz-extension://<uuid>` value to `CORS_ALLOWED_ORIGINS`. |
| **Android App** (`apps/android`) | On the sign-in screen, enter Server URL `https://vault.example.com` | Always use HTTPS in production (Android blocks cleartext HTTP by default). Supports Biometric Unlock, `AutofillService`, and encrypted offline cache. |

---

## 8. PostgreSQL 17 Backup & Restore Runbook

Because Passwowld is zero-knowledge, the PostgreSQL database contains **only encrypted ciphertexts, wrapped keys, OPAQUE password files, and sync metadata**. Still, losing the database means losing encrypted Vaults for all users.

### 8.1 Automated Daily Backup Script (`pg_dump -Fc`)

Create `/usr/local/bin/passwowld-backup.sh` (`chmod 700`):

```bash
#!/usr/bin/env bash
set -euo pipefail
umask 077

PROJECT_DIR="/opt/passwowld"
ENV_FILE="${PROJECT_DIR}/.env.prod"
COMPOSE_FILE="${PROJECT_DIR}/docker-compose.prod.yml"
BACKUP_DIR="/var/backups/passwowld"
RETENTION_DAYS=30
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

# shellcheck source=/dev/null
source "${ENV_FILE}"
PG_USER="${POSTGRES_USER:-passwowld}"
PG_DB="${POSTGRES_DB:-passwowld}"

mkdir -p "${BACKUP_DIR}"
DUMP_FILE="${BACKUP_DIR}/passwowld_${TIMESTAMP}.dump"

# PostgreSQL custom format (-Fc) is compressed, supports parallel/selective restore,
# and can be inspected with `pg_restore --list`.
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" exec -T postgres \
  pg_dump -U "${PG_USER}" -d "${PG_DB}" -Fc --no-owner --no-privileges \
  > "${DUMP_FILE}"

# Sanity-check the archive header & generate SHA-256 checksum.
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" exec -T postgres \
  pg_restore --list < "${DUMP_FILE}" > /dev/null
sha256sum "${DUMP_FILE}" > "${DUMP_FILE}.sha256"

# Prune old local backups.
find "${BACKUP_DIR}" -type f \( -name 'passwowld_*.dump' -o -name 'passwowld_*.dump.sha256' \) \
  -mtime "+${RETENTION_DAYS}" -delete

echo "Backup succeeded: ${DUMP_FILE}"
```

Schedule nightly via cron (`/etc/cron.d/passwowld-backup`):

```cron
15 3 * * * root /usr/local/bin/passwowld-backup.sh >> /var/log/passwowld-backup.log 2>&1
```

### 8.2 Off-Site Encrypted Backups

Even though Vault contents inside the dump are AEAD-encrypted, encrypt dumps at rest before uploading off-site (protects email addresses, timestamps, and account/vault graph metadata):

```bash
# Example with age (https://age-encryption.org/)
age -r age1yourpublickeyhere -o "${DUMP_FILE}.age" "${DUMP_FILE}"

# Upload to S3 / B2 / R2 / Borg / Restic storage (3-2-1 rule: 3 copies, 2 media, 1 off-site)
```

Also store an encrypted off-site copy of `.env.prod` (especially `OPAQUE_SERVER_SETUP_B64` and `SERVER_KMS_KEY_B64`) **separately** from your database dumps.

### 8.3 Full Disaster Recovery (`pg_restore`)

Test restores regularly on a staging instance so you know your backups work before an incident.

```bash
PROJECT_DIR="/opt/passwowld"
ENV_FILE="${PROJECT_DIR}/.env.prod"
COMPOSE_FILE="${PROJECT_DIR}/docker-compose.prod.yml"
DUMP_FILE="/var/backups/passwowld/passwowld_20261220T031500Z.dump"

# 1. Verify dump integrity
sha256sum -c "${DUMP_FILE}.sha256"

# 2. Load database credentials
source "${ENV_FILE}"
PG_USER="${POSTGRES_USER:-passwowld}"
PG_DB="${POSTGRES_DB:-passwowld}"

# 3. Stop the application server so no writes occur during restore
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" stop server

# 4. Ensure PostgreSQL is running & healthy
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" up -d postgres

# 5. Drop and recreate a clean database (WARNING: replaces existing data!)
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" exec -T postgres \
  psql -U "${PG_USER}" -d postgres -v ON_ERROR_STOP=1 \
  -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${PG_DB}' AND pid <> pg_backend_pid();" \
  -c "DROP DATABASE IF EXISTS \"${PG_DB}\";" \
  -c "CREATE DATABASE \"${PG_DB}\" OWNER \"${PG_USER}\";"

# 6. Restore schema + data + sequences (including global_sync_seq!)
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" exec -T postgres \
  pg_restore -U "${PG_USER}" -d "${PG_DB}" --no-owner --no-privileges --exit-on-error \
  < "${DUMP_FILE}"

# 7. Restart passwowld-server (runs any newer migrations automatically)
docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" up -d server

# 8. Verify health & status
curl -fsS https://vault.example.com/healthz
curl -fsS https://vault.example.com/v1/status
```

> [!NOTE]
> **Point-in-Time Recovery (PITR)**: `pg_dump` gives daily snapshots (RPO up to 24h). If your deployment requires minute-level RPO, enable PostgreSQL 17 continuous WAL archiving (`wal_level = replica`, `archive_mode = on`, `archive_command`) with a tool such as **pgBackRest** or **WAL-G** paired with a base backup (`pg_basebackup`).

### 8.4 Emergency Kit & User Recovery

- **Restoring a server does NOT recover a forgotten Master Password or lost Secret Key (`PW1-...`).**
- Every user should print or store their **Emergency Kit** offline (safe, password binder, or secondary encrypted medium).
- Users who still have their **active unlocked device** can export an encrypted `.pwld` backup from **Settings → Export**, or copy their Secret Key before re-authenticating on a new device.
- Remember: after restoring an older database snapshot, clients automatically detect inconsistencies or should clear cached sync cursors / sign in fresh if `global_sync_seq` moved backwards relative to a client's cached cursor.

---

## 9. Production Security Checklist

- [ ] `REGISTRATION_ENABLED=false` set after creating authorized account(s).
- [ ] `OPAQUE_SERVER_SETUP_B64`, `SERVER_KMS_KEY_B64`, and `JWT_SECRET` are strong, unique, persistent values backed up separately from the DB.
- [ ] `CORS_ALLOWED_ORIGINS` is explicitly set to your production origin(s) (never left empty in production, which enables permissive CORS with a warning).
- [ ] Port `5432` (PostgreSQL) and port `8080` (`passwowld-server`) are NOT exposed publicly; only `80/tcp`, `443/tcp`, and `443/udp` are open.
- [ ] `.env.prod` has `chmod 600` permissions and is excluded from Git.
- [ ] HTTPS certificate is valid, HSTS is present, and CSP allows `'wasm-unsafe-eval'` while blocking arbitrary `eval()` and framing (`X-Frame-Options: DENY`).
- [ ] Automated daily `pg_dump -Fc` backups run, are encrypted off-site, and a test restore succeeded.
- [ ] Users have saved their Emergency Kits (`PW1-...` Secret Key) and enabled account 2FA (TOTP + offline recovery codes).
- [ ] OS security updates and container image updates are applied regularly.

---

## 10. Troubleshooting

| Symptom | Likely Cause & Fix |
| :--- | :--- |
| Server exits with `OPAQUE_SERVER_SETUP_B64 is not a valid serialized OPAQUE server setup` | Value was generated with `openssl rand` instead of `OpaqueServerSetup::generate().serialize()`. Regenerate using [Section 3](#generating-a-persistent-opaque_server_setup_b64). |
| Server fails to connect to PostgreSQL on startup | Check `POSTGRES_PASSWORD` contains no URL-reserved chars (`/`, `+`, `@`, `:`). Use `openssl rand -hex 24`. |
| Existing accounts cannot log in after server restart | `OPAQUE_SERVER_SETUP_B64` was missing (ephemeral mode) or changed between restarts. Restore the original value from backup. |
| Real-time sync is slow or only updates on manual reload | Reverse proxy is buffering `/v1/events`. Confirm `flush_interval -1` (Caddy) or `proxy_buffering off; proxy_cache off; gzip off; X-Accel-Buffering no` (Nginx). |
| Encrypted attachment upload returns `413 Payload Too Large` | Reverse proxy body cap is too low. Set `request_body { max_size 16MB }` (Caddy) or `client_max_body_size 16m;` (Nginx), and verify `ATTACHMENT_MAX_BYTES`. |
| Browser shows `WASM module is not built yet` | `apps/web/dist` was built without `apps/web/pkg`. Use the root `Dockerfile` (`--target web`) or run `bun run build:wasm` before `bun run build`. |
| Browser console reports CSP error blocking WebAssembly | Ensure `Content-Security-Policy` includes `'wasm-unsafe-eval'` in `script-src`. |
| Browser console reports CORS error | Ensure `CORS_ALLOWED_ORIGINS` matches the exact scheme + host (+ port if non-standard) of the client origin. |
