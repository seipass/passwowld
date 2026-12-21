#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Configuration (overridable via environment)
SERVER_BIND_ADDR="${SERVER_BIND_ADDR:-127.0.0.1:8080}"
SERVER_URL="${SERVER_URL:-http://${SERVER_BIND_ADDR}}"
WEB_HOST="${WEB_HOST:-127.0.0.1}"
WEB_PORT="${WEB_PORT:-4173}"
BASE_URL="${BASE_URL:-http://${WEB_HOST}:${WEB_PORT}}"

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL is required (e.g. postgres://passwowld:pass@127.0.0.1:5432/passwowld)" >&2
  exit 1
fi

if ! command -v psql >/dev/null 2>&1; then
  echo "ERROR: psql is required for PostgreSQL readiness and zero-knowledge assertions" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required for service readiness checks" >&2
  exit 1
fi

if ! command -v bun >/dev/null 2>&1; then
  echo "ERROR: bun is required to serve apps/web and run Playwright" >&2
  exit 1
fi

# Verify REAL WASM artifact exists (never run against the dev stub).
WASM_BIN="$ROOT_DIR/apps/web/pkg/passwowld_bindings_wasm_bg.wasm"
if [ ! -f "$WASM_BIN" ]; then
  echo "ERROR: Real WASM binary not found at $WASM_BIN" >&2
  exit 1
fi
WASM_SIZE="$(wc -c < "$WASM_BIN" | tr -d '[:space:]')"
if [ "$WASM_SIZE" -le 102400 ]; then
  echo "ERROR: WASM binary looks too small (${WASM_SIZE} bytes <= 102400): $WASM_BIN" >&2
  exit 1
fi
echo "==> Verified real WASM binary: ${WASM_BIN} (${WASM_SIZE} bytes)"

# Verify built Web Vault exists and bundles real WASM (not the dev stub).
if [ ! -f "$ROOT_DIR/apps/web/dist/index.html" ]; then
  echo "ERROR: apps/web/dist/index.html not found; build apps/web with real WASM first" >&2
  exit 1
fi
if find "$ROOT_DIR/apps/web/dist" -name '*passwowld-wasm-stub*' | grep -q .; then
  echo "ERROR: apps/web/dist contains the dev WASM stub; rebuild apps/web after building apps/web/pkg/" >&2
  exit 1
fi
if ! find "$ROOT_DIR/apps/web/dist" -name '*.wasm' -size +100k | grep -q .; then
  echo "ERROR: apps/web/dist does not contain a compiled .wasm bundle (>100 KiB)" >&2
  exit 1
fi

# Locate passwowld-server binary.
if [ -n "${SERVER_BIN:-}" ]; then
  if [ ! -x "$SERVER_BIN" ]; then
    echo "ERROR: SERVER_BIN is not executable: $SERVER_BIN" >&2
    exit 1
  fi
elif [ -x "$ROOT_DIR/target/debug/passwowld-server" ]; then
  SERVER_BIN="$ROOT_DIR/target/debug/passwowld-server"
elif [ -x "$ROOT_DIR/target/release/passwowld-server" ]; then
  SERVER_BIN="$ROOT_DIR/target/release/passwowld-server"
else
  echo "ERROR: passwowld-server binary not found (run: cargo build --locked -p passwowld-server)" >&2
  exit 1
fi
echo "==> Using server binary: $SERVER_BIN"

# Generate ephemeral server secrets if not provided by caller.
if [ -z "${JWT_SECRET:-}" ]; then
  JWT_SECRET="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
fi
if [ -z "${SERVER_KMS_KEY_B64:-}" ]; then
  SERVER_KMS_KEY_B64="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
fi

# Shared smoke test inputs (exported to Playwright and checked in PostgreSQL).
export SERVER_URL
export BASE_URL
export SMOKE_EMAIL="${SMOKE_EMAIL:-smoke-$(date +%s)-$$@example.com}"
export SMOKE_PASSWORD="${SMOKE_PASSWORD:-SmokeTest!Passwowld#2026}"
export SMOKE_ITEM_TITLE="${SMOKE_ITEM_TITLE:-GitHub Smoke Vault}"
export SMOKE_ITEM_USERNAME="${SMOKE_ITEM_USERNAME:-smoke_octocat}"
export SMOKE_ITEM_PASSWORD="${SMOKE_ITEM_PASSWORD:-TopSecretSmokePassword!99}"
export SMOKE_ITEM_URL="${SMOKE_ITEM_URL:-https://github.com/login}"
export SMOKE_ITEM_TOTP_SECRET="${SMOKE_ITEM_TOTP_SECRET:-JBSWY3DPEHPK3PXP}"

SERVER_LOG="$(mktemp "${TMPDIR:-/tmp}/passwowld-smoke-server.XXXXXX.log")"
WEB_LOG="$(mktemp "${TMPDIR:-/tmp}/passwowld-smoke-web.XXXXXX.log")"
SERVER_PID=""
WEB_PID=""
TEST_FAILED=0

cleanup() {
  local exit_code=$?
  set +e
  if [ -n "$WEB_PID" ] && kill -0 "$WEB_PID" 2>/dev/null; then
    kill "$WEB_PID" 2>/dev/null || true
    wait "$WEB_PID" 2>/dev/null || true
  fi
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ "$exit_code" -ne 0 ] || [ "$TEST_FAILED" -ne 0 ]; then
    echo "==> Server log ($SERVER_LOG):" >&2
    cat "$SERVER_LOG" >&2 || true
    echo "==> Web preview log ($WEB_LOG):" >&2
    cat "$WEB_LOG" >&2 || true
  fi
  rm -f "$SERVER_LOG" "$WEB_LOG"
}
trap cleanup EXIT INT TERM

echo "==> Waiting for PostgreSQL..."
pg_ready=0
for _ in $(seq 1 30); do
  if command -v pg_isready >/dev/null 2>&1; then
    if pg_isready -d "$DATABASE_URL" >/dev/null 2>&1; then
      pg_ready=1
      break
    fi
  elif psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -At -c "SELECT 1;" >/dev/null 2>&1; then
    pg_ready=1
    break
  fi
  sleep 1
done
if [ "$pg_ready" -ne 1 ]; then
  echo "ERROR: PostgreSQL is not reachable via DATABASE_URL" >&2
  exit 1
fi
echo "  -> PostgreSQL ready"

echo "==> Starting passwowld-server on ${SERVER_BIND_ADDR} (CORS: ${BASE_URL})..."
env \
  BIND_ADDR="$SERVER_BIND_ADDR" \
  DATABASE_URL="$DATABASE_URL" \
  REGISTRATION_ENABLED=true \
  CORS_ALLOWED_ORIGINS="$BASE_URL" \
  JWT_SECRET="$JWT_SECRET" \
  SERVER_KMS_KEY_B64="$SERVER_KMS_KEY_B64" \
  RUST_LOG="${RUST_LOG:-passwowld_server=info,tower_http=info}" \
  "$SERVER_BIN" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

server_ready=0
for _ in $(seq 1 60); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: passwowld-server exited prematurely" >&2
    TEST_FAILED=1
    exit 1
  fi
  if curl -sf "${SERVER_URL}/healthz" >/dev/null 2>&1; then
    server_ready=1
    break
  fi
  sleep 1
done
if [ "$server_ready" -ne 1 ]; then
  echo "ERROR: passwowld-server did not become healthy at ${SERVER_URL}/healthz" >&2
  TEST_FAILED=1
  exit 1
fi
echo "  -> passwowld-server healthy"

echo "==> Starting Web Vault preview server on ${BASE_URL}..."
(
  cd "$ROOT_DIR/apps/web"
  exec bun run preview -- --host "$WEB_HOST" --port "$WEB_PORT" --strictPort
) >"$WEB_LOG" 2>&1 &
WEB_PID=$!

web_ready=0
for _ in $(seq 1 30); do
  if ! kill -0 "$WEB_PID" 2>/dev/null; then
    echo "ERROR: Web Vault preview server exited prematurely" >&2
    TEST_FAILED=1
    exit 1
  fi
  if curl -sf "${BASE_URL}/" >/dev/null 2>&1; then
    web_ready=1
    break
  fi
  sleep 1
done
if [ "$web_ready" -ne 1 ]; then
  echo "ERROR: Web Vault preview server did not become ready at ${BASE_URL}/" >&2
  TEST_FAILED=1
  exit 1
fi
echo "  -> Web Vault preview ready"

echo "==> Running Playwright live full-stack smoke test..."
if ! (cd "$ROOT_DIR/apps/web" && bun run test:e2e); then
  TEST_FAILED=1
  exit 1
fi

echo "==> Running live PostgreSQL 17 zero-knowledge assertions..."
for tbl in accounts vaults items; do
  count="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -At -c "SELECT count(*) FROM ${tbl};")"
  if [ "$count" -lt 1 ]; then
    echo "ERROR: Expected >= 1 row in table '${tbl}', got ${count}" >&2
    TEST_FAILED=1
    exit 1
  fi
  echo "  -> ${tbl}: ${count} row(s)"
done

check_no_plaintext() {
  local table="$1"
  local column="$2"
  local needle="$3"
  local hits
  hits="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -At -v needle="$needle" <<SQL
SELECT count(*) FROM ${table} WHERE strpos(encode(${column}, 'escape'), :'needle') > 0;
SQL
)"
  if [ "$hits" -ne 0 ]; then
    echo "ERROR: ZERO-KNOWLEDGE VIOLATION: found plaintext secret in ${table}.${column} (${hits} row(s))" >&2
    TEST_FAILED=1
    exit 1
  fi
}

PLAINTEXT_SECRETS=(
  "$SMOKE_ITEM_TITLE"
  "$SMOKE_ITEM_USERNAME"
  "$SMOKE_ITEM_PASSWORD"
  "$SMOKE_ITEM_TOTP_SECRET"
)

for secret in "${PLAINTEXT_SECRETS[@]}"; do
  check_no_plaintext "vaults" "ciphertext" "$secret"
  check_no_plaintext "items" "ciphertext" "$secret"
done

# Also verify the master password never appears in auth/wrapped-key blobs.
check_no_plaintext "accounts" "opaque_password_file" "$SMOKE_PASSWORD"
check_no_plaintext "accounts" "wrapped_account_key" "$SMOKE_PASSWORD"

echo "  -> Confirmed ZERO plaintext in vaults.ciphertext, items.ciphertext, and account crypto blobs"
echo "==> LIVE FULL-STACK ZERO-KNOWLEDGE E2E SMOKE TEST PASSED"
