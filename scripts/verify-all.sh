#!/usr/bin/env bash
set -euo pipefail

# Prefer rustup-managed toolchain (ensures wasm32-unknown-unknown target matches rust-toolchain.toml)
if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/6] Rust format check (cargo fmt --all -- --check)"
cargo fmt --all -- --check

echo "==> [2/6] Rust clippy (zero warnings, panic/unwrap denied)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/6] Rust tests (including frozen crypto golden vectors & proptest)"
cargo test --workspace

echo "==> [4/6] WASM target check & clippy (wasm32-unknown-unknown)"
cargo clippy -p passwowld-bindings-wasm --target wasm32-unknown-unknown -- -D warnings

echo "==> [5/6] Optional security & PostgreSQL integration checks"
if command -v cargo-deny >/dev/null 2>&1; then
  echo "  -> running cargo deny check"
  cargo deny check
else
  echo "  -> cargo-deny not installed locally (enforced in GitHub Actions CI)"
fi

if [ -n "${DATABASE_URL:-}" ]; then
  echo "  -> DATABASE_URL detected: running PostgreSQL integration tests"
  cargo test -p passwowld-server --test postgres_integration -- --ignored
else
  echo "  -> DATABASE_URL not set locally (PostgreSQL 17 integration enforced in CI)"
fi

echo "==> [6/6] Frontend / App checks"
if [ -f "apps/web/package.json" ]; then
  echo "  -> checking apps/web (bun run typecheck)"
  if ! command -v bun >/dev/null 2>&1; then
    echo "ERROR: bun is required to typecheck apps/web (install: https://bun.sh)" >&2
    exit 1
  fi
  (
    cd apps/web
    if [ ! -d node_modules ]; then
      bun install --frozen-lockfile
    fi
    bun run typecheck
  )
else
  echo "  -> apps/web not initialized yet (skipping)"
fi

if [ -f "apps/extension/package.json" ]; then
  echo "  -> checking apps/extension"
  (cd apps/extension && bun run typecheck)
else
  echo "  -> apps/extension not initialized yet (skipping)"
fi

if [ -x "apps/android/gradlew" ]; then
  echo "  -> checking apps/android"
  (cd apps/android && ./gradlew testDebugUnitTest)
else
  echo "  -> apps/android not initialized yet (skipping)"
fi

echo "==> ALL CHECKS PASSED"
