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
  echo "  -> checking apps/web (typecheck: tsc --noEmit)"
  (
    cd apps/web
    if command -v bun >/dev/null 2>&1; then
      if [ ! -d node_modules ]; then
        bun install --frozen-lockfile
      fi
      bun run typecheck
    elif command -v npm >/dev/null 2>&1; then
      # Fallback for environments without Bun (e.g. stock GitHub Actions
      # runners): npm installs the same devDependencies for tsc only.
      # Bun remains the package manager of record (bun.lock).
      echo "  -> bun not found; falling back to npm for typecheck only"
      if [ ! -d node_modules ]; then
        npm install --no-audit --no-fund --ignore-scripts
      fi
      npx tsc --noEmit
    else
      echo "ERROR: bun (preferred) or npm is required to typecheck apps/web" >&2
      exit 1
    fi
  )
else
  echo "  -> apps/web not initialized yet (skipping)"
fi

if [ -f "apps/extension/package.json" ]; then
  echo "  -> checking apps/extension (typecheck & security-boundary tests)"
  (
    cd apps/extension
    if command -v bun >/dev/null 2>&1; then
      if [ ! -d node_modules ]; then
        bun install --frozen-lockfile
      fi
      bun run typecheck
      bun run test
    else
      echo "ERROR: bun is required to verify apps/extension" >&2
      exit 1
    fi
  )
else
  echo "  -> apps/extension not initialized yet (skipping)"
fi

if [ -x "apps/android/gradlew" ] && command -v java >/dev/null 2>&1; then
  echo "  -> checking apps/android"
  (cd apps/android && ./gradlew testDebugUnitTest)
else
  echo "  -> apps/android skipped locally (UniFFI + Gradle unit tests enforced in CI)"
fi

echo "==> ALL CHECKS PASSED"
