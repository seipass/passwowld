#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Rust format check (cargo fmt --all -- --check)"
cargo fmt --all -- --check

echo "==> [2/4] Rust clippy (zero warnings, panic/unwrap denied)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/4] Rust tests (cargo test --workspace)"
cargo test --workspace

echo "==> [4/4] Frontend / App checks"
if [ -f "apps/web/package.json" ]; then
  echo "  -> checking apps/web"
  (cd apps/web && bun run typecheck)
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
