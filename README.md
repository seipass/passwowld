# Passwowld

セルフホスト型・ゼロ知識パスワードマネージャー（Rust Core + PostgreSQL 17+ + Web + ブラウザ拡張 + Android）。

## 設計の柱
- **中核 Rust (`crates/`)**: 暗号、Vault モデル、TOTP、Passkey、他社インポーター/エクスポーター、同期プロトコルを単一コードベースに集約。
- **1Password 方式のセキュリティモデル**: Master Password + 128-bit Secret Key (`PW1-...`) による 2SKD、4 階層鍵構造、`XChaCha20-Poly1305`、OPAQUE PAKE 認証。
- **セルフホスト（PostgreSQL 専用）**: Axum + SQLx による単一バイナリサーバー。
- **マルチプラットフォーム**: Web Vault / ブラウザ拡張機能（WASM 経由）/ Android ネイティブ（UniFFI 経由）。
- **スコープ外**: メールエイリアス機能は実装しない。

## ドキュメント（正本）
- [`AGENTS.md`](AGENTS.md) — 開発憲法・セキュリティ禁止事項・検証ルール（すべての人間・AI エージェント必読）
- [`SPEC/CRYPTO_SPEC.md`](SPEC/CRYPTO_SPEC.md) — 暗号設計・2SKD・鍵階層・Canonical AAD・OPAQUE・凍結テストベクター
- [`SPEC/SYNC_PROTOCOL.md`](SPEC/SYNC_PROTOCOL.md) — 独自 REST + SSE 同期 API・認証・楽観的ロック・エラー規約
- [`SPEC/DATA_SCHEMA.md`](SPEC/DATA_SCHEMA.md) — Vault / Item スキーマ・URL マッチング・他社互換インポート/エクスポート仕様
- [`SPEC/ROADMAP.md`](SPEC/ROADMAP.md) — Phase 1A〜3 ロードマップ・1Password 級 UX・各 Phase の完了条件 (DoD)

## 開発環境要件
- **Rust** (`stable` + `rustfmt` + `clippy` + `wasm32-unknown-unknown` ターゲット、`rust-toolchain.toml` で自動適用)
- **PostgreSQL 17+**（Docker Compose またはローカル PostgreSQL インスタンス）
- **Bun**（Web / 拡張機能開発用）

## クイックスタート

```bash
# 1. Pre-push 検証フックを有効化（初回のみ）
./scripts/install-hooks.sh

# 2. PostgreSQL を用意（Docker がある場合）
cp .env.example .env
docker compose up -d postgres

# 3. 全テスト・Clippy・WASM 検証（DATABASE_URL 設定時は PostgreSQL 統合テストも実行）
./scripts/verify-all.sh

# 4. サーバー起動（起動時に PostgreSQL マイグレーションを自動適用）
cargo run -p passwowld-server

# 5. Web Vault（要 wasm-pack: https://rustwasm.github.io/wasm-pack/）
cd apps/web
bun install
bun run build:wasm   # crates/bindings-wasm を ./pkg へ生成（gitignored）
bun run dev          # http://localhost:5173
```
