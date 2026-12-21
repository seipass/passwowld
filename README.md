# Passwowld

セルフホスト型・完全ゼロ知識パスワードマネージャー（Rust Core + PostgreSQL 17+ + Web + ブラウザ拡張 + Android）。

## 設計の柱

- **Single Source of Truth (`crates/`)**: 暗号、鍵導出、Vault/Item モデル、TOTP、パスワード生成、URL マッチング、Passkey、他社インポーター/エクスポーター、同期プロトコルを Rust に集約。
- **1Password 方式のセキュリティモデル**: Master Password + 128-bit Secret Key (`PW1-...`) による 2SKD、4 階層鍵構造、`XChaCha20-Poly1305`、OPAQUE PAKE 認証、X25519 Vault 共有。
- **セルフホスト（PostgreSQL 17+ 専用）**: Axum + SQLx による単一バイナリサーバーと、マルチアーキテクチャ Docker 構成（`linux/amd64` / `linux/arm64`）。
- **マルチプラットフォーム**: Web Vault / ブラウザ拡張機能（WASM 経由）/ Android ネイティブ（UniFFI 経由）。
- **スコープ外**: メールエイリアス機能は実装しない。

## アーキテクチャ概要（Phase 1〜3）

| 層 | パス | 概要 |
| :--- | :--- | :--- |
| **Core Crypto** | [`crates/core-crypto/`](crates/core-crypto/) | Secret Key (`PW1-...`), 2SKD (Argon2id + HKDF), XChaCha20-Poly1305, Canonical AAD, OPAQUE PAKE, X25519/Ed25519 鍵交換・Vault 共有, 添付ファイル AEAD |
| **Core Vault** | [`crates/core-vault/`](crates/core-vault/) | Vault/Item モデル, RFC 6238 TOTP, パスワード/パスフレーズ生成, PSL URL マッチャー, あいまい検索, 他社インポート/エクスポート |
| **Core Sync** | [`crates/core-sync/`](crates/core-sync/) | REST + SSE 同期 DTO, `global_sync_seq` 差分反映, 楽観的ロック競合解決 |
| **Bindings** | [`crates/bindings-wasm/`](crates/bindings-wasm/) / [`crates/bindings-uniffi/`](crates/bindings-uniffi/) | Web・拡張向け WASM バインディング / Android 向け UniFFI (Kotlin) バインディング |
| **Server** | [`crates/server/`](crates/server/) | Axum + SQLx + PostgreSQL 17+ 専用 API & SSE サーバー（自動マイグレーション、レート制限、2FA、セッション管理） |
| **Web Vault** | [`apps/web/`](apps/web/README.md) | React + TypeScript + Tailwind + 暗号化 IndexedDB オフラインキャッシュ + Emergency Kit (QR) |
| **Browser Extension** | [`apps/extension/`](apps/extension/README.md) | WXT + React + MV3（Chrome / Firefox）。Background 隔離、Closed Shadow DOM インラインオートフィル、`Cmd/Ctrl + K` パレット |
| **Android App** | [`apps/android/`](apps/android/README.md) | Kotlin + Jetpack Compose + `BiometricPrompt` / Keystore + `AutofillService` + 暗号化オフラインキャッシュ |
| **Self-Hosting** | [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md) | マルチアーキテクチャ `Dockerfile`, `docker-compose.prod.yml`, Caddy / Nginx 設定, PostgreSQL 17 バックアップ/リストア手順書 |

## ドキュメント（正本）

- [`AGENTS.md`](AGENTS.md) — 開発憲法・セキュリティ禁止事項・検証ルール（すべての人間・AI エージェント必読）
- [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md) — **本番セルフホスト運用ガイド**（秘密鍵生成・Docker Compose・Caddy/Nginx・SSE 設定・PostgreSQL 17 バックアップ/リストア）
- [`SPEC/CRYPTO_SPEC.md`](SPEC/CRYPTO_SPEC.md) — 暗号設計・2SKD・鍵階層・Canonical AAD・OPAQUE・凍結テストベクター
- [`SPEC/SYNC_PROTOCOL.md`](SPEC/SYNC_PROTOCOL.md) — 独自 REST + SSE 同期 API・認証・楽観的ロック・エラー規約
- [`SPEC/DATA_SCHEMA.md`](SPEC/DATA_SCHEMA.md) — Vault / Item スキーマ・URL マッチング・他社互換インポート/エクスポート仕様
- [`SPEC/ROADMAP.md`](SPEC/ROADMAP.md) — Phase 1A〜3 ロードマップ・完了条件 (DoD)
- [`apps/web/README.md`](apps/web/README.md) / [`apps/extension/README.md`](apps/extension/README.md) / [`apps/android/README.md`](apps/android/README.md) — 各クライアントの設計境界とコマンド

## 本番セルフホスト（クイックスタート）

詳細は [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md) を参照してください。

```bash
# 1. .env.prod を作成し、秘密鍵（JWT_SECRET / SERVER_KMS_KEY_B64 / OPAQUE_SERVER_SETUP_B64）を設定
cp .env.example .env.prod

# 2. PostgreSQL 17 + passwowld-server + Caddy 2 (自動 HTTPS + Web Vault + SSE) を起動
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build

# 3. 稼働確認
curl -fsS https://vault.example.com/healthz
```

## ローカル開発クイックスタート

### 要件
- **Rust** (`stable` + `rustfmt` + `clippy` + `wasm32-unknown-unknown` ターゲット、`rust-toolchain.toml` で自動適用)
- **PostgreSQL 17+**（Docker Compose またはローカル PostgreSQL インスタンス）
- **Bun**（Web / 拡張機能開発用）

```bash
# 1. Pre-push 検証フックを有効化（初回のみ）
./scripts/install-hooks.sh

# 2. 開発用 PostgreSQL を起動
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
