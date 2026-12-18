# Passwowld

セルフホスト型・ゼロ知識パスワードマネージャー（Rust Core + PostgreSQL + Web + ブラウザ拡張 + Android）。

## 設計の柱
- **中核 Rust (`crates/`)**: 暗号、Vault モデル、TOTP、Passkey、他社インポーター、同期プロトコルを単一コードベースに集約。
- **1Password 方式のセキュリティモデル**: Master Password + 128-bit Secret Key による 2SKD、4 階層鍵構造、`XChaCha20-Poly1305`、OPAQUE PAKE 認証。
- **セルフホスト（PostgreSQL 専用）**: Axum + SQLx による単一バイナリサーバー + Docker Compose。
- **マルチプラットフォーム**: Web Vault / ブラウザ拡張機能（WASM 経由）/ Android ネイティブ（UniFFI 経由）。

## 仕様書 (`SPEC/`)
- [`SPEC/CRYPTO_SPEC.md`](SPEC/CRYPTO_SPEC.md) — 暗号設計・2SKD・鍵階層・OPAQUE・テストベクター
- [`SPEC/SYNC_PROTOCOL.md`](SPEC/SYNC_PROTOCOL.md) — 独自同期 API・SSE 通知・楽観的ロック
- [`SPEC/DATA_SCHEMA.md`](SPEC/DATA_SCHEMA.md) — アイテムスキーマ・他社互換インポート/エクスポート仕様
- [`SPEC/ROADMAP.md`](SPEC/ROADMAP.md) — 開発フェーズと 1Password 級 UX 設計

## クイックスタート

```bash
# 1. PostgreSQL 起動
cp .env.example .env
docker compose up -d postgres

# 2. 全テスト・Lint 検証
./scripts/verify-all.sh

# 3. サーバー起動
cargo run -p passwowld-server
```
