# GEMINI.md

このリポジトリでの作業時は、まず `AGENTS.md` と `SPEC/` 配下の全仕様書を読み込み、ルールと仕様を厳守すること。

## クイックリファレンス
- 暗号・認証: 1Password 方式（Master Password + 128-bit Secret Key の 2SKD）、`XChaCha20-Poly1305`、`Argon2id`、`OPAQUE`、`SPEC/CRYPTO_SPEC.md` 参照
- DB: **PostgreSQL 専用**（`crates/server/migrations/`）
- スコープ外: メールエイリアス機能は実装しない
- 変更後の必須検証コマンド: `./scripts/verify-all.sh`
