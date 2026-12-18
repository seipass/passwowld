# AGENTS.md — Passwowld 開発憲法 (AI Coding Rules)

このリポジトリは **Passwowld**（セルフホスト・ゼロ知識パスワードマネージャー）の Monorepo である。
すべての開発エージェント（Gemini 4 Neon 等）は、変更を行う前に必ず本ファイルおよび `SPEC/` 配下の仕様書を遵守すること。

## 1. アーキテクチャの不変原則

1. **Single Source of Truth（ロジックの集約）**
   - 暗号処理・鍵導出・Vaultデータ構造・TOTP・Passkey署名・他社インポーター・同期プロトコル型定義は、すべて `crates/`（Rust）に実装する。
   - Web / ブラウザ拡張機能（TypeScript）および Android（Kotlin）に暗号ロジックやパースロジックを重複実装してはならない。必ず `bindings-wasm` または `bindings-uniffi` 経由で Rust Core を呼び出すこと。
2. **データベース方針**
   - サーバーの永続化層は **PostgreSQL 専用**（`sqlx` + `postgres` feature のみ）。SQLite 互換レイヤーや抽象化 ORM は導入しない。PostgreSQL 固有機能（`UUID`, `TIMESTAMPTZ`, `BYTEA`, `BIGINT`, トランザクション分離、アドバイザリロック / `SELECT ... FOR UPDATE`）を最大限活用する。
3. **認証・暗号方針（1Password 方式 2SKD）**
   - 鍵導出は **Master Password + 128-bit Secret Key** による 2-Secret Key Derivation（2SKD）を必須とする。
   - サーバーは平文のパスワード・Secret Key・Vault データ・アイテムメタデータ（タイトル・URL等）を一切見ることができない完全ゼロ知識設計とする。
4. **スコープ外（意図的に実装しないもの）**
   - メールエイリアス機能（SimpleLogin / Addy.io 連携含む）は不要・対象外とする。

## 2. 絶対禁止事項（Security & Quality Guardrails）

- **暗号プリミティブの自前実装禁止**: 監査済みクレート（`chacha20poly1305`, `argon2`, `hkdf`, `sha2`, `opaque-ke`, `x25519-dalek`, `ed25519-dalek`, `rand_core` / `getrandom`）以外は使用禁止。
- **秘密情報のメモリ残留禁止**: 鍵・マスターパスワード・シード・復号済みシークレットを保持する構造体には必ず `zeroize::Zeroize` および `zeroize::ZeroizeOnDrop` を実装し、`Debug` 実装では中身を出力しない（`[REDACTED]` とする）。
- **パニック禁止**: 本番コード（`#[cfg(test)]` 以外）での `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()` の使用を禁止する。`thiserror` を用いた明示的なエラー型を返すこと。
- **拡張機能のセキュリティ境界**:
  - 復号処理・WASM 実行・鍵保持は必ず Background Service Worker（または Offscreen Document）に隔離する。
  - Content Script へマスター鍵・Account Key・Vault 全体を渡してはならない。現在ページのオリジンに厳密一致した 1 件（またはユーザーが選択した 1 件）の資格情報のみを渡すこと。
- **`core-crypto` の破壊的変更禁止**: `crates/core-crypto` のアルゴリズム・エンコーディング・AAD フォーマットを変更する場合、必ず先に `SPEC/CRYPTO_SPEC.md` を更新し、バージョン番号を上げ、既存のテストベクターとの後方互換性を維持すること。

## 3. 開発ワークフロー（Spec-Driven + 自己検証ループ）

1. **仕様ファースト**: 新機能・プロトコル変更・スキーマ変更時は、`SPEC/` の該当ドキュメントを更新してからコードを書く。
2. **テストファースト / 黄金テスト維持**:
   - `core-crypto` の変更には必ず決定論的テストベクター（固定入力→固定出力）と改ざん検知テストを含める。
   - ブラウザ拡張のフォーム検知ロジックを修正・追加する際は、対象フォームの匿名化 HTML を `apps/extension/tests/fixtures/` に追加して自動テスト化する。
3. **完了条件**: タスクを完了とする前に必ず `./scripts/verify-all.sh` を実行し、すべてのフォーマットチェック・Clippy（警告ゼロ）・テストが通ることを確認すること。

## 4. ディレクトリ構成

- `SPEC/`: 仕様書群（`CRYPTO_SPEC.md`, `SYNC_PROTOCOL.md`, `DATA_SCHEMA.md`, `ROADMAP.md`）
- `crates/core-crypto/`: 暗号・2SKD・鍵階層・OPAQUE・共有鍵交換（外部依存最小）
- `crates/core-vault/`: Vault / Item モデル・TOTP・Passkey (CBOR/COSE)・他社インポーター/エクスポーター
- `crates/core-sync/`: 独自プロトコル DTO・差分同期・競合解決ロジック
- `crates/bindings-wasm/`: Web / 拡張機能向け WASM バインディング（`wasm-bindgen`）
- `crates/bindings-uniffi/`: Android (Kotlin) 向け FFI バインディング（`uniffi`）
- `crates/server/`: セルフホストサーバー（`Axum` + `SQLx` + PostgreSQL 専用）
- `apps/web/`: Web Vault（React + TypeScript + Tailwind）
- `apps/extension/`: ブラウザ拡張機能（WXT + React + Playwright DOM フィクスチャテスト）
- `apps/android/`: Android ネイティブアプリ（Kotlin + Jetpack Compose + Autofill / Credential Manager）
- `scripts/verify-all.sh`: 全レイヤー検証スクリプト

## 5. 機械的ガードレール（CI & ローカル強制）

- **凍結ゴールデンベクター**: `crates/core-crypto/src/golden_tests.rs` の期待値定数を「テストを通すため」に書き換えてはならない。変更が必要な場合は必ず v2 として新バージョンを追加し、v1 互換復号を維持すること。
- **依存・暗号ポリシー (`deny.toml`)**: `aes-gcm`, `openssl-sys`, `rusqlite`, `rust-crypto` の混入および未知ソース・脆弱性クレートは `cargo-deny` で自動拒否される。
- **WASM 常時検証**: `passwowld-bindings-wasm` は `wasm32-unknown-unknown` ターゲットで Clippy 警告ゼロを維持する（`./scripts/verify-all.sh` に組込済み）。
- **PostgreSQL 17 統合検証**: `crates/server/tests/postgres_integration.rs` が GitHub Actions CI の PostgreSQL 17 サービス上でマイグレーション・制約・`/healthz` を毎 push 自動検証する。
- **Pre-push フック**: `./scripts/install-hooks.sh` により `git push` 前に `./scripts/verify-all.sh` が自動実行される。
