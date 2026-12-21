# AGENTS.md — Passwowld 開発憲法 (Agent-Agnostic Rules)

このリポジトリは **Passwowld**（セルフホスト・ゼロ知識パスワードマネージャー）の Monorepo である。
すべての人間開発者およびコーディングエージェント（Claude Code, Codex, Gemini, Cursor 等）は、変更前に本ファイルと該当 `SPEC/` 仕様書を必ず読み込み、遵守すること。

---

## 0. タスク開始・完了プロトコル

### 着手前
1. 変更対象に対応する仕様書を必ず読む（Spec-Driven）：
   - 暗号・鍵・認証・AAD → `SPEC/CRYPTO_SPEC.md`
   - API・DB・同期・SSE・エラー形式 → `SPEC/SYNC_PROTOCOL.md`
   - Vault / Item モデル・TOTP・Passkey・インポート/エクスポート → `SPEC/DATA_SCHEMA.md`
   - UI デザインシステム・ブランド・ロゴ・カラー → `SPEC/DESIGN_SYSTEM.md`
   - 優先度・フェーズ境界・完了条件 → `SPEC/ROADMAP.md`
   - アプリ固有境界 → `apps/web/README.md`, `apps/extension/README.md`, `apps/android/README.md`
2. 仕様変更を伴う実装は、**`SPEC/` 更新 → テスト追加 → 実装**の順で行う。コードと仕様書に 1 フィールドでもズレを残さないこと。

### 完了前（必須）
- 変更後は必ず `./scripts/verify-all.sh` を実行し、全項目グリーンを確認してから完了報告・コミットを行うこと。
- 仕様やディレクトリ構成、環境変数を変更した場合は、対応する `SPEC/*.md`, `README.md`, `.env.example` を同一コミット内で更新すること。

---

## 1. アーキテクチャの不変原則

1. **Single Source of Truth（中核 Rust 集約）**
   - 暗号処理・鍵導出・Vault/Item モデル・TOTP・Passkey 署名・パスワード生成・URL マッチング・他社インポート/エクスポート・同期プロトコル型と競合解決ロジックは、すべて `crates/`（Rust）に実装する。
   - Web / ブラウザ拡張機能（TypeScript）および Android（Kotlin）に暗号ロジック・パースロジック・同期状態機械を重複実装してはならない。必ず `bindings-wasm` または `bindings-uniffi` 経由で Rust Core を呼び出すこと。
2. **データベース方針（PostgreSQL 専用）**
   - サーバーの永続化層は **PostgreSQL 17+ 専用**（`sqlx` + `postgres` feature のみ）。SQLite 互換レイヤーや抽象化 ORM は導入しない。
   - PostgreSQL 固有機能（`UUID`, `TIMESTAMPTZ`, `BYTEA`, `BIGINT`, `SEQUENCE`, `CHECK` 制約, トランザクション分離）を直接活用する。
3. **認証・暗号方針（1Password 方式 2SKD + ゼロ知識）**
   - 鍵導出は **Master Password + 128-bit Secret Key (`PW1-...`)** による 2-Secret Key Derivation（2SKD）を必須とする。
   - サーバーは平文のパスワード・Secret Key・Vault 名・アイテムタイトル・URL・秘密鍵を一切見ることができない完全ゼロ知識設計とする。
4. **日時・型・依存ポリシー**
   - 日時型は **`time::OffsetDateTime`**（シリアライズは `time::serde::rfc3339` / UTC RFC 3339）を使用する。`chrono` は unmaintained (`RUSTSEC-2026-0543`) のため使用禁止（`deny.toml` で機械的に拒否）。
   - ID は時系列ソート可能な **UUIDv7**（`Uuid::now_v7()`）を原則とする。
5. **スコープ外（意図的に実装しないもの）**
   - メールエイリアス機能（Alias アイテム種別、SimpleLogin / Addy.io / Cloudflare Email Routing 連携含む）は対象外。実装・提案しないこと。

---

## 2. 絶対禁止事項（Security & Quality Guardrails）

- **暗号プリミティブの自前実装禁止**: 監査済みクレート（`chacha20poly1305`, `argon2`, `hkdf`, `sha2`, `opaque-ke`, `x25519-dalek`, `ed25519-dalek`, `rand_core` / `getrandom`）以外は使用禁止。`aes-gcm`, `rust-crypto`, `openssl-sys`, `rusqlite`, `chrono` は `deny.toml` で禁止済み。
- **秘密情報のメモリ残留禁止**: 鍵・マスターパスワード・シード・復号済みシークレットを保持する構造体には必ず `zeroize::Zeroize` および `zeroize::ZeroizeOnDrop` を実装し、`Debug` 実装では中身を出力しない（`[REDACTED]`）。
- **`unsafe`・パニック禁止**:
  - ワークスペース全体で `unsafe_code = "forbid"`（FFI マクロ生成が必要な `bindings-wasm` / `bindings-uniffi` のみ例外）。
  - 本番コード（`#[cfg(test)]` 以外）での `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()` を禁止（Clippy で `deny` 強制）。`thiserror` による明示的エラー型を返すこと。
- **拡張機能のセキュリティ境界**:
  - 復号処理・WASM 実行・鍵保持は必ず **Background Service Worker（または Offscreen Document）に隔離**する。
  - Content Script へマスター鍵・Account Key・Vault 全体を渡してはならない。現在ページのオリジンに厳密一致した 1 件（またはユーザーが明示選択した 1 件）の資格情報のみを渡すこと。
  - インラインオートフィル UI は **Closed Shadow DOM** 内に描画し、ページ側 CSS / JS からの干渉を防ぐ。
- **凍結ゴールデンベクターの改変禁止**:
  - `crates/core-crypto/src/golden_tests.rs` の期待値定数を「テストを通すため」に書き換えてはならない。
  - 暗号アルゴリズム・エンコーディング・AAD を変更する場合は、先に `SPEC/CRYPTO_SPEC.md` を更新し、新バージョン（v2）として追加して v1 互換復号を維持すること。

---

## 3. ディレクトリ構成とクレート責務

| パス | 責務 |
| :--- | :--- |
| `SPEC/` | 仕様書の正本（`CRYPTO_SPEC.md`, `SYNC_PROTOCOL.md`, `DATA_SCHEMA.md`, `ROADMAP.md`） |
| `crates/core-crypto/` | 暗号・Secret Key・2SKD・4 階層鍵ラップ・Canonical AAD・OPAQUE・鍵交換（外部依存最小） |
| `crates/core-vault/` | Vault/Item モデル・暗号化コーデック・TOTP・パスワード生成・PSL URL マッチャー・Passkey・他社インポート/エクスポート |
| `crates/core-sync/` | 独自同期プロトコル DTO・差分同期・楽観的ロック競合解決ロジック |
| `crates/bindings-wasm/` | Web / ブラウザ拡張機能向け WASM バインディング（`wasm-bindgen` + TypeScript 型生成） |
| `crates/bindings-uniffi/` | Android (Kotlin) 向け FFI バインディング（`uniffi`） |
| `crates/server/` | セルフホストサーバー（`Axum` + `SQLx` + PostgreSQL 17+ 専用）と `migrations/` |
| `apps/web/` | Web Vault（React + TypeScript + Tailwind + 暗号化 IndexedDB キャッシュ） |
| `apps/extension/` | ブラウザ拡張機能（WXT + React + MV3 + Playwright DOM フィクスチャテスト） |
| `apps/android/` | Android ネイティブアプリ（Kotlin + Jetpack Compose + Autofill / Credential Manager） |
| `scripts/` | `verify-all.sh`（全層検証）、`install-hooks.sh`（pre-push フック設定） |

---

## 4. 機械的ガードレール（ローカル & CI）

- **`./scripts/verify-all.sh`**: `cargo fmt --check` → `cargo clippy --workspace --all-targets -- -D warnings` → `cargo test --workspace`（凍結ゴールデンベクター + `proptest`）→ `wasm32-unknown-unknown` Clippy →（利用可能時）`cargo-deny` & PostgreSQL 統合テスト → 各 `apps/` 型チェック/テスト。
- **Git Pre-push フック**: `./scripts/install-hooks.sh` で有効化。push 前に `verify-all.sh` を自動実行。
- **GitHub Actions CI (`.github/workflows/ci.yml`)**: push / PR ごとに PostgreSQL 17 コンテナ上でのマイグレーション & 統合テスト、`wasm32-unknown-unknown` 検証、`cargo-deny` を自動強制。
