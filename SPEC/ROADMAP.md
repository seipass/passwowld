# ROADMAP.md — 開発ロードマップ・1Password 級 UX・完了条件 (DoD)

メールエイリアスを除き、**Proton Pass レベルの全機能**と **1Password 級の操作感**を段階的な垂直スライスで達成する。
各チェック項目は、対応する自動テストが `./scripts/verify-all.sh` および CI で通過して初めて `[x]` とする。

---

## Phase 1A: 暗号コア & 最小 E2E 垂直スライス（完了）

最短で「登録 → Emergency Kit → ログイン → 暗号化保存 → 差分同期 → Web 表示」まで一気通貫させる。

- [x] Monorepo 骨格、`AGENTS.md` / `CLAUDE.md` / `GEMINI.md`、`SPEC/` 正本、`deny.toml`、`scripts/verify-all.sh`、GitHub Actions CI（PostgreSQL 17 + WASM + `cargo-deny`）
- [x] `core-crypto` 基盤（Secret Key `PW1-...`、2SKD、XChaCha20-Poly1305、Canonical `ItemAad`/`VaultAad`/`WrapAad`、鍵ラップ、凍結ゴールデンベクター v1、`proptest`）
- [x] `core-vault` スキーマ v1 モデル & 暗号化コーデック（`encrypt_vault_metadata` / `encrypt_item`）
- [x] `core-crypto`: OPAQUE PAKE クライアント/サーバー統合、X25519/Ed25519 鍵ペア生成＆`identity_keypair` ラップ、Emergency Kit ペイロード生成
- [x] `core-sync`: DTO 全定義 + クライアント同期状態機械（`GET /v1/sync` 差分反映・Tombstone・カーソル単調性、SSE `should_pull` 判定、楽観的ロック `409 Conflict` 退避ロジック。SSE 再接続自体は Web 側）
- [x] `server` (PostgreSQL 17+):
  - OPAQUE 登録/ログイン、JWT (15 分) + Refresh Token ローテーション & 再利用検知失効
  - `/v1/auth/*` レート制限
  - Vault / Item CRUD + `item_revisions` 自動退避 + `409 Conflict`
  - `GET /v1/sync`（`global_sync_seq` 差分取得）+ `GET /v1/events`（SSE、`X-Accel-Buffering: no`）
- [x] `bindings-wasm`: `wasm-bindgen` の状態保持型 `PasswowldClient`（JSON 境界、鍵は WASM 内のみ）で登録・ログイン・2SKD・Vault/Item 暗号化/復号・Emergency Kit を公開。TypeScript 型は手書き宣言（`apps/web/src/wasm/passwowld_wasm.d.ts`、tsify 不使用の設計判断）
- [x] `apps/web` MVP（React + TypeScript + Tailwind + 暗号化 IndexedDB オフラインキャッシュ）:
  - アカウント作成 & Emergency Kit（Secret Key + QR コード）出力
  - ログイン・ロック解除・Vault / Item 作成・編集・リアルタイム同期

### Phase 1A 完了条件 (DoD)
- PostgreSQL 17 上で「登録 → ログイン → Vault/Item 作成 → 別クライアント差分同期 → 競合発生 (`409`) → 再同期」の Rust 統合テストが CI で全通過すること。
- `apps/web` が WASM 経由で実サーバーと接続し、ゼロ知識（サーバー DB に平文が一切残らないこと）で E2E 動作すること。

---

## Phase 1B: 日常利用コア（セキュリティ・検索・移行基盤）

日常のパスワードマネージャーとして安心して移行・運用できる機能を揃える。

- [x] **アカウント防御・管理**:
  - アカウント 2FA（TOTP 設定・ログイン時検証・リカバリーコード）
  - マスターパスワード変更（`AccountKey` / `IdentityKeypair` 再ラップ + OPAQUE 再登録 + 他セッション失効）
  - デバイス/セッション一覧と遠隔ログアウト（`GET/DELETE /v1/sessions`）
  - 自動ロック（アイドルタイマー + クイック PIN ロック解除）
- [x] **`core-vault` 実用エンジン**:
  - TOTP (RFC 6238: SHA1/SHA256/SHA512) 生成 & `otpauth://` URI パーサー
  - パスワード／パスフレーズ生成器 & リアルタイムエントロピー算出
  - PSL 内蔵 URL マッチャー（`base_domain` / `host` / `starts_with` / `exact` / `regex` / `androidapp://`）
  - 高速あいまい検索（Fuzzy Search インデックス）
- [x] **ゴミ箱 & 変更履歴**:
  - ゴミ箱一覧・復元 (`POST .../restore`)・完全削除 (`?permanent=true`)
  - `item_revisions` の履歴閲覧・ロールバック復元 UI
- [x] **他社インポート & バックアップエクスポート**:
  - インポート: Passwowld `.pwld` / `.json`、ブラウザ標準 `.csv`、1Password `.1pux`、Bitwarden `.json`
  - エクスポート: Passwowld `.pwld`（暗号化バックアップ）/ `.json` / `.csv`

### Phase 1B 完了条件 (DoD)
- 各フォーマットのサンプルデータを用いたインポート/エクスポート往復テストが `core-vault` で全通過すること。
- マスターパスワード変更後に旧パスワードでログイン拒否され、新パスワード＋同一 Secret Key で既存 Vault が全件復号できる統合テストが通ること。

---

## Phase 2: 1Password 級 UX（ブラウザ拡張機能 & Android ネイティブ — 完了）

- [x] `bindings-uniffi`: Android (Kotlin) 向け FFI API 拡充 & Gradle ビルド統合
- [x] **`apps/extension` (WXT + React + Manifest V3, Chrome / Firefox)**:
  - **セキュリティ境界**: WASM・復号処理・鍵保持は Background / Offscreen に完全隔離。Content Script にはオリジン一致の 1 件のみ送信。
  - **オフラインキャッシュ**: 暗号化 IndexedDB キャッシュによる 0ms 起動・オフライン参照。
  - **インラインオートフィル**: 入力欄右端アイコン + Closed Shadow DOM ポップオーバー（`↑`/`↓`/`Enter` キーボード完結）。
  - **フォーム検知 & 保存/更新ポップアップ**: 2 段階ログイン・SPA・iframe・Shadow DOM 対応。Playwright + `apps/extension/tests/fixtures/` の匿名化 DOM テスト群で精度を継続検証。
  - **クイックパレット (`Cmd/Ctrl + K`)**: Fuzzy 検索・ワンキーコピー・TOTP 自動コピー・30 秒クリップボード自動クリア。
- [x] **`apps/android` (Kotlin + Jetpack Compose + UniFFI)**:
  - `BiometricPrompt` + Android Keystore 連携による生体認証ロック解除。
  - `AutofillService`（インライン候補表示・アプリパッケージ名 `androidapp://` & ブラウザ URL マッチング）。
  - ローカル暗号化キャッシュ + バックグラウンド差分同期。
- [x] **Proton Pass インポーター**: `.zip` / `.json` 対応（メールエイリアス項目はスキップし警告サマリを返す）。

### Phase 2 完了条件 (DoD)
- `apps/extension` の Playwright DOM フィクスチャテスト（標準ログイン・2 段階ログイン・Shadow DOM・iframe・誤爆防止）が CI で全通過すること。
- Content Script 側にマスター鍵や全 Vault データが渡らないことを検証するセキュリティ境界テストが通ること。
- `apps/android` の UniFFI バインディング生成および Gradle 単体テストが CI で通ること。

---

## Phase 3: 完成形（Proton Pass 到達点 & セルフホスト本番リリース — 完了）

- [x] **Passkey (WebAuthn / FIDO2)**:
  - `core-vault`: CBOR / COSE (`ES256` / `EdDSA`) 署名・検証エンジン。
  - `apps/extension`: `navigator.credentials.create` / `get` フック。
  - `apps/android`: Android 14+ `CredentialProviderService` (Credential Manager API) 実装。
- [x] **Vault 共有**: X25519 公開鍵暗号によるユーザー間 Vault 共有（権限: `owner` / `editor` / `viewer`、鍵ローテーション対応）。
- [x] **暗号化ファイル添付 (`attachments`)**: アイテムごとの暗号化ファイル保存（上限サイズ付き PostgreSQL `BYTEA` またはボリューム/S3 アダプタ）。
- [x] **セキュリティ監視 (Watchtower 相当)**:
  - Have I Been Pwned (HIBP) k-Anonymity API によるパスワード漏洩チェック。
  - 使い回し・弱いパスワード・2FA 未設定・期限切れカードの健全性レポート。
- [x] **KeePass `.kdbx` (v3/v4) インポート/エクスポート**。
- [x] **セルフホスト本番運用パッケージ**:
  - マルチアーキテクチャ Docker イメージ（`linux/amd64`, `linux/arm64`）。
  - リバースプロキシ設定例（Caddy / Nginx、HTTPS + SSE バッファリング無効化）と PostgreSQL バックアップ/リストア手順書。

### Phase 3 完了条件 (DoD)
- WebAuthn テストベクターでの Passkey 登録・認証署名テスト、X25519 共有 Vault の権限分離テスト、HIBP k-Anonymity モックテストが CI で全通過すること。
- 本番用 Docker Compose 構成でゼロから起動し、Web・拡張・Android の全クライアントから接続・同期できること。
