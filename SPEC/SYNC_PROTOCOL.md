# SYNC_PROTOCOL.md — 独自同期・認証プロトコル仕様 (v1)

本仕様書は `crates/core-sync` および `crates/server`（PostgreSQL 17+ 専用）の通信規約の正本である。

---

## 1. 設計方針・共通規約

- **Transport**: HTTPS 上の JSON REST API (`/v1/...`) + 軽量プッシュ通知用の **SSE (Server-Sent Events)** (`/v1/events`)。
- **PostgreSQL 専業**: グローバル単調増加シーケンス `global_sync_seq` (`BIGINT`) と楽観的ロック `revision` を PostgreSQL トランザクションで厳密に保証する。
- **ゼロ知識境界**: Vault 名・アイテム本文・URL などはすべて AEAD 暗号化済み Base64 バイナリ（`ciphertext_b64`）としてやり取りする。
- **日時フォーマット**: すべて UTC RFC 3339 文字列（Rust `time::OffsetDateTime` + `time::serde::rfc3339`）。
- **統一エラーレスポンス (`ApiErrorResponse`)**:
  ```json
  { "code": "invalid_credentials", "message": "human-readable description" }
  ```

---

## 2. 認証・アカウント管理プロトコル (OPAQUE + Token Rotation + 2FA)

1. **アカウント登録**（`REGISTRATION_ENABLED=true` の場合のみ許可）
   - `POST /v1/auth/register/start` -> `email` と `OPAQUE RegistrationRequest` を送信。サーバーは 16 バイトの `account_salt`・推奨 `argon2` パラメータ・`RegistrationResponse` を返却。
   - `POST /v1/auth/register/finish` -> `RegistrationUpload` + `MK` でラップされた `AccountKey` + 公開鍵群（X25519 / Ed25519）+ `AK` でラップされた `wrapped_identity_priv` + 初期 Personal Vault（暗号化済み）を 1 トランザクションで登録。
2. **ログイン (2 ラウンド OPAQUE + 任意 2FA)**
   - `POST /v1/auth/login/start` -> `email` と `CredentialRequest` を送信。サーバーは `account_salt`・`argon2` パラメータ・`CredentialResponse` を返却（未登録メールに対してもタイミング・応答構造を揃えてユーザー列挙を防ぐ）。
   - `POST /v1/auth/login/finish` -> `CredentialFinalization` + `device_name`（+ 2FA 有効時は TOTP コード `totp_code`）を検証し、以下を発行：
     - **Access Token**: 短命 JWT（15 分、`Authorization: Bearer <token>`）
     - **Refresh Token**: Opaque 256-bit 乱数（30 日、サーバーは SHA-256 ハッシュのみ `sessions.refresh_token_hash` に保存）
     - 復号に必要なアカウント鍵バンドル（`wrapped_account_key`, `wrapped_identity_priv`, `account_key_version`）
3. **トークン更新・セッション管理**
   - `POST /v1/auth/refresh` -> Refresh Token をワンタイムローテーション。使用済みトークンの再利用を検知した場合、同一 `token_family_id` の全セッションを即座に失効（`revoked_at = NOW()`）する。
   - `POST /v1/auth/logout` -> 現在セッションを失効。
   - `GET /v1/sessions` / `DELETE /v1/sessions/{session_id}` -> ログイン中デバイス一覧の取得と遠隔失効。
4. **アカウント 2FA & マスターパスワード変更（Phase 1B）**
   - `POST /v1/account/2fa/totp/setup` / `POST /v1/account/2fa/totp/verify` / `DELETE /v1/account/2fa/totp`
   - `POST /v1/account/master-password` -> 新 `OPAQUE RegistrationUpload` + 新 `MK` で再ラップした `wrapped_account_key` をアトミック更新し、他セッションを失効。

---

## 3. グローバル単調増加 `global_sync_seq` による差分同期

### 仕組み（共有 Vault でもデッドロックしない設計）
- PostgreSQL の `CREATE SEQUENCE global_sync_seq AS BIGINT` を使用する。
- `vaults`, `vault_members`, `items` の作成・更新・削除・共有変更のたびに、`sync_seq = nextval('global_sync_seq')` を割り当てる。
- アカウント単位の行ロックが不要なため、共有 Vault を複数ユーザーが同時に編集してもデッドロックが起きない。

### エンドポイント
- `GET /v1/sync?since={sync_seq}&limit={500}`
  - 呼び出しユーザーが `vault_members` としてアクセス権を持つ Vault およびその配下 Item のうち、`sync_seq > since` のレコードを `sync_seq ASC` で最大 `limit` 件返却する。
  - レスポンス型（`SyncPullResponse`）:
    ```json
    {
      "server_sync_seq": 142,
      "has_more": false,
      "vaults": [ /* EncryptedVaultEnvelope[] */ ],
      "items": [ /* EncryptedItemEnvelope[] (削除済みは deleted_at != null の Tombstone) */ ]
    }
    ```
  - クライアントは `has_more == true` の間、`since = server_sync_seq` で連続取得する。
- `GET /v1/events` (SSE)
  - 認証済みクライアントが接続を維持。
  - サーバーは暗号文を流さず、通知イベント（`SseSyncAvailableEvent`）のみ送信する:
    ```text
    event: sync_available
    data: {"sync_seq":143}
    ```
  - クライアントはローカル `last_sync_seq < 143` であれば `GET /v1/sync?since={last_sync_seq}` を実行する。
  - サーバーは `X-Accel-Buffering: no` および `Cache-Control: no-cache` ヘッダを必ず付与する（リバースプロキシでの SSE バッファリング防止）。

---

## 4. Vault / Item CRUD と楽観的ロック（オフライン競合解決）

- `POST /v1/vaults` / `PUT /v1/vaults/{vault_id}` / `DELETE /v1/vaults/{vault_id}`
- `POST /v1/vaults/{vault_id}/items` — 新規作成（`revision = 1`, `expected_revision = 0`）。
- `PUT /v1/vaults/{vault_id}/items/{item_id}` — 更新（`ItemUpsertRequest`、ボディに `expected_revision` を必須指定）。
  - DB 上の `revision == expected_revision` の場合:
    - 現行暗号文を `item_revisions` テーブルに履歴として退避。
    - `revision = expected_revision + 1`、`sync_seq = nextval('global_sync_seq')` で保存。
  - `revision != expected_revision` の場合:
    - **`409 Conflict`** とともに `ConflictResponse`（`code: "revision_conflict"`, `current_item`）を返却。
    - クライアントはローカル未同期版を復号後にマージするか、ローカル版を Conflict Copy として退避しユーザーに通知する。
- `GET /v1/vaults/{vault_id}/items/{item_id}/revisions` — 過去履歴一覧の取得（暗号化済み）。
- `DELETE /v1/vaults/{vault_id}/items/{item_id}` — デフォルトはソフトデリート（`deleted_at = NOW()` + Tombstone 同期）。`?permanent=true` でゴミ箱から完全削除。
- `POST /v1/vaults/{vault_id}/items/{item_id}/restore` — ゴミ箱からの復元（`deleted_at = NULL`, `revision += 1`）。

---

## 5. セルフホスト防御 & 運用エンドポイント

- **Rate Limiting**: `/v1/auth/*` に IP + アカウント単位のレート制限を適用（ブルートフォース対策）。
- `GET /healthz` — PostgreSQL 疎通確認（`SELECT 1`）を含むヘルスチェック（`200 OK` / `503 Service Unavailable`）。
- `GET /v1/status` — `ServerStatusResponse`（サービス名、バージョン、プロトコルバージョン `1`、`database_backend: "postgresql"`、`registration_enabled`）。
