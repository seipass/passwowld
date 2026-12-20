# SYNC_PROTOCOL.md — 独自同期・認証プロトコル仕様 (v1)

本仕様書は `crates/core-sync` および `crates/server`（PostgreSQL 17+ 専用）の通信規約の正本である。
DTO の正本は `crates/core-sync`（`dto.rs` / `state.rs`）であり、本書のフィールド名・エラーコードはコードと 100% 一致させる。

---

## 1. 設計方針・共通規約

- **Transport**: HTTPS 上の JSON REST API (`/v1/...`) + 軽量プッシュ通知用の **SSE (Server-Sent Events)** (`/v1/events`)。
- **PostgreSQL 専業**: グローバル単調増加シーケンス `global_sync_seq` (`BIGINT`) と楽観的ロック `revision` を PostgreSQL トランザクションで厳密に保証する。
- **ゼロ知識境界**: Vault 名・アイテム本文・URL などはすべて AEAD 暗号化済み Base64 バイナリ（`ciphertext_b64`）としてやり取りする。平文・Master Password・Secret Key はサーバーへ送信しない。
- **日時フォーマット**: すべて UTC RFC 3339 文字列（Rust `time::OffsetDateTime` + `time::serde::rfc3339`）。
- **ID**: UUIDv7 文字列。Vault / Item の ID は AAD に束縛されるため**クライアントが生成**する。`account_id` は登録 `prepare` でサーバーが発行する（鍵ラップ AAD の `entity_id` に使うため、ラップ前にクライアントへ通知する）。
- **Base64**: 標準 Base64（パディングあり）。不正な Base64・上限超過（暗号文フィールド 1 MiB）は `400 invalid_request`。
- **統一エラーレスポンス (`ApiErrorResponse`)**:
  ```json
  { "code": "invalid_credentials", "message": "human-readable description" }
  ```

### エラーコード一覧（`core-sync::error_codes`）

| code | HTTP | 意味 |
| :--- | :--- | :--- |
| `invalid_request` | 400 | JSON / Base64 / フィールド検証エラー |
| `unauthorized` | 401 | Access Token 欠落・不正・期限切れ・セッション失効 |
| `invalid_credentials` | 401 | OPAQUE ログイン失敗（未登録メール含む。区別しない） |
| `invalid_refresh_token` | 401 | Refresh Token 不正・期限切れ・失効済み |
| `refresh_token_reuse_detected` | 401 | ローテーション済み Refresh Token の再利用検知（同一 `token_family_id` 全失効） |
| `registration_disabled` | 403 | `REGISTRATION_ENABLED=false` |
| `forbidden` | 403 | Vault メンバーだが権限不足（viewer の書込、owner 以外の Vault 削除等） |
| `not_found` | 404 | 対象が存在しない、またはメンバーでない（存在を漏らさないため同一応答） |
| `email_already_registered` | 409 | 登録済みメールでの登録 `prepare` |
| `already_exists` | 409 | 同一 ID の Vault / Item 作成 |
| `revision_conflict` | 409 | 楽観的ロック不一致（`ConflictResponse` / `VaultConflictResponse` を返す） |
| `rate_limited` | 429 | `/v1/auth/*` レート制限超過 |
| `database_unavailable` | 503 | DB 未構成 |
| `internal_error` | 500 | サーバー内部エラー（詳細は漏らさない） |

---

## 2. 認証・アカウント管理プロトコル (OPAQUE + Token Rotation)

### 2.1 なぜ `prepare` が必要か（Phase 1A 設計判断）

2SKD は `account_salt` と Argon2 パラメータがなければ `OpaquePasswordKey` を導出できず、
OPAQUE の `RegistrationRequest` / `CredentialRequest` はその鍵から生成される。
したがって salt / パラメータの取得は OPAQUE 開始**前**に必要であり、登録・ログインとも
`prepare` → `start` → `finish` の 3 段とする。

### 2.2 アカウント登録（`REGISTRATION_ENABLED=true` の場合のみ許可）

1. `POST /v1/auth/register/prepare` — `{ "email": "..." }`
   → `RegisterPrepareResponse { registration_id, account_id, account_salt_b64, argon2: { memory_kib, iterations, parallelism } }`
   - サーバーは 16 バイト `account_salt` を生成し、`registration_id` に紐付けてメモリ上に保持する（TTL 10 分・1 回限り）。
   - 登録済みメールは `409 email_already_registered`。無効化時は `403 registration_disabled`。
2. クライアントは Emergency Kit を生成・表示し、2SKD で `MasterKey` / `OpaquePasswordKey` を導出、
   `AccountKey` と Identity Keypair（X25519 / Ed25519）を生成する。
3. `POST /v1/auth/register/start` — `RegisterStartRequest { registration_id, registration_request_b64 }`
   → `RegisterStartResponse { registration_response_b64 }`
4. `POST /v1/auth/register/finish` — `RegisterFinishRequest { registration_id, registration_upload_b64, wrapped_account_key_b64, account_key_version, identity_x25519_pub_b64, identity_ed25519_pub_b64, wrapped_identity_priv_b64, initial_vault: { id, key_version, wrapped_vault_key_b64, ciphertext_b64 } }`
   → `201 RegisterFinishResponse { account_id, vault_id }`
   - アカウント・初期 Personal Vault・`vault_members`（owner）を 1 トランザクションで登録する。
   - `wrapped_account_key` は `MasterKey` でラップ（`WrapAad purpose="account_key"`, `entity_id=account_id`）、
     `wrapped_identity_priv` は `AccountKey` でラップ（`purpose="identity_keypair"`）、
     `wrapped_vault_key` は `AccountKey` でラップ（`purpose="vault_key"`, `entity_id=vault_id`）。

### 2.3 ログイン（ユーザー列挙防止）

1. `POST /v1/auth/login/prepare` — `{ "email": "..." }` → `LoginPrepareResponse { account_salt_b64, argon2 }`
   - **未登録メールでも同一形状で応答する**: salt は `HMAC-SHA256(JWT_SECRET, "passwowld:v1:fake-account-salt" || email_norm)[..16]` の決定的フェイク、Argon2 パラメータはサーバーデフォルト。
2. `POST /v1/auth/login/start` — `LoginStartRequest { email, credential_request_b64 }`
   → `LoginStartResponse { login_id, credential_response_b64 }`
   - 未登録メールでは OPAQUE サーバーを password file なし（`None`）で開始し、応答構造・タイミングを揃える。
   - サーバー側 OPAQUE 状態は `login_id` に紐付けてメモリ保持（TTL 5 分・1 回限り）。
3. `POST /v1/auth/login/finish` — `LoginFinishRequest { login_id, credential_finalization_b64, device_name }`
   → `LoginFinishResponse { account_id, access_token, refresh_token, access_token_expires_at, refresh_token_expires_at, wrapped_account_key_b64, account_key_version, wrapped_identity_priv_b64, identity_x25519_pub_b64, identity_ed25519_pub_b64 }`
   - 失敗（未登録・パスワード誤り・状態期限切れ）はすべて `401 invalid_credentials`。
   - クライアントは `MasterKey` で `wrapped_account_key` をアンラップしてアンロックする。

### 2.4 トークン

- **Access Token**: HS256 JWT（15 分）。クレーム `sub`=account_id, `sid`=session_id, `iat`, `exp`。
  署名鍵は `JWT_SECRET`。検証時は署名・期限に加え、`sessions` 行が失効・期限切れでないことも確認する
  （ログアウト即時反映のため。セルフホスト規模では DB 参照 1 回は許容する設計判断）。
  `Authorization: Bearer <token>` で送る。
- **Refresh Token**: 256-bit 乱数の Base64URL 文字列（30 日）。サーバーは SHA-256 ハッシュのみ
  `sessions.refresh_token_hash` に保存する。
- `POST /v1/auth/refresh` — `RefreshRequest { refresh_token }`
  → `RefreshResponse { access_token, refresh_token, access_token_expires_at, refresh_token_expires_at }`
  - ワンタイムローテーション: 旧セッションに `rotated_at` / `revoked_at` を付け、同一 `token_family_id` で新規セッションを発行する。
  - ローテーション済みトークンの再提示は再利用とみなし、同一 `token_family_id` の全セッションを失効して
    `401 refresh_token_reuse_detected` を返す。
- `POST /v1/auth/logout`（Bearer 必須）— `LogoutRequest { refresh_token?: string }` → `204 No Content`。現在セッション（と提示された Refresh Token のセッション）を失効する。

### 2.5 レート制限

`/v1/auth/*` に固定ウィンドウ（60 秒）レート制限を適用する。キー: 送信元 IP と正規化メール
（メールを含むリクエスト）。上限は `AUTH_RATE_LIMIT_PER_MINUTE`（デフォルト 60）。超過は `429 rate_limited`。

### 2.6 Phase 1B 以降

- アカウント 2FA（TOTP）・マスターパスワード変更・セッション一覧（`GET/DELETE /v1/sessions`）は Phase 1B。
  Phase 1A のログインに `totp_code` は含まない。

---

## 3. グローバル単調増加 `global_sync_seq` による差分同期

### 仕組み
- PostgreSQL の `CREATE SEQUENCE global_sync_seq AS BIGINT` を使用する。
- `vaults`, `vault_members`, `items` の作成・更新・削除のたびに、`sync_seq = nextval('global_sync_seq')` を割り当てる。
- アカウント単位の行ロックが不要なため、共有 Vault を複数ユーザーが同時に編集してもデッドロックが起きない。

### `GET /v1/sync?since={sync_seq}&limit={500}`（Bearer 必須）
- 呼び出しユーザーが `vault_members` としてアクセス権を持つ Vault およびその配下 Item のうち、
  `sync_seq > since` のレコードを `sync_seq ASC` で最大 `limit` 件返す（`limit` デフォルト 500、1〜1000 にクランプ）。
- Vault エンベロープの `sync_seq` は `GREATEST(vaults.sync_seq, vault_members.sync_seq)`、
  `wrapped_vault_key_b64` は当該ユーザーの `vault_members` 行のもの。
- レスポンス `SyncPullResponse { server_sync_seq, has_more, vaults: EncryptedVaultEnvelope[], items: EncryptedItemEnvelope[] }`。
  削除済みは `deleted_at != null` の Tombstone として含める。
- `server_sync_seq` は**返却した最後のレコードの `sync_seq`**（返却なしなら `since`）。
  未コミット他トランザクションの seq を飛ばしてカーソルを進めないための設計判断。
  クライアントは `has_more == true` の間、`since = server_sync_seq` で連続取得する。
- クライアント状態機械（`core-sync::SyncState`）: Tombstone でローカル複製を削除し、
  既存より古い（`sync_seq <=` 保持中）エンベロープは無視し、カーソルは単調増加のみ。

### `GET /v1/events`（SSE、Bearer 必須）
- サーバーは暗号文を流さず、通知イベントのみ送信する:
  ```text
  event: sync_available
  data: {"sync_seq":143}
  ```
- 接続直後に当該アカウントに見える最大 `sync_seq` で 1 件送り、以降は変更のたびに送る。15 秒 keepalive。
- **メタデータ分離**: 通知は変更された Vault の `vault_members` に属するアカウントにのみ送る
  （Vault 作成時は作成者のみ）。他アカウントのストリームには変更の発生自体を知らせない。
- `X-Accel-Buffering: no` および `Cache-Control: no-cache` ヘッダを必ず付与する。
- クライアントは `EventSource` がヘッダを付けられないため、fetch ストリーミングで購読する。
  ローカル `last_sync_seq < sync_seq` であれば `GET /v1/sync` を実行する。

---

## 4. Vault / Item CRUD と楽観的ロック

### revision と AAD の規則（重要）
- 作成: `revision = 1`。暗号文の AAD（`VaultAad` / `ItemAad`）には `revision = 1` を束縛する。
- 更新: `expected_revision = r` のとき新 `revision = r + 1`。クライアントは AAD `revision = r + 1` で暗号化する。
- 削除: ソフトデリート（`deleted_at` 設定 + `sync_seq` 更新）のみで **`revision` は変えない**
  （暗号文が不変のため AAD 束縛を壊さない）。Tombstone として同期される。

### Vault
- `POST /v1/vaults` — `VaultCreateRequest { id, key_version, wrapped_vault_key_b64, ciphertext_b64, expected_revision: 0 }`
  → `201 EncryptedVaultEnvelope`。`vault_members` に owner 行を作成する。同一 ID は `409 already_exists`。
- `PUT /v1/vaults/{vault_id}` — `VaultUpdateRequest { key_version, wrapped_vault_key_b64, ciphertext_b64, expected_revision }`
  → `200 EncryptedVaultEnvelope`。editor / owner のみ。`wrapped_vault_key_b64` は自分のメンバー行を更新する。
  不一致は `409 VaultConflictResponse { code: "revision_conflict", message, current_vault }`。
- `DELETE /v1/vaults/{vault_id}` → `200 EncryptedVaultEnvelope`（Tombstone）。owner のみ。

### Item
- `POST /v1/vaults/{vault_id}/items` — `ItemUpsertRequest { id, key_version, wrapped_item_key_b64, ciphertext_b64, expected_revision: 0 }`
  → `201 EncryptedItemEnvelope`。editor / owner のみ。同一 ID は `409 already_exists`。
- `PUT /v1/vaults/{vault_id}/items/{item_id}` — `ItemUpsertRequest`（`id` はパスと一致必須）
  - DB 上の `revision == expected_revision` の場合: 現行暗号文を `item_revisions` に退避し、
    `revision = expected_revision + 1`、`sync_seq = nextval('global_sync_seq')` で保存 → `200 EncryptedItemEnvelope`。
  - 不一致の場合: **`409 Conflict`** + `ConflictResponse { code: "revision_conflict", message, current_item }`。
    クライアントはローカル未同期版を `SyncState::stash_conflict` で Conflict Copy として退避し、ユーザーに通知する。
- `DELETE /v1/vaults/{vault_id}/items/{item_id}` → `200 EncryptedItemEnvelope`（Tombstone、ソフトデリート）。
- 履歴閲覧（`GET .../revisions`）・復元（`POST .../restore`）・完全削除（`?permanent=true`）は Phase 1B。

### 認可
- メンバーでない Vault / Item へのアクセスは `404 not_found`（存在秘匿）。
- viewer の書込、owner 以外の Vault 削除は `403 forbidden`。

---

## 5. 運用エンドポイント

- `GET /healthz` — PostgreSQL 疎通確認（`SELECT 1`）を含むヘルスチェック（`200 OK` / `503 Service Unavailable`）。
- `GET /v1/status` — `ServerStatusResponse { service, version, protocol_version: 1, database_backend: "postgresql", registration_enabled }`。

## 6. サーバー環境変数

`.env.example` が正本。`BIND_ADDR`, `DATABASE_URL`, `REGISTRATION_ENABLED`, `JWT_SECRET`,
`OPAQUE_SERVER_SETUP_B64`, `SERVER_KMS_KEY_B64`（Phase 1B）, `ARGON2_MEMORY_KIB` /
`ARGON2_ITERATIONS` / `ARGON2_PARALLELISM`, `AUTH_RATE_LIMIT_PER_MINUTE`, `RUST_LOG`。
`JWT_SECRET` / `OPAQUE_SERVER_SETUP_B64` 未設定時は起動時に一時生成して警告ログを出す
（開発用。特に OPAQUE setup を変えると既存アカウントはログインできなくなる）。
