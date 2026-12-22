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
| `invalid_2fa_code` | 401 | TOTP / リカバリーコード不正・リプレイ・2FA チャレンジ期限切れ/試行上限超過 |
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
   → `LoginFinishResponse`（`status` タグ付き enum）:
   - 2FA 無効時: `{"status":"authenticated", ...AuthenticatedLoginResponse}`
     （`AuthenticatedLoginResponse { account_id, access_token, refresh_token, access_token_expires_at, refresh_token_expires_at, wrapped_account_key_b64, account_key_version, wrapped_identity_priv_b64, identity_x25519_pub_b64, identity_ed25519_pub_b64 }`）
   - 2FA 有効時: `{"status":"requires_2fa", "challenge_id": "...", "methods": ["totp", "recovery_code"]}`
     （JWT / Refresh Token / `wrapped_account_key_b64` は返さない。サーバーは TTL 5 分・最大 5 回試行の一時チャレンジを保持）
   - 失敗（未登録・パスワード誤り・状態期限切れ）はすべて `401 invalid_credentials`。
   - クライアントは `MasterKey` で `wrapped_account_key` をアンラップしてアンロックする。
4. `POST /v1/auth/login/2fa` — `Login2faRequest { challenge_id, code }`
   → `200 AuthenticatedLoginResponse`
   - TOTP コード（±1 ステップ、`totp_2fa_last_step` でリプレイ防止）または未使用リカバリーコードを検証する。
   - 失敗時は試行回数を加算（5 回でチャレンジ破棄）し `401 invalid_2fa_code`。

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

### 2.6 アカウント 2FA・マスターパスワード変更・セッション管理（Phase 1B）

#### アカウント 2FA（すべて Bearer 必須）
- `GET /v1/auth/2fa/status` → `TwoFactorStatusResponse { totp_enabled, recovery_codes_remaining }`
- `POST /v1/auth/2fa/totp/setup` → `TotpSetupResponse { setup_id, secret_base32, otpauth_uri }`
  - 20 バイト TOTP シークレットを生成し、メモリ上（TTL 10 分・最大 5 回確認試行）に保持する。既に有効な場合は `409 already_exists`。
- `POST /v1/auth/2fa/totp/confirm` — `TotpConfirmRequest { setup_id, totp_code }`
  → `TotpConfirmResponse { recovery_codes: string[] }`
  - TOTP 検証成功後、1 トランザクションで `SERVER_KMS_KEY_B64` 暗号化済みシークレット・`totp_2fa_last_step`・10 個のリカバリーコードハッシュ（`account_recovery_codes`）を保存する。リカバリーコードは 1 度だけ返却される。
- `POST /v1/auth/2fa/totp/disable` — `TotpDisableRequest { code }` → `204 No Content`
  - 有効な TOTP コードまたは未使用リカバリーコードで検証し、2FA を無効化してシークレットとリカバリーコードを削除する。

#### マスターパスワード変更（ゼロ知識、Bearer 必須）
1. `POST /v1/auth/password/prepare` → `PasswordChangePrepareResponse { password_change_id, account_id, current_account_salt_b64, current_argon2, new_account_salt_b64, new_argon2 }`
   - 現行 salt / Argon2 パラメータと、新規 16 バイト `new_account_salt` / サーバーデフォルト `new_argon2` を返す（TTL 10 分）。
2. `POST /v1/auth/password/start` — `PasswordChangeStartRequest { password_change_id, current_credential_request_b64, new_registration_request_b64 }`
   → `PasswordChangeStartResponse { current_credential_response_b64, new_registration_response_b64 }`
3. `POST /v1/auth/password/finish` — `PasswordChangeFinishRequest { password_change_id, current_credential_finalization_b64, new_registration_upload_b64, wrapped_account_key_b64, wrapped_identity_priv_b64, account_key_version }`
   → `PasswordChangeFinishResponse { account_key_version, revoked_sessions }`
   - 現行 OPAQUE 最終化を検証（誤りなら `401 invalid_credentials`）。
   - `account_key_version == current_version + 1` を検証。
   - `wrapped_identity_priv_b64` は新 `account_key_version` の `WrapAad { purpose: "identity_keypair", entity_id: account_id, key_version }` で再ラップした値を送る（`account_key_version` との AAD 整合性維持）。
   - 1 トランザクションで `accounts` の salt / Argon2 / OPAQUE password file / `wrapped_account_key` / `wrapped_identity_priv` / `account_key_version` を更新し、**現在セッション以外の全アクティブセッションを失効**し、未完了の `pending_logins` / `pending_2fa_challenges` も破棄する。

#### デバイス / セッション管理（Bearer 必須）
- `GET /v1/sessions` → `SessionsListResponse { sessions: SessionInfo[] }`
  - `SessionInfo { id, device_name, created_at, last_used_at, expires_at, is_current }`
  - アクティブ（`revoked_at IS NULL AND expires_at > NOW()`）なセッションを `last_used_at DESC` で返す。
- `DELETE /v1/sessions/{session_id}` → `204 No Content`（所有セッションを即時失効。不存在・他アカウントは `404 not_found`）
- `DELETE /v1/sessions` → `RevokeSessionsResponse { revoked_sessions }`（現在セッション以外の全アクティブセッションを即時失効）

#### インメモリ一時状態の保護
- `pending_registrations`, `pending_logins`, `pending_2fa_setups`, `pending_2fa_challenges`, `pending_password_changes` は期限切れ掃除後に上限（10,000 件）を超えた場合 `429 rate_limited` を返す。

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
  `wrap_kind` は `"account_key"`（デフォルト）または `"x25519_share"`。共有時（`granted_by_account_id` が設定されている場合）は署名検証用の `granted_by_ed25519_pub_b64` も返す。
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
- `DELETE /v1/vaults/{vault_id}/items/{item_id}?permanent=true` → `204 No Content`（editor / owner のみ。`items` 行を物理削除し `item_revisions` をカスケード削除）。
- `POST /v1/vaults/{vault_id}/items/{item_id}/restore` → `200 EncryptedItemEnvelope`（editor / owner のみ。`deleted_at = NULL`、`revision` 不変、`sync_seq` 更新、SSE 通知。未削除の場合は `400 invalid_request`）。
- `GET /v1/trash` → `TrashListResponse { items: EncryptedItemEnvelope[] }`（未削除 Vault 内で呼び出しユーザーがメンバーのソフトデリート済み Item を `deleted_at DESC` で返す）。
- `GET /v1/vaults/{vault_id}/items/{item_id}/revisions` → `ItemRevisionsResponse { revisions: ItemRevisionEnvelope[] }`（viewer / editor / owner。`revision DESC` で履歴を返す）。
  - `ItemRevisionEnvelope { id, item_id, vault_id, revision, key_version, wrapped_item_key_b64, ciphertext_b64, archived_at }`

### 認可
- メンバーでない Vault / Item へのアクセスは `404 not_found`（存在秘匿）。
- viewer の書込、owner 以外の Vault 削除・メンバー管理・鍵ローテーションは `403 forbidden`。

### Vault 共有 & 鍵ローテーション（Phase 3）
- `GET /v1/accounts/public-key?email=...`（Bearer 必須）
  → `200 AccountPublicKeyResponse { account_id, email_normalized, identity_x25519_pub_b64, identity_ed25519_pub_b64 }`。未登録は `404 not_found`。
- `GET /v1/vaults/{vault_id}/members`（任意のメンバー）
  → `200 VaultMembersResponse { members: VaultMemberInfo[] }`
  （`VaultMemberInfo { account_id, email_normalized, role, key_version, wrap_kind, created_at }`）。
- `POST /v1/vaults/{vault_id}/members`（`owner` のみ）— `AddVaultMemberRequest { account_id, role, key_version, wrapped_vault_key_b64, wrap_kind }`
  → `201 VaultMemberInfo`。`granted_by_account_id = actor`、`sync_seq = nextval('global_sync_seq')` を設定し、全メンバーへ SSE 通知する。
- `PATCH /v1/vaults/{vault_id}/members/{account_id}`（`owner` のみ）— `UpdateVaultMemberRoleRequest { role }`
  → `200 VaultMemberInfo`。最後の `owner` の降格は `400 invalid_request`。`sync_seq` を更新し SSE 通知する。
- `DELETE /v1/vaults/{vault_id}/members/{account_id}`（`owner` または本人脱退）
  → `204 No Content`。最後の `owner` の削除は `400 invalid_request`。削除前に取得したメンバー一覧（脱退者含む）または残存メンバーへ SSE 通知する。
- `POST /v1/vaults/{vault_id}/rotate-key`（`owner` のみ）— `RotateVaultKeyRequest { new_key_version, expected_revision, ciphertext_b64, member_wraps: RotateVaultKeyMemberWrap[] }`
  （`RotateVaultKeyMemberWrap { account_id, wrapped_vault_key_b64, wrap_kind }`）
  → `200 EncryptedVaultEnvelope`。1 トランザクション内で `new_key_version == current + 1`、`expected_revision == vault.revision`、`member_wraps` が現全メンバーの完全一致集合（過不足・重複なし）を検証し、`vaults` と全 `vault_members` 行を更新して SSE 通知する。`expected_revision` 不一致は `409 VaultConflictResponse`。

### 暗号化ファイル添付 (`attachments`, Phase 3)
- `POST /v1/vaults/{vault_id}/items/{item_id}/attachments`（editor / owner）— `AttachmentUploadRequest { id, key_version, ciphertext_b64, size_bytes, sha256_b64 }`
  → `201 AttachmentMetadataResponse { id, item_id, vault_id, key_version, size_bytes, sha256_b64, created_at }`。
  `size_bytes <= ATTACHMENT_MAX_BYTES` およびデコード済み暗号文長 `<= ATTACHMENT_MAX_BYTES + 1024` を強制する。本ルートのみ Base64 符号化済み添付を受け入れる個別ボディサイズ上限を適用する。同一 ID は `409 already_exists`。
- `GET /v1/vaults/{vault_id}/items/{item_id}/attachments`（任意のメンバー）
  → `200 AttachmentListResponse { attachments: AttachmentMetadataResponse[] }`。
- `GET /v1/vaults/{vault_id}/items/{item_id}/attachments/{attachment_id}`（任意のメンバー）
  → `200 AttachmentDownloadResponse { id, item_id, vault_id, key_version, size_bytes, sha256_b64, ciphertext_b64, created_at }`。
- `DELETE /v1/vaults/{vault_id}/items/{item_id}/attachments/{attachment_id}`（editor / owner）
  → `204 No Content`。

---

## 5. 運用エンドポイント

- `GET /healthz` — PostgreSQL 疎通確認（`SELECT 1`）を含むヘルスチェック（`200 OK` / `503 Service Unavailable`）。
- `GET /v1/status` — `ServerStatusResponse { service, version, protocol_version: 1, database_backend: "postgresql", registration_enabled }`。

## 6. サーバー環境変数

`.env.example` が正本。`BIND_ADDR`, `DATABASE_URL`, `REGISTRATION_ENABLED`, `JWT_SECRET`,
`OPAQUE_SERVER_SETUP_B64`, `SERVER_KMS_KEY_B64`, `CORS_ALLOWED_ORIGINS`, `ARGON2_MEMORY_KIB` /
`ARGON2_ITERATIONS` / `ARGON2_PARALLELISM`, `AUTH_RATE_LIMIT_PER_MINUTE`, `ATTACHMENT_MAX_BYTES`, `RUST_LOG`。
`JWT_SECRET` / `OPAQUE_SERVER_SETUP_B64` / `SERVER_KMS_KEY_B64` 未設定時は起動時に一時生成して警告ログを出す
（開発用。特に OPAQUE setup を変えると既存アカウントはログインできなくなり、`SERVER_KMS_KEY_B64` を変えると既存の 2FA シークレットを復号できなくなる）。
`CORS_ALLOWED_ORIGINS`（カンマ区切り）未設定時は開発用に permissive CORS を警告ログ付きで使用する。


---

## v2 拡張: `kdf_version`・Recovery Key・ゼロ知識パスワード復旧 API

- `RegisterPrepareResponse` / `LoginPrepareResponse` に `kdf_version: u8`（省略時は後方互換のため `1`、新規アカウントは `2`）を追加。
- `RegisterFinishRequest` に任意の `kdf_version`, `wrapped_account_key_recovery_b64`, `recovery_key_verifier_b64` を追加。
- `PasswordChangePrepareResponse` に `current_kdf_version` / `new_kdf_version` を追加（v1 アカウントはパスワード変更時に自動で v2 へアップグレード可能）。
- **Recovery Key 管理**（Bearer 必須）:
  - `GET /v1/auth/recovery-key/status` → `{ configured, account_key_version, updated_at }`
  - `PUT /v1/auth/recovery-key` → `{ wrapped_account_key_recovery_b64, recovery_key_verifier_b64, account_key_version }`
- **ゼロ知識パスワード復旧**（レート制限付き・未認証）:
  - `POST /v1/auth/recover/prepare` — `{ email }` → `{ account_id, account_salt_b64, argon2, kdf_version }`
  - `POST /v1/auth/recover/start` — `{ email, recovery_key_verifier_b64, registration_request_b64 }` → 定数時間照合後、`{ recovery_session_id, account_id, new_account_salt_b64, new_argon2, registration_response_b64, wrapped_account_key_recovery_b64, wrapped_identity_priv_b64, account_key_version }`
  - `POST /v1/auth/recover/finish` — `{ recovery_session_id, registration_upload_b64, wrapped_account_key_b64, wrapped_identity_priv_b64, wrapped_account_key_recovery_b64, recovery_key_verifier_b64, account_key_version }` → 新 OPAQUE 登録・再ラップ済み鍵を反映し、`kdf_version = 2` へ設定・全セッションを失効させる。
