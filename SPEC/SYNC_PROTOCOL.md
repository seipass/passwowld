# SYNC_PROTOCOL.md — 独自同期・認証プロトコル仕様 (v1)

本仕様書は `crates/core-sync` および `crates/server`（PostgreSQL 専用）の通信規約を定義する。

---

## 1. 設計方針

- **Transport**: HTTPS 上の JSON REST API (`/v1/...`) + 軽量プッシュ通知用の **SSE (Server-Sent Events)** (`/v1/events`)。
- **PostgreSQL 専業**: アカウント単位の単調増加シーケンス `sync_seq` と楽観的ロック `revision` を PostgreSQL トランザクションで厳密に保証する。
- **ゼロ知識境界**: リクエスト・レスポンスに含まれる Vault 名・アイテム本文・アイコン・URL などはすべて暗号化済み Base64 バイナリ（`ciphertext`）としてやり取りする。

---

## 2. 認証プロトコル (OPAQUE + Token Rotation)

1. **アカウント登録**
   - `POST /v1/auth/register/start` -> `OPAQUE RegistrationRequest` を送信、サーバーは `account_salt` と `RegistrationResponse` を返却。
   - `POST /v1/auth/register/finish` -> `RegistrationUpload` + `MK` でラップされた `AccountKey` + 公開鍵群（X25519 / Ed25519）+ 初期 Personal Vault（暗号化済み）を登録。
2. **ログイン (2 ラウンド OPAQUE)**
   - `POST /v1/auth/login/start` -> `CredentialRequest` を送信。
   - `POST /v1/auth/login/finish` -> `CredentialFinalization` を検証し、短命な **Access Token (JWT, 15 分)** と **Refresh Token (Opaque 256-bit, 30 日, ハッシュ保存 & ローテーション)** を発行。
3. **トークン更新・失効**
   - `POST /v1/auth/refresh` -> Refresh Token をローテーション（再利用検知時は該当デバイスの全セッションを即座に失効）。
   - `POST /v1/auth/logout` -> 現在のデバイスセッションを失効。

---

## 3. 単調増加 `sync_seq` による差分同期

### 仕組み
- `accounts.current_sync_seq` (`BIGINT`) をアカウントごとに保持する。
- Vault または Item の作成・更新・削除・共有変更が発生すると、PostgreSQL トランザクション内で該当 `account` 行をロック（`SELECT ... FOR UPDATE`）し、`current_sync_seq` を `+1` インクリメントして変更対象と `sync_log` に記録する。

### エンドポイント
- `GET /v1/sync?since={sync_seq}&limit={500}`
  - 返却内容:
    ```json
    {
      "server_sync_seq": 142,
      "has_more": false,
      "vaults": [ /* since より新しい Vault エンベロープ群 */ ],
      "items": [ /* since より新しい Item エンベロープ群（削除は deleted_at != null の Tombstone） */ ]
    }
    ```
- `GET /v1/events` (SSE)
  - 認証済みクライアントが接続を維持。
  - サーバーは暗号文を流さず、通知イベントのみ送信する:
    ```text
    event: sync_available
    data: {"sync_seq": 143}
    ```
  - クライアントはローカル `last_sync_seq < 143` であれば `GET /v1/sync?since={last_sync_seq}` を実行する。

---

## 4. アイテム CRUD と楽観的ロック（オフライン競合解決）

- `POST /v1/vaults/{vault_id}/items` — 新規作成（`revision = 1`）。
- `PUT /v1/vaults/{vault_id}/items/{item_id}` — 更新。ボディに `expected_revision` を必須指定。
  - DB 上の `revision == expected_revision` の場合:
    - 現行暗号文を `item_revisions` テーブルに履歴として退避。
    - `revision = expected_revision + 1`、`sync_seq` をインクリメントして保存。
  - `revision != expected_revision` の場合:
    - **`409 Conflict`** とともにサーバー上の最新暗号文エンベロープを返却。
    - クライアントはローカル未同期版を復号後にマージするか、ローカル版を履歴（Conflict Copy）として退避しユーザーに通知する。
- `DELETE /v1/vaults/{vault_id}/items/{item_id}` — ソフトデリート（`deleted_at` 設定 + Tombstone 同期）。完全削除はゴミ箱からの明示実行または一定期間後。

---

## 5. ヘルスチェック・メタ情報

- `GET /healthz` — DB 疎通確認を含むヘルスチェック（`200 OK` / `503 Service Unavailable`）。
- `GET /v1/status` — サーバーバージョン・プロトコルバージョン・新規登録可否などの公開メタ情報。
