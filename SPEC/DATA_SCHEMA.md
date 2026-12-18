# DATA_SCHEMA.md — Vault / Item データスキーマ & 互換仕様 (v1)

本仕様書は `crates/core-vault/src/model.rs` で定義・シリアライズされる平文ペイロード（暗号化前の JSON 構造）および他社パスワードマネージャー互換仕様の正本である。

> **スコープ外**: メールエイリアス（Alias アイテム種別・外部エイリアス API 連携）は対象外とする。
> **日時フォーマット**: すべて UTC RFC 3339（`time::OffsetDateTime`）。

---

## 1. Vault メタデータペイロード (`VaultMetadata`)

`VaultKey` と `VaultAad` で暗号化され、`vaults.ciphertext` に格納される。

```json
{
  "schema_version": 1,
  "id": "uuid-v7-string",
  "name": "Personal",
  "icon": "shield",
  "color": "#3B82F6",
  "created_at": "2026-12-18T00:00:00Z",
  "updated_at": "2026-12-18T00:00:00Z"
}
```

---

## 2. 共通アイテムペイロード (`Item`)

`ItemKey` と `ItemAad` で暗号化され、`items.ciphertext` に格納される。

```json
{
  "schema_version": 1,
  "id": "uuid-v7-string",
  "vault_id": "uuid-v7-string",
  "title": "GitHub",
  "favorite": false,
  "tags": ["dev", "work"],
  "notes": "任意のメモ",
  "custom_fields": [
    { "id": "uuid", "label": "Recovery Code", "value": "...", "kind": "hidden" }
  ],
  "kind": {
    "type": "login",
    "username": "octocat",
    "email": "user@example.com",
    "password": "...",
    "urls": [
      { "uri": "https://github.com/login", "match_mode": "base_domain" }
    ],
    "totp": {
      "secret": "BASE32SECRET",
      "algorithm": "SHA1",
      "digits": 6,
      "period": 30
    },
    "passkeys": [
      {
        "credential_id": "base64url",
        "rp_id": "github.com",
        "rp_name": "GitHub",
        "user_handle": "base64url",
        "user_name": "octocat",
        "algorithm": "ES256",
        "private_key_pkcs8": "base64",
        "sign_count": 0,
        "created_at": "2026-12-18T00:00:00Z"
      }
    ]
  },
  "password_history": [
    { "password": "old-password", "changed_at": "2026-01-01T00:00:00Z" }
  ],
  "attachments": [
    {
      "id": "uuid-v7-string",
      "filename": "recovery-codes.pdf",
      "content_type": "application/pdf",
      "size_bytes": 12345,
      "sha256_b64": "base64-sha256-of-plaintext"
    }
  ],
  "created_at": "2026-12-18T00:00:00Z",
  "updated_at": "2026-12-18T00:00:00Z"
}
```

---

## 3. サポートするアイテム種別 (`ItemKind`)

1. **`login` (`LoginData`)**: `username`, `email`, `password`, `urls` (`match_mode`: `base_domain`, `host`, `starts_with`, `exact`, `regex`, `never`), `totp` (`SHA1` / `SHA256` / `SHA512`), `passkeys` (`ES256` / `EdDSA`)。
2. **`secure_note` (`SecureNoteData`)**: `body_markdown`（Markdown 対応セキュアノート）。
3. **`card` (`CardData`)**: `cardholder_name`, `number`, `exp_month`, `exp_year`, `cvv`, `brand`, `pin`。
4. **`identity` (`IdentityData`)**: `full_name`, `email`, `phone`, `company`, `birth_date`, `address_line1`, `address_line2`, `city`, `state`, `postal_code`, `country`, `passport_number`, `license_number`。
5. **`ssh_key` (`SshKeyData`)**: `private_key_pem`, `public_key`, `fingerprint`, `passphrase`。
6. **`api_credential` (`ApiCredentialData`)**: `service`, `key`, `secret`, `endpoint`。

---

## 4. URL マッチング仕様（自動入力の基盤）

- Public Suffix List (PSL) を `core-vault` に内蔵し、`base_domain` モードでは `login.example.co.jp` と `app.example.co.jp` を正しく同一ドメインと判定する。
- Android アプリ紐付けのため `androidapp://com.example.app` 形式の URI をサポートする。

---

## 5. 他パスワードマネージャー互換（インポート / エクスポート）

すべて `crates/core-vault/src/import_export/` に実装し、Web・拡張・Android のどこからでも同一ロジックで移行できるようにする（`ImportFormat` 列挙型）。

| `ImportFormat` | 対象・形式 | インポート | エクスポート | 実装フェーズ | 主な変換対象 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `PasswowldEncrypted` | Passwowld `.pwld` (暗号化バックアップ) | ○ | ○ | Phase 1B | 全フィールド・Passkey・履歴完全保持 |
| `PasswowldJson` | Passwowld `.json` (平文 JSON) | ○ | ○ | Phase 1B | 全フィールド・Passkey・履歴完全保持 |
| `BrowserCsv` | Chrome / Firefox / Edge / Safari `.csv` | ○ | ○ | Phase 1B | `name`, `url`, `username`, `password`, `note` |
| `OnePassword1pux` | 1Password `.1pux` (ZIP+JSON) | ○ | Phase 3 | Phase 1B | Login, TOTP, Card, Identity, Note, SSH Key, Passkey, Tags, Custom Fields |
| `BitwardenJson` | Bitwarden / Vaultwarden `.json` | ○ | Phase 3 | Phase 1B | Login, TOTP, URI Match, Card, Identity, Note, Passkey, Custom Fields |
| `ProtonPassJson` | Proton Pass `.zip` / `.json` | ○ | — | Phase 2 | Login, TOTP, Passkey, Card, Note, Identity（※Alias は除外し警告ログ返却） |
| `KeePassKdbx` | KeePass `.kdbx` (v3/v4) | ○ | ○ | Phase 3 | Entry, TOTP (`otp`), Custom Attributes, Groups -> Tags |
