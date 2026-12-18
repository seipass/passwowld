# DATA_SCHEMA.md — Vault / Item データスキーマ & 互換仕様 (v1)

本仕様書は `crates/core-vault` で定義・シリアライズされる平文ペイロード（暗号化前の JSON 構造）および他社パスワードマネージャー互換仕様を定義する。

> **スコープ外**: メールエイリアス（Alias アイテム種別・外部エイリアス API 連携）は対象外とする。

---

## 1. 共通アイテムエンベロープ (暗号化前ペイロード)

すべてのアイテムは暗号化前に以下の JSON 構造へシリアライズされる。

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
    "username": "user@example.com",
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
        "private_key_pkcs8": "base64",
        "sign_count": 0,
        "created_at": "2026-12-18T00:00:00Z"
      }
    ]
  },
  "password_history": [
    { "password": "old-password", "changed_at": "2026-01-01T00:00:00Z" }
  ],
  "created_at": "2026-12-18T00:00:00Z",
  "updated_at": "2026-12-18T00:00:00Z"
}
```

---

## 2. サポートするアイテム種別 (`ItemKind`)

1. **`login`**: ユーザー名・メール・パスワード・URL 配列（一致ルール: `base_domain`, `host`, `starts_with`, `exact`, `regex`, `never`）・TOTP・Passkey 配列。
2. **`secure_note`**: Markdown 対応セキュアノート。
3. **`card`**: カード名義・番号・有効期限 (MM/YY)・CVV・ブランド・PIN。
4. **`identity`**: 氏名・住所・電話番号・メール・生年月日・パスポート/免許番号等の自動入力用プロフィール。
5. **`ssh_key`**: 秘密鍵 (OpenSSH PEM)・公開鍵・フィンガープリント・パスフレーズ。
6. **`api_credential`**: サービス名・API キー・シークレット・エンドポイント。

---

## 3. URL マッチング仕様（自動入力の基盤）

- Public Suffix List (PSL) を `core-vault` に内蔵し、`base_domain` モードでは `login.example.co.jp` と `app.example.co.jp` を正しく同一ドメインと判定する。
- Android アプリ紐付けのため `androidapp://com.example.app` 形式の URI をサポートする。

---

## 4. 他パスワードマネージャー互換（インポート / エクスポート）

すべて `crates/core-vault/src/import_export/` に実装し、Web・拡張・Android のどこからでも同一ロジックで移行できるようにする。

| 対象 | フォーマット | インポート | エクスポート | 主な変換対象 |
| :--- | :--- | :---: | :---: | :--- |
| **Passwowld Native** | `.pwld` (暗号化 JSON) / `.json` | ○ | ○ | 全フィールド・Passkey・履歴完全保持 |
| **1Password** | `.1pux` (ZIP+JSON) | ○ | ○ | Login, TOTP, Card, Identity, Note, SSH Key, Passkey, Tags, Custom Fields |
| **Bitwarden / Vaultwarden** | `.json` (unencrypted) | ○ | ○ | Login, TOTP, URI Match, Card, Identity, Note, Passkey, Custom Fields |
| **Proton Pass** | `.zip` / `.json` | ○ | ○ | Login, TOTP, Passkey, Card, Note, Identity (Alias は除外・警告ログ出力) |
| **KeePass** | `.kdbx` (v3/v4) | ○ | Phase 3 | Entry, TOTP (`otp`), Custom Attributes, Groups -> Tags |
| **ブラウザ標準** | `.csv` (Chrome / Firefox / Edge / Safari) | ○ | ○ | `name`, `url`, `username`, `password`, `note` |
