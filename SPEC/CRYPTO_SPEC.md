# CRYPTO_SPEC.md — Passwowld 暗号仕様 (v1)

本仕様書は `crates/core-crypto` の絶対仕様（Single Source of Truth）である。
実装の変更・拡張を行う場合は本仕様書を先行更新し、v1 との後方互換性を維持すること。

---

## 1. セキュリティモデルと前提

- **完全ゼロ知識 (Zero-Knowledge)**: セルフホストサーバー（PostgreSQL DB を含む）が完全に侵害されても、ユーザーの Master Password と Secret Key の両方がなければ、一切の Vault 名・アイテム本文・URL・パスワード・秘密鍵を解読できない。
- **1Password 方式 2SKD (Two-Secret Key Derivation)**:
  - ユーザーの記憶に依存する **Master Password** と、端末生成の 128-bit **Secret Key** の 2 要素を組み合わせて Master Key を導出する。
  - Secret Key はサーバーへ送信しない（アカウント作成時に QR コード / Emergency Kit としてユーザー自身が保管・新端末へ転送する）。

---

## 2. 採用プリミティブ（監査済みクレート固定）

| 用途 | アルゴリズム | クレート |
| :--- | :--- | :--- |
| パスワード KDF | **Argon2id** (v0x13) | `argon2` |
| 鍵展開・ドメイン分離 | **HKDF-SHA256** | `hkdf`, `sha2` |
| 認証付き暗号 (AEAD) | **XChaCha20-Poly1305** (Key: 256-bit, Nonce: 192-bit, Tag: 128-bit) | `chacha20poly1305` |
| ゼロ知識認証 (PAKE) | **OPAQUE** (Ristretto255 + TripleDH/SHA-512、KSF は Identity ※下記) | `opaque-ke` 4 |
| Vault 共有鍵交換 | **X25519** + HKDF-SHA256 | `x25519-dalek` |
| 署名検証 | **Ed25519** | `ed25519-dalek` |
| 乱数生成 | OS CSPRNG | `rand_core` / `getrandom` |
| メモリ消去 | 解放時ゼロ埋め | `zeroize` |

> `aes-gcm`, `rust-crypto`, `openssl-sys` の採用は `deny.toml` により禁止されている。

---

## 3. Secret Key 仕様 (1Password 方式)

- **エントロピー**: 128-bit (16 バイト) の暗号学的乱数。
- **文字表現**: Crockford ベースの大文字 Base32（紛らわしい `I`, `L`, `O`, `U` を除外した 32 文字: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`）で 16 バイトを 26 文字にエンコードし、末尾に 1 文字のチェックサム `C` を付加、バージョンプレフィックス `PW1` とハイフン区切りでフォーマットする。
  - 形式: `PW1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXX-C`（ペイロード 26 文字 + チェックサム 1 文字）
  - 例（凍結テストベクター）: `PW1-008J4C-T4ANK7-F24SN-AXWSQ-FEZW-G`
  - バージョンプレフィックス: `PW1` (format version 1)
  - 26 文字の Base32 は `26 * 5 = 130` bit を表現可能（末尾 2 bit は 0 パディング必須、パース時に非 0 なら拒否する）。
  - チェックサム文字 `C`: `ALPHABET[(Σ_{i=0..15} byte[i] * (i + 1)) mod 32]`（入力ミス即検知用。暗号強度は 128-bit ペイロードに依存）。
- **正規化ルール**: パース時は大文字化・空白およびハイフン除去を行う。先頭 `PW1`・長さ (27 文字)・有効文字・パディング 0 ビット・チェックサムをすべて検証し、異常時は `CryptoError::InvalidSecretKeyFormat` を返す。

---

## 4. 2SKD (Master Key 導出)

Master Key (`MK`, 32 bytes) および OPAQUE 認証鍵 (`OPAQUE_PWD`, 32 bytes) は以下の手順で導出する。

1. **入力の正規化**
   - `email_norm`: メールアドレスを trim + Unicode NFKC + ASCII 小文字化した UTF-8 バイト列。
   - `password_norm`: Master Password を Unicode NFKC 正規化した UTF-8 バイト列（使用後ただちに `zeroize`）。
   - `account_salt`: アカウント作成時にサーバーが生成・保存する 16 バイト乱数。
   - `secret_key_raw`: パース済みの 16 バイト Secret Key。

2. **Argon2id による Password Stretch**
   - `argon_salt = HKDF-SHA256(ikm = account_salt, salt = "passwowld:v1:argon-salt", info = email_norm)[0..32]`
   - 本番デフォルトパラメータ (v1):
     - `memory_kib = 65536` (64 MiB)
     - `iterations = 3`
     - `parallelism = 4`
     - `output_len = 32`
   - `stretched_password = Argon2id(password = password_norm, salt = argon_salt, params)`

3. **Secret Key との結合 (2SKD)**
   - `ikm = stretched_password (32B) || secret_key_raw (16B)`（計 48 bytes、使用後 `zeroize`）
   - `MK = HKDF-SHA256(ikm = ikm, salt = account_salt, info = "passwowld:v1:master-key")[0..32]`
   - `OPAQUE_PWD = HKDF-SHA256(ikm = ikm, salt = account_salt, info = "passwowld:v1:opaque-auth")[0..32]`
     - 注意: OPAQUE 認証には `MK` 自体ではなくドメイン分離された `OPAQUE_PWD` を使用する。

---

## 5. 4 階層鍵構造

```text
Master Password + Secret Key
        │ (2SKD: Argon2id + HKDF)
        ▼
  Master Key (MK, 32B) ─── 端末メモリ上のみ（ロック時 zeroize）
        │ (wraps via WrapAad purpose="account_key")
        ▼
  Account Key (AK, 32B) ── 暗号化されてサーバー保存（マスターパスワード変更時はここだけ再ラップ）
        │
        ├──▶ Identity Keypair (X25519 priv 32B || Ed25519 priv 32B = 64B)
        │      (wraps via WrapAad purpose="identity_keypair" -> accounts.wrapped_identity_priv)
        │
        └──▶ Vault Key (VK, 32B) ── Vault ごとに独立（共有対象単位）
               │ (wraps via WrapAad purpose="vault_key", または共有時は X25519 鍵交換)
               ├──▶ VaultMetadata Payload (JSON: Vault 名・アイコン・色) [VaultAad]
               └──▶ Item Key (IK, 32B) ── アイテムごとに独立 [WrapAad purpose="item_key"]
                         │ (encrypts)
                         ▼
                   Item Payload (JSON: タイトル・URL・パスワード・Passkey・TOTP 等すべて) [ItemAad]
```

---

## 6. 暗号文エンベロープと Canonical AAD

### エンベロープ形式（バイナリ）
`[version: u8 (0x01)] || [nonce: 24 bytes] || [ciphertext + 16-byte Poly1305 tag]`

- Nonce は毎回 OS CSPRNG で 24 バイト新規生成する（XChaCha20-Poly1305 のため 192-bit Nonce 衝突確率は無視可能）。

### Canonical AAD フォーマット（すり替え・ロールバック攻撃防止）
固定長フィールドは Big-Endian 固定バイト列として連結し、可変長フィールド（`purpose`）のみ `u16 BE` 長さプレフィックスを付与して境界の曖昧さを排除する。

- **アイテム暗号化用 AAD (`ItemAad`)**:
  `b"passwowld:aad:v1:item"` || `vault_id (16B UUID)` || `item_id (16B UUID)` || `key_version (u32 BE)` || `revision (u64 BE)`
- **Vault メタデータ暗号化用 AAD (`VaultAad`)**:
  `b"passwowld:aad:v1:vault"` || `vault_id (16B UUID)` || `key_version (u32 BE)` || `revision (u64 BE)`
- **鍵ラップ用 AAD (`WrapAad`)**:
  `b"passwowld:aad:v1:wrap"` || `purpose_len (u16 BE)` || `purpose_utf8` || `entity_id (16B UUID)` || `key_version (u32 BE)`
  - 規定 `purpose` 値（クライアント鍵階層）: `"account_key"`, `"vault_key"`, `"item_key"`, `"identity_keypair"`, `"shared_vault_key"`
  - 規定 `purpose` 値（クライアントローカル Quick PIN ラップ専用）: `"quick_pin_account_key"`（Argon2id で PIN から導出した鍵で `AccountKey` をローカルラップし、IndexedDB にのみ保存）
  - 規定 `purpose` 値（サーバー側補助暗号専用）: `"totp_2fa_secret"`
- **添付ファイル暗号化用 AAD (`AttachmentAad`)**:
  `b"passwowld:v1:attachment"` || `vault_id (16B UUID)` || `item_id (16B UUID)` || `attachment_id (16B UUID)` || `key_version (u32 BE)`
  - 添付ファイル平文は `ItemKey` と `XChaCha20-Poly1305`（§6 エンベロープ形式 `v1`）で暗号化する。サーバーには暗号文エンベロープと、暗号文エンベロープの `SHA-256` ダイジェスト（32B）を保存する。

---

## 7. OPAQUE 統合（Phase 1A 確定）

- CipherSuite: `OprfCs = Ristretto255`, `KeyExchange = TripleDh<Ristretto255, SHA-512>`, `Ksf = Identity`。
  - パスワードストレッチ（Argon2id）は 2SKD 側で完了しており、OPAQUE 入力は導出済みの
    `OpaquePasswordKey`（32 バイト）であるため、OPAQUE 内部で二重にストレッチしない設計判断。
- `credential_identifier` は正規化メール（trim + NFKC + ASCII 小文字化）の UTF-8 バイト列。
- サーバーセットアップ（`ServerSetup`）は `OPAQUE_SERVER_SETUP_B64` で永続化する。
  変更すると保存済み password file がすべて無効になる。
- 未登録メールへのログイン開始は password file なし（`None`）で OPAQUE を開始し、
  ユーザー列挙を防ぐ（詳細は `SPEC/SYNC_PROTOCOL.md` §2.3）。
- クライアント / サーバーの OPAQUE 状態は `serialize` / `deserialize` でバイト列化できる。
  サーバーはログイン状態をメモリ上に TTL 付き・1 回限りで保持する（単一インスタンス前提）。

## 8. Identity Keypair（Phase 1A 確定）

- X25519 秘密鍵 32 バイト + Ed25519 秘密鍵 32 バイトを OS CSPRNG で生成する。
- ラップ平文は `x25519_secret (32B) || ed25519_secret (32B)` の 64 バイトを
  `AccountKey` + `WrapAad { purpose: "identity_keypair", entity_id: account_id, key_version }` で暗号化する。
- 公開鍵は平文でサーバー保存する（`identity_x25519_pub` / `identity_ed25519_pub`、各 32 バイト）。
- X25519 共有秘密は HKDF-SHA256（salt = `"passwowld:v1:x25519-dh"`, info = `"passwowld:v1:vault-share-key"`）で
  32 バイト鍵に展開し、全ゼロ共有秘密（低位点）は拒否する。

### 8.1 Vault 共有鍵エンベロープ（Phase 3: X25519 Ephemeral + Ed25519 署名）

他アカウントへ Vault を共有する際、`wrapped_vault_key` は `wrap_kind = "x25519_share"` として以下のバージョン付きエンベロープ形式で格納する。

- **形式**:
  `[version: u8 (0x01)] || [ephemeral_pub: 32 bytes] || [ed25519_sig: 64 bytes] || [wrapped_ciphertext]`
- **暗号化 (`seal_vault_key_for_recipient`)**:
  1. OS CSPRNG から一時 X25519 秘密鍵（32B）と公開鍵 `ephemeral_pub`（32B）を生成する。
  2. 受信者の `recipient_x25519_pub` との ECDH 共有秘密を算出し、`was_contributory()`（全ゼロ低位点拒否）を検証する。
  3. `HKDF-SHA256(ikm = shared_secret, salt = ephemeral_pub || recipient_x25519_pub, info = b"passwowld:v1:vault-share-wrap" || vault_id (16B) || key_version (u32 BE))[0..32]` で 32B KEK を導出する。
  4. `VaultKey`（32B）を `XChaCha20-Poly1305`（§6 エンベロープ形式）+ `WrapAad { purpose: "shared_vault_key", entity_id: vault_id, key_version }` で暗号化し `wrapped_ciphertext` を得る。
  5. `b"passwowld:v1:vault-share-sig" || vault_id (16B) || key_version (u32 BE) || recipient_x25519_pub (32B) || ephemeral_pub (32B) || wrapped_ciphertext` を送信者の Ed25519 秘密鍵で署名し `ed25519_sig`（64B）を得る。
- **復号 (`open_shared_vault_key`)**:
  1. 長さ（最低 `1 + 32 + 64 + 1 + 24 + 32 + 16 = 170` バイト）とバージョン `0x01` を検証する。
  2. 送信者公開鍵 `sender_ed25519_pub` を用い、`verify_strict` で `ed25519_sig` を検証する。
  3. 受信者の X25519 秘密鍵と `ephemeral_pub` で ECDH 共有秘密を算出し、`was_contributory()` を検証する。
  4. 同一パラメータの HKDF-SHA256 で KEK を導出し、同一 `WrapAad` で復号して 32B `VaultKey` を復元する。

## 9. 緊急キット (Emergency Kit)

アカウント作成時にクライアントローカルで以下を含む Emergency Kit（PDF / 印刷用画面）を生成する。
- サーバー URL（`http://` / `https://` のみ許可）
- アカウントメールアドレス（正規化済み）
- Secret Key (`PW1-...`)
- セットアップ用 QR コード（サーバー URL + Email + Secret Key のみ。**Master Password は絶対に含めない**）
- セットアップ URI 形式（Phase 1A 確定）:
  `passwowld://setup?v=1&server={pct(server_url)}&email={pct(email)}&secret_key={pct(secret_key)}`
  （`pct` は RFC 3986 unreserved `A-Za-z0-9-._~` 以外を大文字 16 進でパーセントエンコード）

---

## 10. サーバー側補助暗号（アカウント 2FA シークレット・リカバリーコード）

- アカウント自体のログイン用 2FA（TOTP: RFC 6238, SHA-1, 6 桁, 30 秒, 許容 ±1 ステップ）シークレット（20 bytes）はサーバーで検証する必要があるため、`accounts.totp_2fa_secret_enc` にサーバー専用の `SERVER_KMS_KEY_B64`（32 bytes、`XChaCha20-Poly1305`）で保存時暗号化して格納する。
  - AAD には `WrapAad { purpose: "totp_2fa_secret", entity_id: account_id, key_version: 1 }` を束縛し、他アカウントへの暗号文すり替えを防止する。
- リプレイ防止のため、検証成功した最新の 30 秒ステップを `accounts.totp_2fa_last_step` に記録し、同一または過去のステップのコードを拒否する。
- リカバリーコード（10 個、`XXXX-XXXX-XXXX` 形式、大文字 Crockford Base32 文字種で各 60-bit エントロピー）は平文を保存せず、`SHA-256("passwowld:v1:recovery:" || account_id (16B) || normalized_code_utf8)`（`normalized_code` は大文字化・ハイフン/空白除去）のみを `account_recovery_codes.code_hash` に保存する。検証は定数時間比較で行う。
- `SERVER_KMS_KEY_B64` は **アカウント 2FA シークレット保護専用** であり、ユーザーの Vault 暗号階層（`MK` / `AK` / `VK` / `IK`）とは完全に独立している。

---

## 11. 凍結テストベクター (Golden Vectors v1)

`crates/core-crypto/src/golden_tests.rs` にて常時検証される不変ベクター。既存 Vault との互換性を守るため、v1 においてこれらの期待値を書き換えることは禁止する。

- **入力**
  - `secret_key_raw`: `00112233445566778899aabbccddeeff`
  - `email`: `"Alice@Example.COM"`
  - `master_password`: `"correct-horse-battery-staple"`
  - `account_salt`: `102030405060708090a0b0c0d0e0f001`
  - `argon2_params` (テスト用): `memory_kib = 4096, iterations = 2, parallelism = 1`
  - `item_aad`: `vault_id = 01020304-0506-0708-090a-0b0c0d0e0f10`, `item_id = 11121314-1516-1718-191a-1b1c1d1e1f20`, `key_version = 1`, `revision = 42`
  - `vault_aad`: `vault_id = 01020304-0506-0708-090a-0b0c0d0e0f10`, `key_version = 1`, `revision = 7`
  - `wrap_aad`: `purpose = "account_key"`, `entity_id = 21222324-2526-2728-292a-2b2c2d2e2f30`, `key_version = 1`
  - `nonce`: `5a` × 24 bytes
  - `plaintext`: `"passwowld-golden-v1"`
- **期待出力（凍結）**
  - `secret_key_formatted`: `PW1-008J4C-T4ANK7-F24SN-AXWSQ-FEZW-G`
  - `master_key_hex`: `5dc3566d43f9e3a921b3781d50ec028385785f82e4bcc868ae0fc3a50bdd6cf0`
  - `opaque_password_key_hex`: `88fa208b2b1ba4d422bb61777014ddc6630f2f8824e684c8d8dfc7c37bdf7529`
  - `item_aad_hex`: `70617373776f776c643a6161643a76313a6974656d0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000001000000000000002a`
  - `vault_aad_hex`: `70617373776f776c643a6161643a76313a7661756c740102030405060708090a0b0c0d0e0f10000000010000000000000007`
  - `wrap_aad_hex`: `70617373776f776c643a6161643a76313a77726170000b6163636f756e745f6b65792122232425262728292a2b2c2d2e2f3000000001`
  - `envelope_b64`: `AVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWo6TOGhzuwnFOm5NxOh3kX2LvcBKk4hSWwv8RhyrM2qY5ZwD`


---

## v2 拡張: パスワード単体 KDF・Recovery Key・永続セッションエンベロープ

v1 の 2SKD および凍結テストベクター（`crates/core-crypto/src/golden_tests.rs`）は完全互換のまま維持しつつ、日常ログインから Secret Key を不要にする v2 を追加した。

### v2 Master Key 導出 (`derive_root_secrets_v2`)

1. `argon_salt_v2 = HKDF-SHA256(ikm = account_salt, salt = "passwowld:v2:argon-salt", info = email_norm)[0..32]`
2. `pwd_stretched = Argon2id(password = password_norm, salt = argon_salt_v2, params)`
3. `ikm = pwd_stretched`（Secret Key 不要）
4. `master_key = HKDF-SHA256(ikm, salt = "passwowld:v2:master-key", info = account_salt || email_norm)[0..32]`
5. `opaque_password_key = HKDF-SHA256(ikm, salt = "passwowld:v2:opaque-key", info = account_salt || email_norm)[0..32]`

### オプション Recovery Key (`PW1-...`) によるゼロ知識パスワード復旧

- `PW1-...` の 128-bit フォーマットおよびチェックサム検証は v1 と同一。
- **Recovery Wrapping Key**:
  `recovery_wrap_key = HKDF-SHA256(ikm = recovery_key_raw, salt = "passwowld:v2:recovery-wrap", info = account_id_bytes || account_salt)[0..32]`
- `AccountKey` を `recovery_wrap_key` と `WrapAad { purpose: "account_key_recovery", entity_id: account_id, key_version }` で XChaCha20-Poly1305 ラップして `wrapped_account_key_recovery` として保存する。
- **Recovery Key Verifier**（サーバー側定数時間照合用）:
  `verifier = HKDF-SHA256(ikm = recovery_key_raw, salt = "passwowld:v2:recovery-verifier", info = account_salt)[0..32]`
- パスワード忘却時は Recovery Key で `AccountKey` と `IdentityKeypair` をクライアント側で復号し、新しい Master Password と `account_key_version + 1` で再ラップしてサーバーへ登録する（サーバーは平文鍵を一切見ない）。

### 永続セッションエンベロープ (`SessionEnvelope`)

- 端末ローカルの 32 バイトランダム鍵 `session_key` と `WrapAad { purpose: "session_snapshot", entity_id: account_id, key_version }` を用いて `AccountKey` および `IdentityKeypair` を Rust コア内で XChaCha20-Poly1305 ラップする。
- Web / ブラウザ拡張では `session_key` と Refresh Token を非抽出 (non-extractable) な WebCrypto AES-GCM `CryptoKey` で保護して IndexedDB に格納し、auto-lock 時間内のリロード・再起動で自動アンロックする。Android では Android Keystore で同様に保護する。
