# Passwowld Android App (`apps/android`)

Kotlin + Jetpack Compose + Rust Core（`crates/bindings-uniffi` 経由）。

## 設計・セキュリティルール（`AGENTS.md` 準拠）
- 暗号処理・2SKD・TOTP・Passkey 署名・インポート・同期状態機械は Kotlin 側で重複実装せず、すべて `bindings-uniffi` 経由で Rust Core を呼び出す。
- **BiometricPrompt + Android Keystore**: 生体認証による高速ロック解除。
- **AutofillService**: アプリパッケージ名 (`androidapp://...`) およびブラウザ URL に対するインライン自動入力。
- **CredentialProviderService (Android 14+)**: Passkey (WebAuthn / FIDO2) の作成・認証（Phase 3）。
- **オフラインキャッシュ**: ローカル DB に暗号化済みエンベロープを保持し、起動時・バックグラウンドで `GET /v1/sync` を実行。
