# Passwowld Android App (`apps/android`)

Kotlin + Jetpack Compose + Rust Core (`crates/bindings-uniffi` 経由)。

## ネイティブ統合ターゲット
- **BiometricPrompt + Android Keystore**: 生体認証による高速ロック解除。
- **AutofillService**: アプリパッケージ名 (`androidapp://...`) およびブラウザ URL に対するインライン自動入力。
- **CredentialProviderService (Android 14+)**: Passkey (WebAuthn / FIDO2) の作成・認証。
- **オフラインキャッシュ**: ローカル DB に暗号化済みエンベロープを保持し、起動時・バックグラウンドで `GET /v1/sync` を実行。
