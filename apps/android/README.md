# Passwowld Android App (`apps/android`)

Kotlin + Jetpack Compose (Material 3) + Rust Core (`crates/bindings-uniffi` 経由)。

## 設計・セキュリティルール（`AGENTS.md` 準拠）
- **Single Source of Truth**: 暗号処理・2SKD・OPAQUE・TOTP 生成・パスワード生成・PSL URL マッチング・あいまい検索・インポート/エクスポート・同期状態機械は Kotlin 側で重複実装せず、すべて `PasswowldCoreBridge`（本番は `UniFfiCoreBridge` → `uniffi.passwowld_bindings_uniffi.*`）経由で Rust Core を呼び出す。
- **BiometricPrompt + Android Keystore**: `AES/GCM/NoPadding`（256-bit、`BIOMETRIC_STRONG` 必須、生体テンプレート変更時自動失効）による Quick Unlock エンベロープ保護。5 回連続失敗で自動ワイプし Master Password 再ログインを強制。
- **AutofillService**: ネイティブアプリ（`androidapp://<package>`）およびブラウザ / WebView（`https://<webDomain>`。既知ブラウザでは `webDomain` 不明時に `androidapp://` へフォールバックしない）に対する Android 11+ インライン候補（`InlinePresentation`）& ドロップダウン自動入力。
- **オフライン暗号化キャッシュ**: `SqliteEncryptedCacheStore` は暗号化済みエンベロープ（`vault_envelopes` / `item_envelopes`）と `sync_meta` のみを保持し、平文カラムを一切持たない。Access / Refresh Token はメモリのみ（`AtomicReference`）。
- **画面保護**: `MainActivity` で `FLAG_SECURE` を有効化し、スクリーンショット・タスクスイッチャのプレビューを遮断。クリップボードコピー時は Android 13+ で `EXTRA_IS_SENSITIVE` を付与。
- **スコープ外**: メールエイリアス機能は実装しない。
- **CredentialProviderService (Android 14+)**: Passkey (WebAuthn / FIDO2) の作成・認証は Phase 3。

## UniFFI バインディング生成
```bash
# リポジトリルートで実行
cargo build -p passwowld-bindings-uniffi
cargo run -p passwowld-bindings-uniffi --bin uniffi-bindgen -- \
  generate --library target/debug/libpasswowld_bindings_uniffi.so \
  --language kotlin \
  --out-dir apps/android/app/src/main/java
```
生成された `app/src/main/java/uniffi/` および `app/src/main/jniLibs/` は `.gitignore` 済み。

## ビルド & テスト (JDK 17 + Android SDK 35 + Gradle 8.11.1)
```bash
cd apps/android
gradle testDebugUnitTest
gradle assembleDebug
```
CI（GitHub Actions `ubuntu-latest`）では UniFFI 生成後に `gradle testDebugUnitTest` を実行する。

## 主なディレクトリ構成
- `app/src/main/java/dev/passwowld/core/` — DTO (`Models.kt`), `PasswowldCoreBridge.kt`, `UniFfiCoreBridge.kt`
- `app/src/main/java/dev/passwowld/security/` — `BiometricKeystoreManager.kt`, `BiometricUnlockCoordinator.kt`
- `app/src/main/java/dev/passwowld/data/` — `EncryptedCacheStore.kt`, `PasswowldApiClient.kt`, `SyncRepository.kt`, `SyncWorker.kt`
- `app/src/main/java/dev/passwowld/autofill/` — `AutofillStructureParser.kt`, `PasswowldAutofillService.kt`
- `app/src/main/java/dev/passwowld/ui/` — `MainActivity.kt`, `MainViewModel.kt`, Compose Material 3 各画面
- `app/src/test/java/dev/passwowld/` — JVM 単体テスト（Autofill パース、暗号化キャッシュ、生体ロックアウト、多ページ差分同期）
