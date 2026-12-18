# ROADMAP.md — 開発ロードマップ & 1Password 級 UX 設計

メールエイリアスを除き、**Proton Pass レベルの全機能**と **1Password 級の操作感**を 3 フェーズで段階的に達成する。

---

## Phase 1: 暗号コア & セルフホスト基盤（現在着手）
- [x] Monorepo 骨格、`AGENTS.md`、`SPEC/` 仕様書、`scripts/verify-all.sh`
- [x] `core-crypto` 基盤（Secret Key 生成・パース、2SKD、XChaCha20-Poly1305、Canonical AAD、鍵ラップ、テストベクター）
- [ ] `core-crypto`: OPAQUE PAKE クライアント/サーバー統合、X25519/Ed25519 共有鍵交換、Emergency Kit 生成データ
- [ ] `core-vault`: TOTP (RFC 6238) 生成、パスワード/パスフレーズ生成器 & エントロピー計算、URL (PSL) マッチャー、他社インポーター（1Password `.1pux` / Bitwarden `.json` / Proton Pass `.json` / CSV）
- [ ] `server`: PostgreSQL マイグレーション完備、OPAQUE 認証、JWT + Refresh Token ローテーション、差分同期 `GET /v1/sync`、SSE `/v1/events`、アイテム CRUD + 楽観的ロック
- [ ] `apps/web`: 最小限かつ高速な Web Vault（セットアップ・ログイン・Vault 一覧・編集・インポート・Emergency Kit 出力）

## Phase 2: 実用フェーズ（1Password 級 UX の中核）
- [ ] `apps/extension` (WXT + React + Manifest V3):
  - **セキュリティ境界**: Background/Offscreen 側に WASM と復号鍵を完全隔離。Content Script には選択された 1 件のみ送信。
  - **インラインオートフィル**: 入力欄右端のアイコン + キーボード操作（`↑`/`↓`/`Enter`）で完結するポップオーバー（Shadow DOM でページ CSS から隔離）。
  - **フォーム検知 & 保存ポップアップ**: 2 段階ログイン・SPA 遷移・iframe・Shadow DOM 対応。Playwright + `apps/extension/tests/fixtures/` の匿名化 DOM テスト群で精度を継続強化。
  - **クイックパレット (`Cmd/Ctrl + K`)**: 検索・即時コピー・TOTP コピー・自動クリップボードクリア（30 秒カウントダウン）。
- [ ] `apps/android` (Kotlin + Jetpack Compose + UniFFI):
  - BiometricPrompt（Android Keystore 連携）による生体認証ロック解除。
  - `AutofillService`（インライン候補表示・アプリパッケージ名マッチング）。
  - オフラインローカルキャッシュとバックグラウンド差分同期。

## Phase 3: 完成形（Proton Pass 到達点）
- [ ] **Passkey (WebAuthn / FIDO2)**:
  - `core-vault`: CBOR / COSE (ES256 / EdDSA) 署名エンジン。
  - ブラウザ拡張機能: `navigator.credentials.create` / `get` フック。
  - Android 14+: `CredentialProviderService` (Credential Manager API) 実装。
- [ ] **Vault 共有**: X25519 公開鍵暗号によるユーザー間 Vault 共有（権限: Owner / Editor / Viewer）。
- [ ] **セキュリティ監視**:
  - Have I Been Pwned (HIBP) k-Anonymity API によるパスワード漏洩チェック。
  - 使い回し・弱いパスワード・2FA 未設定・期限切れカードの健全性レポート (Watchtower 相当)。
- [ ] **KeePass `.kdbx` 対応** & **Docker ワンコマンドセルフホストリリース整備**。
