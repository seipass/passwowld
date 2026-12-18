# Passwowld Web Vault (`apps/web`)

React + TypeScript + Tailwind CSS（パッケージ管理: Bun）による薄い UI レイヤー。
すべての暗号化・復号・2SKD・TOTP・検索・インポート/エクスポート処理は `crates/bindings-wasm` 経由で Rust Core を呼び出す。

## 設計・セキュリティルール（`AGENTS.md` 準拠）
- TypeScript 側で独自の暗号処理・同期競合解決ロジックを実装しない。
- `MasterKey` / `AccountKey` はメモリ上のみに保持し、ロック時・アイドルタイムアウト時・タブ離脱時に解放する。
- オフライン閲覧用のローカルキャッシュは暗号化済みエンベロープのまま IndexedDB に保存する（平文保存禁止）。
- Emergency Kit（Secret Key + QR コード）は完全クライアントローカルで生成し、Master Password は絶対に含めない。
