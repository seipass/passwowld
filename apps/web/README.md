# Passwowld Web Vault (`apps/web`)

React + TypeScript + Tailwind CSS を用いた薄い UI レイヤー。
暗号化・復号・2SKD・TOTP・インポート処理はすべて `crates/bindings-wasm` 経由で Rust Core を呼び出す。

## 設計ルール
- ブラウザ側で独自の暗号処理を書かない。
- MasterKey / AccountKey はメモリ上のみに保持し、ロック時・タブ離脱時に解放する。
- Emergency Kit（Secret Key + QR コード）は完全クライアントローカルで生成する。
