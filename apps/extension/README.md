# Passwowld Browser Extension (`apps/extension`)

WXT + React + TypeScript + Manifest V3（Chrome / Firefox 両対応、パッケージ管理: Bun）。

## セキュリティ境界（厳守）
- WASM の実行・復号処理・鍵保持は **Background Service Worker（または Offscreen Document）に完全隔離**する。
- Content Script へマスター鍵・Account Key・Vault 全体を渡してはならない。現在ページのオリジンに厳密一致した 1 件（またはユーザーが明示選択した 1 件）の資格情報のみを渡す。
- インラインオートフィル UI は **Closed Shadow DOM** 内に描画し、ページ側 CSS / JS からの干渉・読み取りを防ぐ。
- ローカルキャッシュは暗号化済みエンベロープのまま IndexedDB に保持し、ロック解除時は 0ms で候補提示できるようにする。

## DOM フィクスチャテスト (`tests/fixtures/`)
フォーム検知・自動入力・保存ポップアップの精度を 1Password 級に育てるため、特殊なログイン画面（2 段階ログイン、SPA、iframe、Shadow DOM、日本の EC / 銀行サイト等）の匿名化 HTML を `tests/fixtures/` に蓄積し、Playwright で回帰テストを自動実行する。
