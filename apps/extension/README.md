# Passwowld Browser Extension (`apps/extension`)

WXT + React + Manifest V3（Chrome / Firefox 両対応）。

## セキュリティ境界（厳守）
- WASM の実行・復号処理・鍵保持は **Background Service Worker（または Offscreen Document）に完全隔離**する。
- Content Script には現在ページのオリジンに厳密一致した 1 件（またはユーザーが明示選択した 1 件）の資格情報のみを渡す。
- インラインオートフィル UI は **Closed Shadow DOM** 内に描画し、ページ側 CSS / JS からの干渉を防ぐ。

## DOM フィクスチャテスト (`tests/fixtures/`)
フォーム検知・自動入力・保存ポップアップの精度を 1Password 級に育てるため、特殊なログイン画面（2 段階ログイン、SPA、iframe、Shadow DOM、日本の EC / 銀行サイト等）の匿名化 HTML を `tests/fixtures/` に蓄積し、Playwright で回帰テストを自動実行する。
