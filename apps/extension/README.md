# Passwowld Browser Extension (`apps/extension`)

WXT + React + TypeScript + Manifest V3（Chrome / Firefox 両対応、パッケージ管理: Bun）。

## セキュリティ境界（厳守）
- WASM の実行・復号処理・鍵保持・`SyncState` は **Background Service Worker (`src/background/`) に完全隔離**する。Content Script および Popup UI から `@passwowld/wasm`・`src/wasm/`・`src/background/`・`indexedDB` を import しない。
- Content Script へマスター鍵・Account Key・Vault Key・Item Key・Vault 全体を渡してはならない。
  - `GET_ORIGIN_MATCHES`: `sender.url` / `sender.tab.url` のオリジンに厳密一致したサマリー（`{ itemId, vaultId, title, username, hasTotp }`）のみ返す。
  - `GET_FILL_CREDENTIAL`: 要求された `itemId` が送信元オリジンに一致することを Background 側で再検証したうえで、`{ username, password, totpCode? }` の 1 件のみ返す（クロスオリジン要求は `ORIGIN_MISMATCH` で拒否）。
  - `SEARCH_PALETTE`: WASM 側の Fuzzy 検索結果から平文パスワード・TOTP シークレットを除外したサマリーのみ返す。コピーは `COPY_FIELD` で 1 フィールドのみ取得し、30 秒後にクリップボードを自動クリアする。
- インラインオートフィル UI・保存/更新バナー・クイックコマンドパレット（`Cmd/Ctrl + K` / `Alt+Shift+K`）はすべて **Closed Shadow DOM**（`attachShadow({ mode: "closed" })`）内に描画し、ページ側 CSS / JS からの干渉・読み取りを防ぐ。
- オフラインキャッシュ（`src/background/db.ts`）はサーバー暗号化済みエンベロープ＋`last_sync_seq`（および任意の Quick PIN ラップ済みエンベロープ）のみを IndexedDB に保持する。Access/Refresh Token はメモリのみに保持する。

## コマンド

```bash
bun install                 # 依存インストール
bun run build:wasm          # Rust bindings-wasm を pkg/ へビルド（wasm-pack 必須）
bun run typecheck           # wxt prepare && tsc --noEmit
bun test                    # セキュリティ境界テスト & 静的隔離チェック
bun run build               # Chrome MV3 ビルド (.output/chrome-mv3/)
bun run build:firefox       # Firefox MV3 ビルド (.output/firefox-mv3/)
bunx playwright install chromium
bun run test:e2e            # DOM フィクスチャ Playwright E2E テスト
```

## DOM フィクスチャテスト (`tests/fixtures/`)
フォーム検知・自動入力・Closed Shadow DOM 隔離・誤爆防止を回帰検証するため、匿名化 HTML を `tests/fixtures/` に配置し、`tests/e2e/autofill.spec.ts` で実ヘッドレス Chromium テストを実行する。
