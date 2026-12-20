# Passwowld Web Vault (`apps/web`)

React + TypeScript + Tailwind CSS（パッケージ管理: Bun）による薄い UI レイヤー。
すべての暗号化・復号・2SKD・TOTP・検索・インポート/エクスポート処理は `crates/bindings-wasm` 経由で Rust Core を呼び出す。

## 設計・セキュリティルール（`AGENTS.md` 準拠）
- TypeScript 側で独自の暗号処理・同期競合解決ロジックを実装しない。
- `MasterKey` / `AccountKey` はメモリ上のみに保持し、ロック時・アイドルタイムアウト時・タブ離脱時に解放する。
- オフライン閲覧用のローカルキャッシュは暗号化済みエンベロープのまま IndexedDB に保存する（平文保存禁止）。
- Emergency Kit（Secret Key + QR コード）は完全クライアントローカルで生成し、Master Password は絶対に含めない。

## Phase 1A MVP

Single-page app: register (with Emergency Kit + QR, print/download, explicit
"saved it" gate), login (master password + secret key via OPAQUE in WASM),
vault list / create / rename / delete, login-item list / detail / edit /
delete, delta sync (`GET /v1/sync`) with SSE push (`GET /v1/events`),
409-conflict handling that keeps local edits in the form, and an
encrypted-envelope IndexedDB cache shown after unlock while sync runs.

### Commands

```sh
bun install          # install dependencies (creates bun.lock)
bun run build:wasm   # wasm-pack build of crates/bindings-wasm into ./pkg (gitignored)
bun run dev          # Vite dev server on http://localhost:5173
bun run typecheck    # tsc --noEmit (strict)
bun run build        # typecheck + production build into dist/
```

The server URL is configurable in the UI (default `http://localhost:8080`).
Only the server URL and email are kept in `localStorage`; access/refresh
tokens live in memory only, and IndexedDB stores encrypted envelopes plus
the sync cursor — never plaintext, tokens, or keys.

### WASM boundary

`src/wasm.ts` dynamically imports `@passwowld/wasm`, which `vite.config.ts`
resolves to the wasm-pack output `pkg/passwowld_bindings_wasm.js`.
TypeScript types for that module are hand-written in
`src/wasm/passwowld_wasm.d.ts` (tsconfig `paths`); the Rust side implements
exactly that API, with JSON strings crossing the boundary and keys never
leaving WASM. If `pkg/` has not been built yet, a Vite stub module makes
`init()` throw a clear "run `bun run build:wasm`" error and the app shell
still renders with that message (restart the dev server after building).

### Layout

| File | Role |
| :--- | :--- |
| `src/App.tsx` | Screens: auth (login/register), Emergency Kit, vault/item UI |
| `src/api.ts` | `/v1/...` HTTP client, refresh-on-401, fetch-based SSE |
| `src/wasm.ts` | Typed wrapper over the WASM module (no TS crypto) |
| `src/wasm/passwowld_wasm.d.ts` | Hand-written declarations for the WASM API |
| `src/db.ts` | Raw IndexedDB cache (encrypted envelopes only) |
| `src/types.ts` | Wire DTOs mirroring `crates/core-sync` / `core-vault` |
