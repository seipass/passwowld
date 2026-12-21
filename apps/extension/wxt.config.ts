import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "wxt";
import type { Plugin } from "vite";

// Same resolution strategy as apps/web/vite.config.ts:
// "@passwowld/wasm" resolves to pkg/passwowld_bindings_wasm.js when built via
// `bun run build:wasm`, and to a clear error-throwing stub otherwise so the
// extension builds cleanly in fresh checkouts and CI without wasm-pack output.
const wasmEntry = fileURLToPath(
  new URL("./pkg/passwowld_bindings_wasm.js", import.meta.url),
);
const wasmBgFileName = "passwowld_bindings_wasm_bg.wasm";
const wasmBgEntry = fileURLToPath(
  new URL(`./pkg/${wasmBgFileName}`, import.meta.url),
);

const STUB_ID = "\0passwowld-wasm-stub";
const STUB_MESSAGE =
  "The Passwowld WASM module is not built yet. " +
  "Run `bun run build:wasm` in apps/extension (requires wasm-pack), then reload.";

const WASM_URL_EXPR_RE =
  /new URL\(\s*['"]passwowld_bindings_wasm_bg\.wasm['"]\s*,\s*import\.meta\.url\s*\)/g;
const RUNTIME_WASM_URL_EXPR =
  `(globalThis.browser?.runtime?.getURL?.(${JSON.stringify(wasmBgFileName)}) ?? ` +
  `globalThis.chrome?.runtime?.getURL?.(${JSON.stringify(wasmBgFileName)}))`;

function wasmStubPlugin(): Plugin {
  return {
    name: "passwowld-wasm-stub",
    enforce: "pre",
    resolveId(id) {
      if (id !== "@passwowld/wasm") return null;
      return existsSync(wasmEntry) ? wasmEntry : STUB_ID;
    },
    transform(code, id) {
      const cleanId = id.split("?", 1)[0];
      if (cleanId !== wasmEntry || !existsSync(wasmBgEntry)) return null;
      // WXT builds the MV3 background script in Vite `lib` (IIFE) mode, which
      // forces `new URL('*.wasm', import.meta.url)` to be inlined as a huge
      // base64 data: URI instead of emitting a real `.wasm` asset file.
      // Rewrite the default fallback to runtime.getURL(...) and copy the real
      // binary via WXT's `build:publicAssets` hook below.
      const next = code.replace(WASM_URL_EXPR_RE, RUNTIME_WASM_URL_EXPR);
      if (next === code) return null;
      return {
        code: next,
        map: null,
      };
    },
    load(id) {
      if (id !== STUB_ID) return null;
      const thrower = `() => { throw new Error(${JSON.stringify(STUB_MESSAGE)}); }`;
      return [
        `export default async function init() { throw new Error(${JSON.stringify(STUB_MESSAGE)}); }`,
        `export const vault_schema_version = ${thrower};`,
        `export const sync_protocol_version = ${thrower};`,
        `export const generate_secret_key = ${thrower};`,
        `export const validate_secret_key = ${thrower};`,
        `export const emergency_kit_json = ${thrower};`,
        `export const generate_totp = ${thrower};`,
        `export const parse_otpauth_uri = ${thrower};`,
        `export const parse_totp_input = ${thrower};`,
        `export const generate_password = ${thrower};`,
        `export const generate_passphrase = ${thrower};`,
        `export const estimate_entropy = ${thrower};`,
        `export const match_items_for_uri = ${thrower};`,
        `export const search_items = ${thrower};`,
        `export const import_vault_data = ${thrower};`,
        `export const export_vault_data = ${thrower};`,
        `export const create_passkey = ${thrower};`,
        `export const sign_passkey_assertion = ${thrower};`,
        `export const verify_passkey_assertion = ${thrower};`,
        `export class PasswowldClient { constructor() { throw new Error(${JSON.stringify(STUB_MESSAGE)}); } }`,
      ].join("\n");
    },
  };
}

export default defineConfig({
  modules: ["@wxt-dev/module-react"],
  hooks: {
    "build:publicAssets": (_wxt, files) => {
      if (existsSync(wasmBgEntry)) {
        files.push({
          absoluteSrc: wasmBgEntry,
          relativeDest: wasmBgFileName,
        });
      }
    },
  },
  vite: () => ({
    plugins: [wasmStubPlugin()],
  }),
  manifest: ({ browser }) => ({
    name: "Passwowld",
    description:
      "Self-hosted zero-knowledge password manager with Closed Shadow DOM autofill.",
    version: "0.1.0",
    icons: {
      16: "icon/16.png",
      32: "icon/32.png",
      48: "icon/48.png",
      128: "icon/128.png",
    },
    action: {
      default_title: "Passwowld",
      default_icon: {
        16: "icon/16.png",
        32: "icon/32.png",
        48: "icon/48.png",
        128: "icon/128.png",
      },
    },
    // Minimal permissions required for background sync, auto-lock alarms,
    // current-tab origin matching, and clipboard auto-clear.
    permissions: ["storage", "alarms", "activeTab", "clipboardWrite"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    optional_host_permissions: ["https://*/*", "http://*/*"],
    commands: {
      "open-command-palette": {
        suggested_key: {
          default: "Alt+Shift+K",
          mac: "Alt+Shift+K",
        },
        description: "Open the Passwowld Quick Command Palette",
      },
      "lock-vault": {
        suggested_key: {
          default: "Alt+Shift+L",
          mac: "Alt+Shift+L",
        },
        description: "Lock the Passwowld vault immediately",
      },
    },
    content_security_policy: {
      // Allow WebAssembly ONLY inside extension pages / background worker.
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
    ...(browser === "firefox"
      ? {
          browser_specific_settings: {
            gecko: {
              id: "extension@passwowld.local",
              strict_min_version: "121.0",
            },
          },
        }
      : {}),
  }),
});
