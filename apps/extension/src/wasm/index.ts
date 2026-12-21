/**
 * Background-only WASM bridge for `apps/extension`.
 *
 * SECURITY: Never import this module from `src/content/` or `entrypoints/popup/`.
 * All cryptography, TOTP generation, password generation, PSL URL matching,
 * and fuzzy search execute exclusively inside Rust WASM in the Background
 * Service Worker.
 */
import { browser } from "wxt/browser";
import type { PasswowldClient } from "@passwowld/wasm";
import type {
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  GeneratedSecretResult,
  ItemData,
  PasskeyAssertionRequest,
  PasskeyAssertionResult,
  PasskeyCreateRequest,
  PasskeyCreateResult,
  PasskeyCredential,
  PassphraseOptions,
  PasswordOptions,
  SearchHit,
  TotpCodeResult,
  TotpConfig,
  VaultMetadata,
} from "../shared/types";

type WasmModule = typeof import("@passwowld/wasm");

export class WasmNotBuiltError extends Error {
  constructor(cause: unknown) {
    super(
      "The Passwowld WASM module is not built yet. " +
        "Run `bun run build:wasm` in apps/extension (requires wasm-pack), then reload.",
    );
    this.name = "WasmNotBuiltError";
    this.cause = cause;
  }
}

let modulePromise: Promise<WasmModule> | null = null;
let clientInstance: PasswowldClient | null = null;

async function loadModule(): Promise<WasmModule> {
  if (!modulePromise) {
    modulePromise = (async () => {
      let mod: WasmModule;
      try {
        mod = await import("@passwowld/wasm");
        const wasmUrl =
          typeof browser?.runtime?.getURL === "function"
            ? browser.runtime.getURL("/passwowld_bindings_wasm_bg.wasm" as never)
            : undefined;
        await (wasmUrl
          ? (mod.default as (input?: unknown) => Promise<unknown>)({
              module_or_path: wasmUrl,
            })
          : mod.default());
      } catch (err) {
        modulePromise = null;
        throw new WasmNotBuiltError(err);
      }
      return mod;
    })();
  }
  return modulePromise;
}

export async function loadWasm(): Promise<WasmModule> {
  return loadModule();
}

export async function getClient(): Promise<PasswowldClient> {
  const mod = await loadModule();
  if (!clientInstance) {
    clientInstance = new mod.PasswowldClient();
  }
  return clientInstance;
}

export async function validateSecretKey(input: string): Promise<boolean> {
  const mod = await loadModule();
  return mod.validate_secret_key(input);
}

export async function generateTotp(
  config: TotpConfig,
  unixSeconds: number,
): Promise<TotpCodeResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.generate_totp(JSON.stringify(config), unixSeconds),
  ) as TotpCodeResult;
}

export async function generatePassword(
  options: PasswordOptions,
): Promise<GeneratedSecretResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.generate_password(JSON.stringify(options)),
  ) as GeneratedSecretResult;
}

export async function generatePassphrase(
  options: PassphraseOptions,
): Promise<GeneratedSecretResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.generate_passphrase(JSON.stringify(options)),
  ) as GeneratedSecretResult;
}

export async function matchItemsForUri(
  items: ItemData[],
  targetUri: string,
): Promise<ItemData[]> {
  const mod = await loadModule();
  return JSON.parse(
    mod.match_items_for_uri(JSON.stringify(items), targetUri),
  ) as ItemData[];
}

export async function searchItems(
  items: ItemData[],
  query: string,
  includeSecrets = false,
): Promise<SearchHit[]> {
  const mod = await loadModule();
  return JSON.parse(
    mod.search_items(JSON.stringify(items), query, includeSecrets),
  ) as SearchHit[];
}

export function decryptVault(
  client: PasswowldClient,
  envelope: EncryptedVaultEnvelope,
): VaultMetadata {
  return JSON.parse(
    client.decrypt_vault(JSON.stringify(envelope)),
  ) as VaultMetadata;
}

export function decryptItem(
  client: PasswowldClient,
  envelope: EncryptedItemEnvelope,
  wrappedVaultKeyB64: string,
): ItemData {
  return JSON.parse(
    client.decrypt_item(JSON.stringify(envelope), wrappedVaultKeyB64),
  ) as ItemData;
}

export async function createPasskey(
  request: PasskeyCreateRequest,
): Promise<PasskeyCreateResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.create_passkey(JSON.stringify(request)),
  ) as PasskeyCreateResult;
}

export async function signPasskeyAssertion(
  passkey: PasskeyCredential,
  request: PasskeyAssertionRequest,
): Promise<PasskeyAssertionResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.sign_passkey_assertion(JSON.stringify(passkey), JSON.stringify(request)),
  ) as PasskeyAssertionResult;
}

export async function verifyPasskeyAssertion(
  publicKeyOrAttestationB64Url: string,
  rpId: string,
  challengeB64Url: string,
  origin: string,
  assertion: PasskeyAssertionResult,
): Promise<void> {
  const mod = await loadModule();
  mod.verify_passkey_assertion(
    publicKeyOrAttestationB64Url,
    rpId,
    challengeB64Url,
    origin,
    JSON.stringify(assertion),
  );
}

export function nowRfc3339(): string {
  return new Date().toISOString();
}
