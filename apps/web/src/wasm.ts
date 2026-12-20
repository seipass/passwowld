/**
 * Typed wrapper around the Rust `bindings-wasm` module.
 *
 * The generated module lives in `apps/web/pkg/` (gitignored) and is built
 * with `bun run build:wasm`. It is loaded lazily via dynamic import so the
 * app shell still renders — with a clear error — when pkg/ is absent.
 *
 * NO crypto logic exists in TypeScript: every cryptographic operation is
 * delegated to the WASM module, and keys never leave it.
 */
import type { PasswowldClient } from "@passwowld/wasm";
import type {
  EmergencyKit,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  ItemData,
  VaultMetadata,
} from "./types";

type WasmModule = typeof import("@passwowld/wasm");

export class WasmNotBuiltError extends Error {
  constructor(cause: unknown) {
    super(
      "The Passwowld WASM module is not built yet. " +
        "Run `bun run build:wasm` in apps/web (requires wasm-pack), then reload.",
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
        await mod.default();
      } catch (err) {
        modulePromise = null;
        throw new WasmNotBuiltError(err);
      }
      return mod;
    })();
  }
  return modulePromise;
}

/** Load (once) and initialize the WASM module. */
export async function loadWasm(): Promise<WasmModule> {
  return loadModule();
}

/** The single shared client; key material lives inside it, in WASM only. */
export async function getClient(): Promise<PasswowldClient> {
  const mod = await loadModule();
  if (!clientInstance) {
    clientInstance = new mod.PasswowldClient();
  }
  return clientInstance;
}

export async function generateSecretKey(): Promise<string> {
  const mod = await loadModule();
  return mod.generate_secret_key();
}

export async function validateSecretKey(input: string): Promise<boolean> {
  const mod = await loadModule();
  return mod.validate_secret_key(input);
}

export async function buildEmergencyKit(
  serverUrl: string,
  email: string,
  secretKey: string,
): Promise<EmergencyKit> {
  const mod = await loadModule();
  return JSON.parse(
    mod.emergency_kit_json(serverUrl, email, secretKey),
  ) as EmergencyKit;
}

/** Parse a JSON string returned by the WASM client into a request body. */
export function parseWasmJson<T>(json: string): T {
  return JSON.parse(json) as T;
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

/** Current time as an RFC 3339 UTC string, as expected by the WASM API. */
export function nowRfc3339(): string {
  return new Date().toISOString();
}
