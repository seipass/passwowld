/**
 * Typed wrapper around the Rust `bindings-wasm` module.
 *
 * The generated module lives in `apps/web/pkg/` (gitignored) and is built
 * with `bun run build:wasm`. It is loaded lazily via dynamic import so the
 * app shell still renders — with a clear error — when pkg/ is absent.
 *
 * NO crypto, TOTP, generator, URL-matching, fuzzy-search, or import/export
 * parsing logic exists in TypeScript: every operation is delegated to the
 * WASM module, and keys never leave it.
 */
import type { PasswowldClient } from "@passwowld/wasm";
import type {
  AttachmentUploadRequest,
  EmergencyKit,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  EntropyReport,
  ExportFormatId,
  GeneratedSecretResult,
  HibpPrefixSuffix,
  ImportFormatId,
  ImportResult,
  ItemData,
  ItemRevisionEnvelope,
  ParsedOtpAuth,
  PasskeyAssertionRequest,
  PasskeyAssertionResult,
  PasskeyCreateRequest,
  PasskeyCreateResult,
  PasskeyCredential,
  PasskeySignOutput,
  PassphraseOptions,
  PasswordOptions,
  RotateVaultKeyRequest,
  RotationRecipientInput,
  SearchHit,
  TotpCodeResult,
  TotpConfig,
  VaultMetadata,
  WatchtowerReport,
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

export async function computeRecoveryVerifier(
  recoveryKey: string,
  accountSaltB64: string,
): Promise<string> {
  const mod = await loadModule();
  return mod.compute_recovery_verifier(recoveryKey, accountSaltB64);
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

// ---------------------------------------------------------------------------
// Phase 1B Rust engine wrappers (all logic executes inside WASM)
// ---------------------------------------------------------------------------

export async function generateTotp(
  config: TotpConfig,
  unixSeconds: number,
): Promise<TotpCodeResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.generate_totp(JSON.stringify(config), unixSeconds),
  ) as TotpCodeResult;
}

export async function parseOtpAuthUri(input: string): Promise<ParsedOtpAuth> {
  const mod = await loadModule();
  return JSON.parse(mod.parse_otpauth_uri(input)) as ParsedOtpAuth;
}

export async function parseTotpInput(input: string): Promise<TotpConfig> {
  const mod = await loadModule();
  return JSON.parse(mod.parse_totp_input(input)) as TotpConfig;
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

export async function estimateEntropy(
  password: string,
): Promise<EntropyReport> {
  const mod = await loadModule();
  return JSON.parse(mod.estimate_entropy(password)) as EntropyReport;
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

export async function importVaultData(
  format: ImportFormatId,
  bytes: Uint8Array,
  password?: string,
): Promise<ImportResult> {
  const mod = await loadModule();
  return JSON.parse(
    mod.import_vault_data(format, bytes, password ?? null),
  ) as ImportResult;
}

export async function exportVaultData(
  format: ExportFormatId,
  vaults: VaultMetadata[],
  items: ItemData[],
  password?: string,
): Promise<Uint8Array> {
  const mod = await loadModule();
  return mod.export_vault_data(
    format,
    JSON.stringify(vaults),
    JSON.stringify(items),
    password ?? null,
  );
}

// ---------------------------------------------------------------------------
// Client envelope helpers
// ---------------------------------------------------------------------------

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

export function decryptItemRevision(
  client: PasswowldClient,
  vaultId: string,
  revisionEnvelope: ItemRevisionEnvelope,
  wrappedVaultKeyB64?: string,
): ItemData {
  return JSON.parse(
    client.decrypt_item_revision(
      vaultId,
      JSON.stringify(revisionEnvelope),
      wrappedVaultKeyB64 ?? null,
    ),
  ) as ItemData;
}

// ---------------------------------------------------------------------------
// Phase 3 Rust engine wrappers (Passkey, Watchtower, Sharing, Attachments)
// ---------------------------------------------------------------------------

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
): Promise<PasskeySignOutput> {
  const mod = await loadModule();
  return JSON.parse(
    mod.sign_passkey_assertion(JSON.stringify(passkey), JSON.stringify(request)),
  ) as PasskeySignOutput;
}

export async function verifyPasskeyAssertion(
  publicKeyOrAttestationB64url: string,
  rpId: string,
  challengeB64url: string,
  origin: string,
  assertion: PasskeyAssertionResult,
): Promise<void> {
  const mod = await loadModule();
  mod.verify_passkey_assertion(
    publicKeyOrAttestationB64url,
    rpId,
    challengeB64url,
    origin,
    JSON.stringify(assertion),
  );
}

export async function hibpSha1PrefixSuffix(
  password: string,
): Promise<HibpPrefixSuffix> {
  const mod = await loadModule();
  return JSON.parse(mod.hibp_sha1_prefix_suffix(password)) as HibpPrefixSuffix;
}

export async function parseHibpRangeResponse(
  suffix: string,
  responseBody: string,
): Promise<number> {
  const mod = await loadModule();
  return Number(mod.parse_hibp_range_response(suffix, responseBody));
}

export async function analyzeVaultHealth(
  items: ItemData[],
  nowRfc3339Str: string,
  breachedCounts: Record<string, number> = {},
): Promise<WatchtowerReport> {
  const mod = await loadModule();
  return JSON.parse(
    mod.analyze_vault_health(
      JSON.stringify(items),
      nowRfc3339Str,
      JSON.stringify(breachedCounts),
    ),
  ) as WatchtowerReport;
}

export function sealVaultKeyForRecipient(
  client: PasswowldClient,
  vaultId: string,
  recipientX25519PubB64: string,
  keyVersion: number,
): string {
  return client.seal_vault_key_for_recipient(
    vaultId,
    recipientX25519PubB64,
    keyVersion,
  );
}

export function prepareVaultKeyRotation(
  client: PasswowldClient,
  vaultId: string,
  vaultMetadata: VaultMetadata,
  newKeyVersion: number,
  expectedRevision: number,
  recipients: RotationRecipientInput[],
): RotateVaultKeyRequest {
  return JSON.parse(
    client.prepare_vault_key_rotation(
      vaultId,
      JSON.stringify(vaultMetadata),
      newKeyVersion,
      expectedRevision,
      JSON.stringify(recipients),
    ),
  ) as RotateVaultKeyRequest;
}

export function confirmVaultKeyRotation(
  client: PasswowldClient,
  vaultId: string,
  newKeyVersion: number,
): void {
  client.confirm_vault_key_rotation(vaultId, newKeyVersion);
}

export function encryptAttachment(
  client: PasswowldClient,
  vaultId: string,
  itemId: string,
  wrappedItemKeyB64: string,
  attachmentId: string,
  keyVersion: number,
  plaintext: Uint8Array,
): AttachmentUploadRequest {
  return JSON.parse(
    client.encrypt_attachment(
      vaultId,
      itemId,
      wrappedItemKeyB64,
      attachmentId,
      keyVersion,
      plaintext,
    ),
  ) as AttachmentUploadRequest;
}

export function decryptAttachment(
  client: PasswowldClient,
  vaultId: string,
  itemId: string,
  wrappedItemKeyB64: string,
  attachmentId: string,
  keyVersion: number,
  ciphertextB64: string,
  expectedSha256B64: string,
): Uint8Array {
  return client.decrypt_attachment(
    vaultId,
    itemId,
    wrappedItemKeyB64,
    attachmentId,
    keyVersion,
    ciphertextB64,
    expectedSha256B64,
  );
}

/** Current time as an RFC 3339 UTC string, as expected by the WASM API. */
export function nowRfc3339(): string {
  return new Date().toISOString();
}
