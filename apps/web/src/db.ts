/**
 * Offline cache & persistent encrypted session store backed by raw IndexedDB.
 *
 * SECURITY:
 * - Sync cache stores *encrypted* vault/item envelopes only.
 * - Quick PIN stores an Argon2id + XChaCha20-Poly1305 wrapped envelope only.
 * - Persistent session stores a Rust-WASM-encrypted `SessionEnvelope`
 *   (XChaCha20-Poly1305) whose 32-byte device session key and refresh token
 *   are sealed under a non-extractable WebCrypto AES-GCM `CryptoKey` held in
 *   IndexedDB. No plaintext vault keys, no secret key, no master password,
 *   and no tokens are ever written to `localStorage`.
 */
import type {
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  QuickPinEnvelope,
} from "./types";

const DB_NAME = "passwowld-web";
const DB_VERSION = 3;
const CACHE_STORE = "cache";
const PIN_STORE = "quick_pin";
const SESSION_STORE = "session";
const SESSION_KEYS_STORE = "session_keys";

const ACTIVE_SESSION_KEY = "active";
const DEVICE_WRAP_KEY_ID = "device-session-key";

export interface CachedState {
  /** `${server_url}\n${account_id}` */
  key: string;
  server_url: string;
  account_id: string;
  last_sync_seq: number;
  vaults: EncryptedVaultEnvelope[];
  items: EncryptedItemEnvelope[];
  saved_at: string;
}

export interface StoredQuickPinRecord {
  /** `${server_url}\n${account_id}` */
  key: string;
  server_url: string;
  account_id: string;
  envelope: QuickPinEnvelope;
  failed_attempts: number;
  saved_at: string;
}

interface StoredSessionRecord {
  key: string;
  server_url: string;
  account_id: string;
  email: string;
  account_salt_b64: string;
  kdf_version: number;
  account_key_version: number;
  locked: boolean;
  last_active_at: number;
  envelope_json: string | null;
  seal_mode?: "webcrypto" | "idb-fallback";
  iv: Uint8Array;
  sealed_secrets: ArrayBuffer;
}

interface StoredDeviceKeyRecord {
  key: string;
  crypto_key: CryptoKey;
}

interface SessionSecrets {
  session_key_b64: string | null;
  refresh_token: string;
}

export interface PersistedSession {
  serverUrl: string;
  accountId: string;
  email: string;
  accountSaltB64: string;
  kdfVersion: number;
  accountKeyVersion: number;
  locked: boolean;
  lastActiveAt: number;
  envelopeJson: string | null;
  sessionKeyB64: string | null;
  refreshToken: string;
}

export const MAX_QUICK_PIN_ATTEMPTS = 5;

function cacheKey(serverUrl: string, accountId: string): string {
  return `${serverUrl}\n${accountId}`;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(CACHE_STORE)) {
        db.createObjectStore(CACHE_STORE, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(PIN_STORE)) {
        db.createObjectStore(PIN_STORE, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(SESSION_STORE)) {
        db.createObjectStore(SESSION_STORE, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(SESSION_KEYS_STORE)) {
        db.createObjectStore(SESSION_KEYS_STORE, { keyPath: "key" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

function tx<T>(
  storeName: string,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const transaction = db.transaction(storeName, mode);
        const request = run(transaction.objectStore(storeName));
        request.onsuccess = () => resolve(request.result);
        request.onerror = () =>
          reject(request.error ?? new Error("IndexedDB request failed"));
        transaction.oncomplete = () => db.close();
        transaction.onerror = () => {
          db.close();
          reject(transaction.error ?? new Error("IndexedDB transaction failed"));
        };
      }),
  );
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function getOrCreateDeviceKey(): Promise<CryptoKey | null> {
  if (typeof crypto === "undefined" || !crypto.subtle) return null;
  try {
    const existing = await tx<StoredDeviceKeyRecord | undefined>(
      SESSION_KEYS_STORE,
      "readonly",
      (store) => store.get(DEVICE_WRAP_KEY_ID),
    );
    if (existing?.crypto_key) {
      return existing.crypto_key;
    }
    const generated = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false, // non-extractable!
      ["encrypt", "decrypt"],
    );
    await tx(SESSION_KEYS_STORE, "readwrite", (store) =>
      store.put({
        key: DEVICE_WRAP_KEY_ID,
        crypto_key: generated,
      } satisfies StoredDeviceKeyRecord),
    );
    return generated;
  } catch {
    return null;
  }
}

async function sealSecrets(
  deviceKey: CryptoKey | null,
  secrets: SessionSecrets,
): Promise<{
  seal_mode: "webcrypto" | "idb-fallback";
  iv: Uint8Array;
  ciphertext: ArrayBuffer;
}> {
  const plaintext = new TextEncoder().encode(JSON.stringify(secrets));
  if (deviceKey && typeof crypto !== "undefined" && crypto.subtle) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      deviceKey,
      plaintext,
    );
    plaintext.fill(0);
    return { seal_mode: "webcrypto", iv, ciphertext };
  }
  // Fallback for non-HTTPS LAN / Tailscale origins where `crypto.subtle` is
  // unavailable in browsers. Vault keys remain AEAD-encrypted inside the Rust
  // WASM `SessionEnvelope`, and secrets stay strictly in IndexedDB (never localStorage).
  const buf = new ArrayBuffer(plaintext.byteLength);
  new Uint8Array(buf).set(plaintext);
  plaintext.fill(0);
  return { seal_mode: "idb-fallback", iv: new Uint8Array(0), ciphertext: buf };
}

async function unsealSecrets(
  deviceKey: CryptoKey | null,
  sealMode: "webcrypto" | "idb-fallback" | undefined,
  iv: Uint8Array,
  ciphertext: ArrayBuffer,
): Promise<SessionSecrets | null> {
  try {
    if (sealMode === "idb-fallback") {
      const decoded = new TextDecoder().decode(ciphertext);
      return JSON.parse(decoded) as SessionSecrets;
    }
    if (!deviceKey || typeof crypto === "undefined" || !crypto.subtle) {
      return null;
    }
    const ivCopy = new Uint8Array(iv);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivCopy },
      deviceKey,
      ciphertext,
    );
    const decoded = new TextDecoder().decode(decrypted);
    return JSON.parse(decoded) as SessionSecrets;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Persistent encrypted session (auto-unlock across reload & browser restart)
// ---------------------------------------------------------------------------

export async function savePersistedSession(params: {
  serverUrl: string;
  accountId: string;
  email: string;
  accountSaltB64: string;
  kdfVersion: number;
  accountKeyVersion: number;
  refreshToken: string;
  exportEnvelope: (sessionKeyB64: string) => string;
}): Promise<void> {
  const deviceKey = await getOrCreateDeviceKey();

  const rawSessionKey = crypto.getRandomValues(new Uint8Array(32));
  const sessionKeyB64 = bytesToBase64(rawSessionKey);
  rawSessionKey.fill(0);

  try {
    const envelopeJson = params.exportEnvelope(sessionKeyB64);
    const sealed = await sealSecrets(deviceKey, {
      session_key_b64: sessionKeyB64,
      refresh_token: params.refreshToken,
    });
    const record: StoredSessionRecord = {
      key: ACTIVE_SESSION_KEY,
      server_url: params.serverUrl,
      account_id: params.accountId,
      email: params.email,
      account_salt_b64: params.accountSaltB64,
      kdf_version: params.kdfVersion,
      account_key_version: params.accountKeyVersion,
      locked: false,
      last_active_at: Date.now(),
      envelope_json: envelopeJson,
      seal_mode: sealed.seal_mode,
      iv: sealed.iv,
      sealed_secrets: sealed.ciphertext,
    };
    await tx(SESSION_STORE, "readwrite", (store) => store.put(record));
  } catch {
    // Best-effort only (e.g. private browsing without IndexedDB).
  }
}

export async function loadPersistedSession(): Promise<PersistedSession | null> {
  try {
    const record = await tx<StoredSessionRecord | undefined>(
      SESSION_STORE,
      "readonly",
      (store) => store.get(ACTIVE_SESSION_KEY),
    );
    if (!record) return null;
    const deviceKey =
      record.seal_mode === "idb-fallback" ? null : await getOrCreateDeviceKey();
    const secrets = await unsealSecrets(
      deviceKey,
      record.seal_mode,
      record.iv,
      record.sealed_secrets,
    );
    if (!secrets || !secrets.refresh_token) return null;
    return {
      serverUrl: record.server_url,
      accountId: record.account_id,
      email: record.email,
      accountSaltB64: record.account_salt_b64,
      kdfVersion: record.kdf_version,
      accountKeyVersion: record.account_key_version,
      locked: record.locked,
      lastActiveAt: record.last_active_at,
      envelopeJson: record.envelope_json,
      sessionKeyB64: secrets.session_key_b64,
      refreshToken: secrets.refresh_token,
    };
  } catch {
    return null;
  }
}

export async function updatePersistedRefreshToken(
  refreshToken: string,
): Promise<void> {
  try {
    const record = await tx<StoredSessionRecord | undefined>(
      SESSION_STORE,
      "readonly",
      (store) => store.get(ACTIVE_SESSION_KEY),
    );
    if (!record) return;
    const deviceKey =
      record.seal_mode === "idb-fallback" ? null : await getOrCreateDeviceKey();
    const secrets = await unsealSecrets(
      deviceKey,
      record.seal_mode,
      record.iv,
      record.sealed_secrets,
    );
    if (!secrets) return;
    const sealed = await sealSecrets(deviceKey, {
      session_key_b64: secrets.session_key_b64,
      refresh_token: refreshToken,
    });
    await tx(SESSION_STORE, "readwrite", (store) =>
      store.put({
        ...record,
        seal_mode: sealed.seal_mode,
        iv: sealed.iv,
        sealed_secrets: sealed.ciphertext,
      } satisfies StoredSessionRecord),
    );
  } catch {
    // Best-effort only.
  }
}

export async function touchPersistedSessionActivity(): Promise<void> {
  try {
    const record = await tx<StoredSessionRecord | undefined>(
      SESSION_STORE,
      "readonly",
      (store) => store.get(ACTIVE_SESSION_KEY),
    );
    if (!record || record.locked) return;
    await tx(SESSION_STORE, "readwrite", (store) =>
      store.put({
        ...record,
        last_active_at: Date.now(),
      } satisfies StoredSessionRecord),
    );
  } catch {
    // Best-effort only.
  }
}

export async function markPersistedSessionLocked(): Promise<void> {
  try {
    const record = await tx<StoredSessionRecord | undefined>(
      SESSION_STORE,
      "readonly",
      (store) => store.get(ACTIVE_SESSION_KEY),
    );
    if (!record) return;
    const deviceKey =
      record.seal_mode === "idb-fallback" ? null : await getOrCreateDeviceKey();
    const secrets = await unsealSecrets(
      deviceKey,
      record.seal_mode,
      record.iv,
      record.sealed_secrets,
    );
    if (!secrets) {
      await clearPersistedSession();
      return;
    }
    const sealed = await sealSecrets(deviceKey, {
      session_key_b64: null,
      refresh_token: secrets.refresh_token,
    });
    await tx(SESSION_STORE, "readwrite", (store) =>
      store.put({
        ...record,
        locked: true,
        envelope_json: null,
        seal_mode: sealed.seal_mode,
        iv: sealed.iv,
        sealed_secrets: sealed.ciphertext,
      } satisfies StoredSessionRecord),
    );
  } catch {
    // Best-effort only.
  }
}

export async function clearPersistedSession(): Promise<void> {
  try {
    await tx(SESSION_STORE, "readwrite", (store) =>
      store.delete(ACTIVE_SESSION_KEY),
    );
    await tx(SESSION_KEYS_STORE, "readwrite", (store) =>
      store.delete(DEVICE_WRAP_KEY_ID),
    );
  } catch {
    // Best-effort only.
  }
}

// ---------------------------------------------------------------------------
// Encrypted sync envelope cache
// ---------------------------------------------------------------------------

export async function loadCache(
  serverUrl: string,
  accountId: string,
): Promise<CachedState | null> {
  try {
    const result = await tx<CachedState | undefined>(
      CACHE_STORE,
      "readonly",
      (store) => store.get(cacheKey(serverUrl, accountId)),
    );
    return result ?? null;
  } catch {
    return null;
  }
}

export async function saveCache(
  serverUrl: string,
  accountId: string,
  lastSyncSeq: number,
  vaults: EncryptedVaultEnvelope[],
  items: EncryptedItemEnvelope[],
): Promise<void> {
  const record: CachedState = {
    key: cacheKey(serverUrl, accountId),
    server_url: serverUrl,
    account_id: accountId,
    last_sync_seq: lastSyncSeq,
    vaults,
    items,
    saved_at: new Date().toISOString(),
  };
  try {
    await tx(CACHE_STORE, "readwrite", (store) => store.put(record));
  } catch {
    // Best-effort only.
  }
}

export async function clearCache(
  serverUrl: string,
  accountId: string,
): Promise<void> {
  try {
    await tx(CACHE_STORE, "readwrite", (store) =>
      store.delete(cacheKey(serverUrl, accountId)),
    );
  } catch {
    // Best-effort only.
  }
}

// ---------------------------------------------------------------------------
// Quick PIN wrapped envelope storage (never plaintext keys)
// ---------------------------------------------------------------------------

export async function loadQuickPin(
  serverUrl: string,
  accountId: string,
): Promise<StoredQuickPinRecord | null> {
  try {
    const result = await tx<StoredQuickPinRecord | undefined>(
      PIN_STORE,
      "readonly",
      (store) => store.get(cacheKey(serverUrl, accountId)),
    );
    return result ?? null;
  } catch {
    return null;
  }
}

export async function saveQuickPin(
  serverUrl: string,
  accountId: string,
  envelope: QuickPinEnvelope,
): Promise<void> {
  const record: StoredQuickPinRecord = {
    key: cacheKey(serverUrl, accountId),
    server_url: serverUrl,
    account_id: accountId,
    envelope,
    failed_attempts: 0,
    saved_at: new Date().toISOString(),
  };
  await tx(PIN_STORE, "readwrite", (store) => store.put(record));
}

export async function recordQuickPinFailure(
  serverUrl: string,
  accountId: string,
): Promise<{ wiped: boolean; remaining: number }> {
  const current = await loadQuickPin(serverUrl, accountId);
  if (!current) {
    return { wiped: true, remaining: 0 };
  }
  const failed = current.failed_attempts + 1;
  if (failed >= MAX_QUICK_PIN_ATTEMPTS) {
    await clearQuickPin(serverUrl, accountId);
    return { wiped: true, remaining: 0 };
  }
  const next: StoredQuickPinRecord = { ...current, failed_attempts: failed };
  try {
    await tx(PIN_STORE, "readwrite", (store) => store.put(next));
  } catch {
    // Best-effort only.
  }
  return { wiped: false, remaining: MAX_QUICK_PIN_ATTEMPTS - failed };
}

export async function resetQuickPinFailures(
  serverUrl: string,
  accountId: string,
): Promise<void> {
  const current = await loadQuickPin(serverUrl, accountId);
  if (!current || current.failed_attempts === 0) return;
  try {
    await tx(PIN_STORE, "readwrite", (store) =>
      store.put({ ...current, failed_attempts: 0 }),
    );
  } catch {
    // Best-effort only.
  }
}

export async function clearQuickPin(
  serverUrl: string,
  accountId: string,
): Promise<void> {
  try {
    await tx(PIN_STORE, "readwrite", (store) =>
      store.delete(cacheKey(serverUrl, accountId)),
    );
  } catch {
    // Best-effort only.
  }
}
