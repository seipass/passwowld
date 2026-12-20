/**
 * Encrypted offline cache backed by IndexedDB in the Background Service Worker.
 *
 * SECURITY INVARIANT:
 * - Stores ONLY server-encrypted vault/item envelopes, `last_sync_seq`,
 *   non-secret account pointer metadata, and an optional Quick PIN-wrapped
 *   account key envelope.
 * - NEVER stores plaintext passwords, decrypted items, unwrapped keys,
 *   access/refresh tokens, Secret Key, or Master Password.
 */
import type {
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  QuickPinEnvelope,
} from "../shared/types";

const DB_NAME = "passwowld-extension";
const DB_VERSION = 1;
const CACHE_STORE = "cache";
const PIN_STORE = "quick_pin";
const META_STORE = "meta";

const ACTIVE_ACCOUNT_KEY = "active_account";

export interface CachedState {
  key: string;
  server_url: string;
  account_id: string;
  last_sync_seq: number;
  vaults: EncryptedVaultEnvelope[];
  items: EncryptedItemEnvelope[];
  saved_at: string;
}

export interface StoredQuickPinRecord {
  key: string;
  server_url: string;
  account_id: string;
  envelope: QuickPinEnvelope;
  failed_attempts: number;
  saved_at: string;
}

export interface ActiveAccountMeta {
  server_url: string;
  account_id: string;
  account_email: string;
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
      if (!db.objectStoreNames.contains(META_STORE)) {
        db.createObjectStore(META_STORE);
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

export async function loadActiveAccount(): Promise<ActiveAccountMeta | null> {
  try {
    const result = await tx<ActiveAccountMeta | undefined>(
      META_STORE,
      "readonly",
      (store) => store.get(ACTIVE_ACCOUNT_KEY),
    );
    return result ?? null;
  } catch {
    return null;
  }
}

export async function saveActiveAccount(meta: ActiveAccountMeta): Promise<void> {
  try {
    await tx(META_STORE, "readwrite", (store) =>
      store.put(meta, ACTIVE_ACCOUNT_KEY),
    );
  } catch {
    // Best-effort persistence.
  }
}

export async function clearActiveAccount(): Promise<void> {
  try {
    await tx(META_STORE, "readwrite", (store) =>
      store.delete(ACTIVE_ACCOUNT_KEY),
    );
  } catch {
    // Best-effort cleanup.
  }
}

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
    // Best-effort persistence.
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
    // Best-effort cleanup.
  }
}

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
    // Best-effort cleanup.
  }
}
