/**
 * Offline cache backed by raw IndexedDB (no dependency).
 *
 * SECURITY: only *encrypted* envelopes are stored, plus the sync cursor,
 * account id and server URL. No plaintext, no tokens, no keys, no secret
 * key, no master password — ever.
 */
import type {
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
} from "./types";

const DB_NAME = "passwowld-web";
const DB_VERSION = 1;
const STORE = "cache";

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

function cacheKey(serverUrl: string, accountId: string): string {
  return `${serverUrl}\n${accountId}`;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) {
        db.createObjectStore(STORE, { keyPath: "key" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

function tx<T>(
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const transaction = db.transaction(STORE, mode);
        const request = run(transaction.objectStore(STORE));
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

export async function loadCache(
  serverUrl: string,
  accountId: string,
): Promise<CachedState | null> {
  try {
    const result = await tx<CachedState | undefined>("readonly", (store) =>
      store.get(cacheKey(serverUrl, accountId)),
    );
    return result ?? null;
  } catch {
    // Cache is best-effort; a broken cache must not block login.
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
    await tx("readwrite", (store) => store.put(record));
  } catch {
    // Best-effort only.
  }
}

export async function clearCache(
  serverUrl: string,
  accountId: string,
): Promise<void> {
  try {
    await tx("readwrite", (store) => store.delete(cacheKey(serverUrl, accountId)));
  } catch {
    // Best-effort only.
  }
}
