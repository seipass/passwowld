/**
 * Background Service Worker vault orchestrator.
 *
 * SECURITY:
 * - Owns the single WASM `PasswowldClient` instance (keys never leave WASM).
 * - Decrypted items stay strictly in background memory and are zeroed/cleared
 *   on lock or auto-lock timeout.
 * - Offline persistence (`db.ts`) stores ONLY server-encrypted envelopes and
 *   optional Quick PIN-wrapped key envelopes.
 * - Access/refresh tokens live strictly in memory inside `ExtensionApiClient`.
 */
import type { PasswowldClient } from "@passwowld/wasm";
import type {
  CopyableField,
  FillCredential,
  OriginMatchSummary,
  PaletteSearchSummary,
  PasskeyCreatePublicResponse,
  PasskeyGetPublicResponse,
  PasskeySummary,
  PopupExtraCopyField,
  PopupItemDetail,
  PopupItemSummary,
  PopupVaultSummary,
  SaveCandidateResult,
} from "../shared/messages";
import type {
  AuthenticatedLoginResponse,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  GeneratedSecretResult,
  ItemData,
  LoginItemKind,
  PasskeyAlgorithm,
  PasswordOptions,
  QuickPinEnvelope,
  SyncStatus,
  VaultMetadata,
} from "../shared/types";
import {
  createPasskey as wasmCreatePasskey,
  decryptItem,
  decryptVault,
  generatePassword as wasmGeneratePassword,
  generateTotp as wasmGenerateTotp,
  getClient,
  matchItemsForUri as wasmMatchItemsForUri,
  nowRfc3339,
  searchItems as wasmSearchItems,
  signPasskeyAssertion as wasmSignPasskeyAssertion,
} from "../wasm";
import { ExtensionApiClient } from "./api";
import {
  clearActiveAccount,
  clearCache,
  clearPersistedSession,
  clearQuickPin,
  loadActiveAccount,
  loadCache,
  loadPersistedSession,
  loadQuickPin,
  markPersistedSessionLocked,
  recordQuickPinFailure,
  resetQuickPinFailures,
  saveActiveAccount,
  saveCache,
  savePersistedSession,
  saveQuickPin,
  touchPersistedSessionActivity,
  updatePersistedRefreshToken,
} from "./db";
import {
  isOriginValidForRpId,
  normalizeRpId,
  type VaultBackend,
} from "./protocol";

const DEFAULT_AUTO_LOCK_MS = 0;

export class VaultService implements VaultBackend {
  private client: PasswowldClient | null = null;
  private api: ExtensionApiClient | null = null;
  private serverUrl: string | null = null;
  private accountId: string | null = null;
  private accountEmail: string | null = null;
  private lastSyncSeq = 0;
  private lastSyncedAt: string | null = null;
  private syncing = false;
  private lastError: string | null = null;
  private unlocked = false;
  private lastActivityMs = Date.now();
  private autoLockMs = DEFAULT_AUTO_LOCK_MS;
  private sseAbort: AbortController | null = null;
  private syncInFlight: Promise<SyncStatus> | null = null;
  private onLockCallback: (() => void) | null = null;

  /** Encrypted envelopes mirrored from IndexedDB / server (safe to cache). */
  private vaultEnvelopes = new Map<string, EncryptedVaultEnvelope>();
  private itemEnvelopes = new Map<string, EncryptedItemEnvelope>();

  /** Decrypted view kept EXCLUSIVELY in background memory; cleared on lock(). */
  private decryptedVaults = new Map<string, VaultMetadata>();
  private decryptedItems = new Map<string, ItemData>();

  setOnLock(callback: () => void): void {
    this.onLockCallback = callback;
  }

  async init(): Promise<void> {
    const meta = await loadActiveAccount();
    if (meta) {
      this.serverUrl = meta.server_url;
      this.accountId = meta.account_id;
      this.accountEmail = meta.account_email;
      const cached = await loadCache(meta.server_url, meta.account_id);
      if (cached) {
        this.lastSyncSeq = cached.last_sync_seq;
        this.replaceEnvelopes(cached.vaults, cached.items);
      }
    }
    const persisted = await loadPersistedSession();
    if (!persisted) return;
    this.serverUrl = persisted.serverUrl;
    this.accountId = persisted.accountId;
    this.accountEmail = persisted.accountEmail;

    const api = new ExtensionApiClient(persisted.serverUrl);
    api.setRefreshToken(persisted.refreshToken);
    api.onTokensRotated = (_a, rt) => {
      void updatePersistedRefreshToken(rt);
    };
    this.api = api;

    const withinWindow =
      !persisted.locked &&
      persisted.envelopeJson !== null &&
      persisted.sessionKeyB64 !== null &&
      (this.autoLockMs === 0 ||
        Date.now() - persisted.lastActiveAt <= this.autoLockMs);

    if (withinWindow && persisted.envelopeJson && persisted.sessionKeyB64) {
      try {
        const client = await getClient();
        client.restore_session_envelope(
          persisted.sessionKeyB64,
          persisted.envelopeJson,
        );
        this.client = client;
        this.unlocked = true;
        this.lastActivityMs = Date.now();
        this.rebuildDecryptedView();
        void touchPersistedSessionActivity();
        void api.refresh().then((ok) => {
          if (ok && this.isUnlocked()) {
            void this.syncNow().catch(() => undefined);
            this.startSse();
          }
        });
        return;
      } catch {
        await markPersistedSessionLocked();
      }
    } else if (!persisted.locked) {
      await markPersistedSessionLocked();
    }
  }

  isUnlocked(): boolean {
    return this.unlocked && this.client !== null && this.client.is_unlocked();
  }

  private lastPersistedActivityMs = 0;

  touchActivity(): void {
    const now = Date.now();
    this.lastActivityMs = now;
    if (this.unlocked && now - this.lastPersistedActivityMs >= 15_000) {
      this.lastPersistedActivityMs = now;
      void touchPersistedSessionActivity();
    }
  }

  checkAutoLock(): boolean {
    if (!this.isUnlocked()) return false;
    if (this.autoLockMs > 0 && Date.now() - this.lastActivityMs >= this.autoLockMs) {
      this.lock();
      return true;
    }
    return false;
  }

  async getStatus(): Promise<SyncStatus> {
    let hasQuickPin = false;
    if (this.serverUrl && this.accountId) {
      hasQuickPin = (await loadQuickPin(this.serverUrl, this.accountId)) !== null;
    }
    return {
      unlocked: this.isUnlocked(),
      loggedIn: this.accountId !== null && this.serverUrl !== null,
      hasQuickPin,
      serverUrl: this.serverUrl,
      accountEmail: this.accountEmail,
      accountId: this.accountId,
      lastSyncSeq: this.lastSyncSeq,
      lastSyncedAt: this.lastSyncedAt,
      itemCount: this.isUnlocked()
        ? this.decryptedItems.size
        : Array.from(this.itemEnvelopes.values()).filter(
            (e) => e.deleted_at === null,
          ).length,
      syncing: this.syncing,
      lastError: this.lastError,
    };
  }

  async login(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    secretKey?: string;
    deviceName: string;
  }): Promise<
    | { status: "authenticated"; syncStatus: SyncStatus }
    | { status: "requires_2fa"; challengeId: string; methods: string[] }
    | { status: "requires_legacy_secret_key" }
  > {
    const cleanUrl = params.serverUrl.trim().replace(/\/+$/, "");
    const cleanEmail = params.email.trim().toLowerCase();
    const api = new ExtensionApiClient(cleanUrl);
    api.onTokensRotated = (_a, rt) => {
      void updatePersistedRefreshToken(rt);
    };
    const client = await getClient();

    const prep = await api.loginPrepare(cleanEmail);
    const kdfVersion = prep.kdf_version ?? 1;
    let credReqB64: string;
    if (kdfVersion === 1) {
      const sk = params.secretKey?.trim() ?? "";
      if (!sk) {
        return { status: "requires_legacy_secret_key" };
      }
      credReqB64 = client.begin_login(
        cleanEmail,
        params.masterPassword,
        sk,
        prep.account_salt_b64,
        JSON.stringify(prep.argon2),
      );
    } else {
      credReqB64 = client.begin_login_v2(
        cleanEmail,
        params.masterPassword,
        prep.account_salt_b64,
        JSON.stringify(prep.argon2),
      );
    }
    const start = await api.loginStart(cleanEmail, credReqB64);
    const credFinalB64 = client.finish_login(start.credential_response_b64);
    const finish = await api.loginFinish(
      start.login_id,
      credFinalB64,
      params.deviceName,
    );

    this.client = client;
    this.api = api;
    this.serverUrl = cleanUrl;
    this.accountEmail = cleanEmail;

    if (finish.status === "requires_2fa") {
      return {
        status: "requires_2fa",
        challengeId: finish.challenge_id,
        methods: finish.methods,
      };
    }

    const syncStatus = await this.completeAuthenticatedLogin(finish);
    return { status: "authenticated", syncStatus };
  }

  async login2fa(challengeId: string, code: string): Promise<SyncStatus> {
    if (!this.api || !this.client) {
      throw new Error("No pending login session. Please start login again.");
    }
    const auth = await this.api.login2fa(challengeId, code.trim());
    return this.completeAuthenticatedLogin(auth);
  }

  /**
   * Zero-knowledge QR device pairing: decodes `passwowld-pair://v1?s=...&id=...&k=...`,
   * claims the single-use encrypted `SessionEnvelope` from the server, unseals
   * it in Rust WASM using `k`, persists the encrypted session, and syncs.
   */
  async loginWithPairUri(rawUri: string): Promise<SyncStatus> {
    let parsed: URL;
    try {
      parsed = new URL(rawUri.trim());
    } catch {
      throw new Error("Invalid Passwowld QR code.");
    }
    if (parsed.protocol !== "passwowld-pair:") {
      throw new Error("QR code is not a Passwowld pairing code.");
    }
    const serverUrl = (parsed.searchParams.get("s") ?? "")
      .trim()
      .replace(/\/+$/, "");
    const pairId = (parsed.searchParams.get("id") ?? "").trim();
    const keyB64Url = (parsed.searchParams.get("k") ?? "").trim();
    if (
      !serverUrl ||
      (!serverUrl.startsWith("https://") && !serverUrl.startsWith("http://")) ||
      !pairId ||
      !keyB64Url
    ) {
      throw new Error("Incomplete Passwowld pairing QR code.");
    }

    const padded = keyB64Url
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(keyB64Url.length / 4) * 4, "=");

    const api = new ExtensionApiClient(serverUrl);
    api.onTokensRotated = (_access, refresh) => {
      void updatePersistedRefreshToken(refresh);
    };
    const claimed = await api.claimDevicePair(
      pairId,
      "Passwowld Browser Extension",
    );
    const client = await getClient();
    client.restore_session_envelope(padded, claimed.envelope_json);

    api.setTokens(claimed.access_token, claimed.refresh_token);
    this.client = client;
    this.api = api;
    this.serverUrl = serverUrl;
    this.accountId = claimed.account_id;
    this.accountEmail = claimed.email;
    this.unlocked = true;
    this.lastActivityMs = Date.now();
    this.lastError = null;

    await saveActiveAccount({
      server_url: serverUrl,
      account_id: claimed.account_id,
      account_email: claimed.email,
    });

    await savePersistedSession({
      serverUrl,
      accountId: claimed.account_id,
      accountEmail: claimed.email,
      refreshToken: claimed.refresh_token,
      exportEnvelope: (sk) => client.export_session_envelope(sk),
    });

    const cached = await loadCache(serverUrl, claimed.account_id);
    if (cached) {
      this.lastSyncSeq = cached.last_sync_seq;
      this.replaceEnvelopes(cached.vaults, cached.items);
      this.rebuildDecryptedView();
    }

    await this.syncNow().catch((err) => {
      this.lastError = err instanceof Error ? err.message : String(err);
    });
    this.startSse();
    return this.getStatus();
  }

  private async completeAuthenticatedLogin(
    auth: AuthenticatedLoginResponse,
  ): Promise<SyncStatus> {
    if (!this.client || !this.api || !this.serverUrl || !this.accountEmail) {
      throw new Error("Login state missing.");
    }

    this.api.setTokens(auth.access_token, auth.refresh_token);
    this.client.unlock_with_bundle(
      auth.account_id,
      auth.wrapped_account_key_b64,
      auth.account_key_version,
      auth.wrapped_identity_priv_b64,
    );
    this.accountId = auth.account_id;
    this.unlocked = true;
    this.lastActivityMs = Date.now();
    this.lastError = null;

    await saveActiveAccount({
      server_url: this.serverUrl,
      account_id: auth.account_id,
      account_email: this.accountEmail,
    });

    await savePersistedSession({
      serverUrl: this.serverUrl,
      accountId: auth.account_id,
      accountEmail: this.accountEmail,
      refreshToken: auth.refresh_token,
      exportEnvelope: (sk) => this.client!.export_session_envelope(sk),
    });

    // Hydrate encrypted cache immediately (0ms offline startup), then delta sync.
    const cached = await loadCache(this.serverUrl, auth.account_id);
    if (cached) {
      this.lastSyncSeq = cached.last_sync_seq;
      this.replaceEnvelopes(cached.vaults, cached.items);
      this.rebuildDecryptedView();
    }

    await this.syncNow().catch((err) => {
      this.lastError = err instanceof Error ? err.message : String(err);
    });
    this.startSse();
    return this.getStatus();
  }

  async unlockWithPin(pin: string): Promise<SyncStatus> {
    if (!this.serverUrl || !this.accountId) {
      throw new Error("No cached account found. Please sign in first.");
    }
    const stored = await loadQuickPin(this.serverUrl, this.accountId);
    if (!stored) {
      throw new Error("Quick PIN is not configured on this device.");
    }
    const client = await getClient();
    try {
      client.unlock_with_quick_pin(pin, JSON.stringify(stored.envelope));
    } catch {
      const outcome = await recordQuickPinFailure(this.serverUrl, this.accountId);
      if (outcome.wiped) {
        throw new Error(
          "Too many failed PIN attempts. Quick PIN cleared — sign in with Master Password.",
        );
      }
      throw new Error(`Invalid PIN (${outcome.remaining} attempts remaining).`);
    }

    await resetQuickPinFailures(this.serverUrl, this.accountId);
    this.client = client;
    this.unlocked = true;
    this.lastActivityMs = Date.now();
    this.lastError = null;

    // Decrypt cached envelopes instantaneously (works fully offline!).
    const cached = await loadCache(this.serverUrl, this.accountId);
    if (cached) {
      this.lastSyncSeq = cached.last_sync_seq;
      this.replaceEnvelopes(cached.vaults, cached.items);
      this.rebuildDecryptedView();
    }

    if (this.api) {
      if (!this.api.hasTokens && this.api.getRefreshToken()) {
        await this.api.refresh().catch(() => false);
      }
      const rt = this.api.getRefreshToken();
      if (rt && this.accountEmail) {
        await savePersistedSession({
          serverUrl: this.serverUrl,
          accountId: this.accountId,
          accountEmail: this.accountEmail,
          refreshToken: rt,
          exportEnvelope: (sk) => client.export_session_envelope(sk),
        });
      }
      if (this.api.hasTokens) {
        this.syncNow().catch(() => {
          // Offline read stays active even if sync fails.
        });
        this.startSse();
      }
    }
    return this.getStatus();
  }

  async setQuickPin(pin: string): Promise<void> {
    if (!this.isUnlocked() || !this.client || !this.serverUrl || !this.accountId) {
      throw new Error("Unlock your vault before setting a Quick PIN.");
    }
    if (pin.trim().length < 4) {
      throw new Error("PIN must be at least 4 characters.");
    }
    const envelope = JSON.parse(
      this.client.create_quick_pin_envelope(pin.trim()),
    ) as QuickPinEnvelope;
    await saveQuickPin(this.serverUrl, this.accountId, envelope);
  }

  lock(): void {
    this.stopSse();
    this.decryptedItems.clear();
    this.decryptedVaults.clear();
    this.unlocked = false;
    if (this.client) {
      try {
        this.client.lock();
      } catch {
        // Ensure memory is cleared even if WASM lock throws.
      }
    }
    void markPersistedSessionLocked();
    this.onLockCallback?.();
  }

  async logout(): Promise<void> {
    this.lock();
    if (this.api?.hasTokens) {
      try {
        await this.api.logout();
      } catch {
        this.api.clearTokens();
      }
    }
    if (this.serverUrl && this.accountId) {
      await clearCache(this.serverUrl, this.accountId);
      await clearQuickPin(this.serverUrl, this.accountId);
    }
    await clearPersistedSession();
    await clearActiveAccount();
    this.api = null;
    this.client = null;
    this.serverUrl = null;
    this.accountId = null;
    this.accountEmail = null;
    this.lastSyncSeq = 0;
    this.lastSyncedAt = null;
    this.lastError = null;
    this.vaultEnvelopes.clear();
    this.itemEnvelopes.clear();
  }

  syncNow(): Promise<SyncStatus> {
    if (!this.api?.hasTokens || !this.serverUrl || !this.accountId) {
      return this.getStatus();
    }
    if (this.syncInFlight) {
      return this.syncInFlight;
    }

    this.syncInFlight = (async () => {
      this.syncing = true;
      this.lastError = null;
      try {
        let hasMore = true;
        let safety = 0;
        while (hasMore && safety < 25) {
          safety += 1;
          const res = await this.api!.sync(this.lastSyncSeq, 500);
          this.applyDelta(res.vaults, res.items);
          if (res.server_sync_seq > this.lastSyncSeq) {
            this.lastSyncSeq = res.server_sync_seq;
          }
          hasMore = res.has_more;
        }
        this.lastSyncedAt = new Date().toISOString();
        await saveCache(
          this.serverUrl!,
          this.accountId!,
          this.lastSyncSeq,
          Array.from(this.vaultEnvelopes.values()),
          Array.from(this.itemEnvelopes.values()),
        );
        if (this.isUnlocked()) {
          this.rebuildDecryptedView();
        }
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : String(err);
      } finally {
        this.syncing = false;
        this.syncInFlight = null;
      }
      return this.getStatus();
    })();
    return this.syncInFlight;
  }

  private replaceEnvelopes(
    vaults: EncryptedVaultEnvelope[],
    items: EncryptedItemEnvelope[],
  ): void {
    this.vaultEnvelopes.clear();
    this.itemEnvelopes.clear();
    for (const v of vaults) this.vaultEnvelopes.set(v.id, v);
    for (const it of items) this.itemEnvelopes.set(it.id, it);
  }

  private applyDelta(
    vaults: EncryptedVaultEnvelope[],
    items: EncryptedItemEnvelope[],
  ): void {
    for (const v of vaults) {
      const existing = this.vaultEnvelopes.get(v.id);
      if (existing && v.sync_seq <= existing.sync_seq) continue;
      if (v.deleted_at !== null) {
        this.vaultEnvelopes.delete(v.id);
      } else {
        this.vaultEnvelopes.set(v.id, v);
      }
    }
    for (const it of items) {
      const existing = this.itemEnvelopes.get(it.id);
      if (existing && it.sync_seq <= existing.sync_seq) continue;
      if (it.deleted_at !== null) {
        this.itemEnvelopes.delete(it.id);
      } else {
        this.itemEnvelopes.set(it.id, it);
      }
    }
  }

  private rebuildDecryptedView(): void {
    this.decryptedVaults.clear();
    this.decryptedItems.clear();
    if (!this.client || !this.client.is_unlocked()) return;

    for (const v of this.vaultEnvelopes.values()) {
      if (v.deleted_at !== null) continue;
      try {
        const meta = decryptVault(this.client, v);
        this.decryptedVaults.set(v.id, meta);
      } catch {
        // Skip vaults that fail decryption instead of breaking entire unlock.
      }
    }

    for (const it of this.itemEnvelopes.values()) {
      if (it.deleted_at !== null) continue;
      const parentVault = this.vaultEnvelopes.get(it.vault_id);
      if (!parentVault || parentVault.deleted_at !== null) continue;
      try {
        const data = decryptItem(
          this.client,
          it,
          parentVault.wrapped_vault_key_b64,
        );
        this.decryptedItems.set(it.id, data);
      } catch {
        // Skip unreadable items.
      }
    }
  }

  private startSse(): void {
    this.stopSse();
    if (!this.api?.hasTokens) return;
    const abort = new AbortController();
    this.sseAbort = abort;
    void this.api.subscribeEvents((syncSeq) => {
      if (syncSeq > this.lastSyncSeq) {
        void this.syncNow();
      }
    }, abort.signal);
  }

  private stopSse(): void {
    if (this.sseAbort) {
      this.sseAbort.abort();
      this.sseAbort = null;
    }
  }

  // -------------------------------------------------------------------------
  // Content Script & Popup data queries (ALL delegated to WASM)
  // -------------------------------------------------------------------------

  private listActiveLoginItems(): ItemData[] {
    const out: ItemData[] = [];
    for (const item of this.decryptedItems.values()) {
      if (item.kind.type === "login") {
        out.push(item);
      }
    }
    return out;
  }

  async getOriginMatches(origin: string): Promise<OriginMatchSummary[]> {
    if (!this.isUnlocked()) return [];
    const logins = this.listActiveLoginItems();
    if (logins.length === 0) return [];
    const matched = await wasmMatchItemsForUri(logins, origin);
    return matched.map((item) => {
      const login = item.kind as LoginItemKind;
      return {
        itemId: item.id,
        vaultId: item.vault_id,
        title: item.title,
        username: login.username || login.email || "",
        hasTotp: Boolean(login.totp && login.totp.secret),
      };
    });
  }

  async getFillCredential(
    itemId: string,
    origin: string,
  ): Promise<FillCredential | null> {
    if (!this.isUnlocked()) return null;
    const logins = this.listActiveLoginItems();
    const matched = await wasmMatchItemsForUri(logins, origin);
    const target = matched.find((item) => item.id === itemId);
    if (!target || target.kind.type !== "login") {
      return null;
    }
    let totpCode: string | undefined;
    if (target.kind.totp && target.kind.totp.secret) {
      try {
        const res = await wasmGenerateTotp(
          target.kind.totp,
          Math.floor(Date.now() / 1000),
        );
        totpCode = res.code;
      } catch {
        totpCode = undefined;
      }
    }
    return {
      username: target.kind.username || target.kind.email || "",
      password: target.kind.password || "",
      ...(totpCode ? { totpCode } : {}),
    };
  }

  async searchPalette(query: string): Promise<PaletteSearchSummary[]> {
    if (!this.isUnlocked()) return [];
    const allItems = Array.from(this.decryptedItems.values());
    if (allItems.length === 0) return [];

    const trimmed = query.trim();
    const ordered: ItemData[] =
      trimmed.length === 0
        ? allItems.slice(0, 20)
        : (await wasmSearchItems(allItems, trimmed, false))
            .slice(0, 20)
            .map((hit) => this.decryptedItems.get(hit.item_id))
            .filter((item): item is ItemData => item !== undefined);

    return ordered.map((item) => {
      if (item.kind.type === "login") {
        const primaryUrl = item.kind.urls[0]?.uri ?? "";
        return {
          itemId: item.id,
          title: item.title,
          username: item.kind.username || item.kind.email || "",
          subtitle: safeHost(primaryUrl) || "Login",
          hasTotp: Boolean(item.kind.totp && item.kind.totp.secret),
        };
      }
      return {
        itemId: item.id,
        title: item.title,
        username: "",
        subtitle: item.kind.type.replace("_", " "),
        hasTotp: false,
      };
    });
  }

  async getCopyField(
    itemId: string,
    field: CopyableField,
  ): Promise<string | null> {
    if (!this.isUnlocked()) return null;
    const item = this.decryptedItems.get(itemId);
    if (!item || item.kind.type !== "login") return null;

    if (field === "username") {
      return item.kind.username || item.kind.email || null;
    }
    if (field === "password") {
      return item.kind.password ?? null;
    }
    if (field === "totp" && item.kind.totp?.secret) {
      const res = await wasmGenerateTotp(
        item.kind.totp,
        Math.floor(Date.now() / 1000),
      );
      return res.code;
    }
    return null;
  }

  async checkSaveCandidate(
    origin: string,
    username: string,
    password: string,
  ): Promise<SaveCandidateResult> {
    if (!this.isUnlocked()) return { action: "save" };
    const logins = this.listActiveLoginItems();
    const matched = await wasmMatchItemsForUri(logins, origin);
    const normUser = username.trim().toLowerCase();

    for (const item of matched) {
      const login = item.kind as LoginItemKind;
      const itemUser = (login.username || login.email || "").trim().toLowerCase();
      if (itemUser === normUser) {
        if ((login.password || "") === password) {
          return { action: "unchanged", existingItemId: item.id };
        }
        return {
          action: "update",
          existingItemId: item.id,
          existingTitle: item.title,
        };
      }
    }
    return { action: "save" };
  }

  async saveLogin(params: {
    origin: string;
    username: string;
    password: string;
    title?: string;
    existingItemId?: string;
  }): Promise<string> {
    if (!this.isUnlocked() || !this.client || !this.api?.hasTokens) {
      throw new Error("Vault must be unlocked and online to save logins.");
    }

    if (params.existingItemId) {
      const existingItem = this.decryptedItems.get(params.existingItemId);
      const existingEnv = this.itemEnvelopes.get(params.existingItemId);
      const parentVault = existingEnv
        ? this.vaultEnvelopes.get(existingEnv.vault_id)
        : undefined;
      if (
        !existingItem ||
        existingItem.kind.type !== "login" ||
        !existingEnv ||
        !parentVault
      ) {
        throw new Error("Existing login item not found.");
      }

      const updated: ItemData = {
        ...existingItem,
        kind: {
          ...existingItem.kind,
          username: params.username || existingItem.kind.username,
          password: params.password,
        },
      };
      const body = JSON.parse(
        this.client.update_login_item(
          JSON.stringify(updated),
          parentVault.wrapped_vault_key_b64,
          existingEnv.revision,
          nowRfc3339(),
        ),
      ) as Record<string, unknown>;
      const savedEnv = await this.api.updateItem(
        existingEnv.vault_id,
        existingEnv.id,
        body,
      );
      this.applyDelta([], [savedEnv]);
      this.rebuildDecryptedView();
      return savedEnv.id;
    }

    const firstVault = Array.from(this.vaultEnvelopes.values()).find(
      (v) => v.deleted_at === null,
    );
    if (!firstVault) {
      throw new Error("No vault available.");
    }

    const title = params.title?.trim() || safeHost(params.origin) || params.origin;
    const body = JSON.parse(
      this.client.create_login_item(
        firstVault.id,
        firstVault.wrapped_vault_key_b64,
        title,
        params.username,
        params.password,
        params.origin,
        "",
        nowRfc3339(),
      ),
    ) as Record<string, unknown>;
    const savedEnv = await this.api.createItem(firstVault.id, body);
    this.applyDelta([], [savedEnv]);
    this.rebuildDecryptedView();
    return savedEnv.id;
  }

  async listPasskeysForRp(
    rpId: string,
    origin: string,
    allowCredentialIds?: string[],
  ): Promise<PasskeySummary[]> {
    if (!this.isUnlocked()) return [];
    const normRpId = normalizeRpId(rpId);
    if (!isOriginValidForRpId(origin, normRpId)) return [];

    const allowSet =
      allowCredentialIds && allowCredentialIds.length > 0
        ? new Set(allowCredentialIds.map(canonicalizeB64Url))
        : null;

    const results: PasskeySummary[] = [];
    for (const item of this.decryptedItems.values()) {
      if (item.kind.type !== "login" || !Array.isArray(item.kind.passkeys)) {
        continue;
      }
      for (const pk of item.kind.passkeys) {
        if (normalizeRpId(pk.rp_id) !== normRpId) continue;
        if (allowSet && !allowSet.has(canonicalizeB64Url(pk.credential_id))) {
          continue;
        }
        results.push({
          itemId: item.id,
          credentialId: pk.credential_id,
          rpId: normalizeRpId(pk.rp_id),
          rpName: pk.rp_name ?? "",
          userName: pk.user_name || item.kind.username || item.kind.email || "",
          title: item.title,
        });
      }
    }
    return results;
  }

  async createPasskey(params: {
    origin: string;
    rpId: string;
    rpName?: string;
    userHandleB64Url: string;
    userName?: string;
    challengeB64Url: string;
    algorithm?: PasskeyAlgorithm;
    userVerified?: boolean;
  }): Promise<PasskeyCreatePublicResponse> {
    if (!this.isUnlocked() || !this.client) {
      throw new Error("Vault is locked.");
    }
    const normRpId = normalizeRpId(params.rpId);
    if (!isOriginValidForRpId(params.origin, normRpId)) {
      throw new Error("Origin is not valid for the requested Passkey RP ID.");
    }
    if (!this.api?.hasTokens) {
      throw new Error("Vault must be unlocked and online to create passkeys.");
    }

    const result = await wasmCreatePasskey({
      rp_id: normRpId,
      rp_name: params.rpName ?? null,
      user_handle_b64url: params.userHandleB64Url,
      user_name: params.userName ?? null,
      challenge_b64url: params.challengeB64Url,
      origin: params.origin,
      algorithm: params.algorithm ?? "ES256",
      user_verified: params.userVerified ?? true,
    });

    const now = nowRfc3339();
    const logins = this.listActiveLoginItems();
    const matched = await wasmMatchItemsForUri(logins, params.origin);
    const existingItem = matched.find((item) => item.kind.type === "login");

    if (existingItem && existingItem.kind.type === "login") {
      const existingEnv = this.itemEnvelopes.get(existingItem.id);
      const parentVault = existingEnv
        ? this.vaultEnvelopes.get(existingEnv.vault_id)
        : undefined;
      if (!existingEnv || !parentVault) {
        throw new Error("Parent vault envelope is missing.");
      }
      const updated: ItemData = {
        ...existingItem,
        kind: {
          ...existingItem.kind,
          passkeys: [...(existingItem.kind.passkeys ?? []), result.passkey],
        },
      };
      const body = JSON.parse(
        this.client.update_login_item(
          JSON.stringify(updated),
          parentVault.wrapped_vault_key_b64,
          existingEnv.revision,
          now,
        ),
      ) as Record<string, unknown>;
      const savedEnv = await this.api.updateItem(
        existingEnv.vault_id,
        existingEnv.id,
        body,
      );
      this.applyDelta([], [savedEnv]);
      this.rebuildDecryptedView();
    } else {
      const firstVault = Array.from(this.vaultEnvelopes.values()).find(
        (v) => v.deleted_at === null,
      );
      if (!firstVault) {
        throw new Error("No vault available.");
      }
      const itemPayload: ItemData = {
        schema_version: 1,
        id: "00000000-0000-0000-0000-000000000000",
        vault_id: firstVault.id,
        title: params.rpName?.trim() || normRpId,
        favorite: false,
        tags: [],
        notes: null,
        custom_fields: [],
        kind: {
          type: "login",
          username: params.userName ?? "",
          email: null,
          password: null,
          urls: [{ uri: params.origin, match_mode: "base_domain" }],
          totp: null,
          passkeys: [result.passkey],
        },
        password_history: [],
        attachments: [],
        created_at: now,
        updated_at: now,
      };
      const body = JSON.parse(
        this.client.create_item(
          JSON.stringify(itemPayload),
          firstVault.wrapped_vault_key_b64,
          now,
        ),
      ) as Record<string, unknown>;
      const savedEnv = await this.api.createItem(firstVault.id, body);
      this.applyDelta([], [savedEnv]);
      this.rebuildDecryptedView();
    }

    // NEVER return `result.passkey` or `private_key_pkcs8`!
    return {
      credentialIdB64Url: result.credential_id_b64url,
      clientDataJsonB64Url: result.client_data_json_b64url,
      attestationObjectB64Url: result.attestation_object_b64url,
      publicKeySpkiB64Url: result.public_key_spki_b64url,
      coseAlgorithm: result.cose_algorithm,
    };
  }

  async getPasskeyAssertion(params: {
    origin: string;
    itemId: string;
    credentialId: string;
    rpId: string;
    challengeB64Url: string;
    userVerified?: boolean;
  }): Promise<PasskeyGetPublicResponse> {
    if (!this.isUnlocked() || !this.client) {
      throw new Error("Vault is locked.");
    }
    const normRpId = normalizeRpId(params.rpId);
    if (!isOriginValidForRpId(params.origin, normRpId)) {
      throw new Error("Origin is not valid for the requested Passkey RP ID.");
    }

    const item = this.decryptedItems.get(params.itemId);
    if (!item || item.kind.type !== "login") {
      throw new Error("Passkey item not found.");
    }

    const targetId = canonicalizeB64Url(params.credentialId);
    const pkIndex = (item.kind.passkeys ?? []).findIndex(
      (pk) =>
        canonicalizeB64Url(pk.credential_id) === targetId &&
        normalizeRpId(pk.rp_id) === normRpId,
    );
    if (pkIndex < 0) {
      throw new Error("Passkey credential not found for this RP ID.");
    }
    const targetPasskey = item.kind.passkeys[pkIndex]!;

    const assertion = await wasmSignPasskeyAssertion(
      { ...targetPasskey },
      {
        rp_id: normRpId,
        challenge_b64url: params.challengeB64Url,
        origin: params.origin,
        user_verified: params.userVerified ?? true,
      },
    );

    const updatedPasskeys = item.kind.passkeys.map((pk, idx) =>
      idx === pkIndex ? { ...pk, sign_count: assertion.new_sign_count } : pk,
    );
    const updatedItem: ItemData = {
      ...item,
      kind: {
        ...item.kind,
        passkeys: updatedPasskeys,
      },
    };
    this.decryptedItems.set(item.id, updatedItem);

    if (this.api?.hasTokens) {
      const existingEnv = this.itemEnvelopes.get(item.id);
      const parentVault = existingEnv
        ? this.vaultEnvelopes.get(existingEnv.vault_id)
        : undefined;
      if (existingEnv && parentVault) {
        try {
          const body = JSON.parse(
            this.client.update_login_item(
              JSON.stringify(updatedItem),
              parentVault.wrapped_vault_key_b64,
              existingEnv.revision,
              nowRfc3339(),
            ),
          ) as Record<string, unknown>;
          const savedEnv = await this.api.updateItem(
            existingEnv.vault_id,
            existingEnv.id,
            body,
          );
          this.applyDelta([], [savedEnv]);
          this.rebuildDecryptedView();
        } catch {
          // Keep the incremented in-memory sign_count even if background sync fails.
        }
      }
    }

    return {
      credentialIdB64Url: assertion.credential_id_b64url,
      clientDataJsonB64Url: assertion.client_data_json_b64url,
      authenticatorDataB64Url: assertion.authenticator_data_b64url,
      signatureB64Url: assertion.signature_b64url,
      userHandleB64Url: assertion.user_handle_b64url,
    };
  }

  // -------------------------------------------------------------------------
  // Popup-only vault browsing & detail helpers (NEVER exposed to content scripts)
  // -------------------------------------------------------------------------

  async getPopupVaults(): Promise<PopupVaultSummary[]> {
    if (!this.isUnlocked()) return [];
    const counts = new Map<string, number>();
    for (const item of this.decryptedItems.values()) {
      counts.set(item.vault_id, (counts.get(item.vault_id) ?? 0) + 1);
    }
    const out: PopupVaultSummary[] = [];
    for (const vault of this.decryptedVaults.values()) {
      out.push({
        vaultId: vault.id,
        name: vault.name,
        color: vault.color ?? null,
        itemCount: counts.get(vault.id) ?? 0,
      });
    }
    out.sort((a, b) => a.name.localeCompare(b.name));
    return out;
  }

  async listPopupItems(
    query?: string,
    vaultId?: string | null,
  ): Promise<PopupItemSummary[]> {
    if (!this.isUnlocked()) return [];
    const pool = Array.from(this.decryptedItems.values()).filter(
      (item) => !vaultId || item.vault_id === vaultId,
    );
    if (pool.length === 0) return [];

    const trimmed = (query ?? "").trim();
    const ordered: ItemData[] =
      trimmed.length === 0
        ? pool.sort((a, b) => {
            if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
            return a.title.localeCompare(b.title);
          })
        : (await wasmSearchItems(pool, trimmed, false))
            .map((hit) => this.decryptedItems.get(hit.item_id))
            .filter((item): item is ItemData => item !== undefined);

    return ordered.map((item) => {
      if (item.kind.type === "login") {
        const primaryUrl = item.kind.urls[0]?.uri ?? "";
        return {
          itemId: item.id,
          vaultId: item.vault_id,
          title: item.title,
          username: item.kind.username || item.kind.email || "",
          subtitle: safeHost(primaryUrl) || "Login",
          itemType: "login",
          favorite: Boolean(item.favorite),
          hasTotp: Boolean(item.kind.totp && item.kind.totp.secret),
          hasPasskey:
            Array.isArray(item.kind.passkeys) && item.kind.passkeys.length > 0,
        };
      }
      if (item.kind.type === "card") {
        const digits = (item.kind.number ?? "").replace(/\D/g, "");
        const last4 = digits.length >= 4 ? `•••• ${digits.slice(-4)}` : "Card";
        return {
          itemId: item.id,
          vaultId: item.vault_id,
          title: item.title,
          username: item.kind.cardholder_name || "",
          subtitle: last4,
          itemType: "card",
          favorite: Boolean(item.favorite),
          hasTotp: false,
          hasPasskey: false,
        };
      }
      if (item.kind.type === "identity") {
        return {
          itemId: item.id,
          vaultId: item.vault_id,
          title: item.title,
          username: item.kind.email || "",
          subtitle: item.kind.full_name || "Identity",
          itemType: "identity",
          favorite: Boolean(item.favorite),
          hasTotp: false,
          hasPasskey: false,
        };
      }
      if (item.kind.type === "ssh_key") {
        return {
          itemId: item.id,
          vaultId: item.vault_id,
          title: item.title,
          username: "",
          subtitle: item.kind.fingerprint || "SSH Key",
          itemType: "ssh_key",
          favorite: Boolean(item.favorite),
          hasTotp: false,
          hasPasskey: false,
        };
      }
      if (item.kind.type === "api_credential") {
        return {
          itemId: item.id,
          vaultId: item.vault_id,
          title: item.title,
          username: item.kind.service || "",
          subtitle: safeHost(item.kind.endpoint || "") || "API Credential",
          itemType: "api_credential",
          favorite: Boolean(item.favorite),
          hasTotp: false,
          hasPasskey: false,
        };
      }
      return {
        itemId: item.id,
        vaultId: item.vault_id,
        title: item.title,
        username: "",
        subtitle: "Secure note",
        itemType: "secure_note",
        favorite: Boolean(item.favorite),
        hasTotp: false,
        hasPasskey: false,
      };
    });
  }

  async getPopupItemDetail(itemId: string): Promise<PopupItemDetail | null> {
    if (!this.isUnlocked()) return null;
    const item = this.decryptedItems.get(itemId);
    if (!item) return null;
    const vaultName = this.decryptedVaults.get(item.vault_id)?.name ?? "Vault";

    const base: PopupItemDetail = {
      itemId: item.id,
      vaultId: item.vault_id,
      vaultName,
      title: item.title,
      favorite: Boolean(item.favorite),
      itemType: item.kind.type,
      hasPassword: false,
      urls: [],
      hasTotp: false,
      passkeyCount: 0,
      ...(item.notes ? { notes: item.notes } : {}),
      updatedAt: item.updated_at,
    };

    if (item.kind.type === "login") {
      base.username = item.kind.username || undefined;
      base.email = item.kind.email || undefined;
      base.hasPassword = Boolean(item.kind.password);
      base.urls = item.kind.urls.map((u) => u.uri).filter(Boolean);
      base.passkeyCount = Array.isArray(item.kind.passkeys)
        ? item.kind.passkeys.length
        : 0;
      if (item.kind.totp && item.kind.totp.secret) {
        base.hasTotp = true;
        try {
          const totp = await wasmGenerateTotp(
            item.kind.totp,
            Math.floor(Date.now() / 1000),
          );
          base.totpCode = totp.code;
          base.totpRemainingSeconds = totp.remaining_seconds;
          base.totpPeriod = totp.period;
        } catch {
          // Leave code empty if TOTP secret is malformed.
        }
      }
      return base;
    }

    if (item.kind.type === "secure_note") {
      if (item.kind.body_markdown) {
        base.notes = item.kind.body_markdown;
      }
      return base;
    }

    if (item.kind.type === "card") {
      const digits = (item.kind.number ?? "").replace(/\D/g, "");
      base.cardholderName = item.kind.cardholder_name || undefined;
      base.cardLast4 = digits.length >= 4 ? digits.slice(-4) : undefined;
      base.cardBrand = item.kind.brand || undefined;
      if (item.kind.exp_month && item.kind.exp_year) {
        base.cardExpiry = `${String(item.kind.exp_month).padStart(2, "0")}/${String(item.kind.exp_year).slice(-2)}`;
      }
      base.hasPassword = Boolean(item.kind.number || item.kind.cvv);
      return base;
    }

    if (item.kind.type === "identity") {
      base.identityFullName = item.kind.full_name || undefined;
      base.identityEmail = item.kind.email || undefined;
      return base;
    }

    if (item.kind.type === "ssh_key") {
      base.sshFingerprint = item.kind.fingerprint || undefined;
      return base;
    }

    if (item.kind.type === "api_credential") {
      base.apiService = item.kind.service || undefined;
      base.apiEndpoint = item.kind.endpoint || undefined;
      base.hasPassword = Boolean(item.kind.secret);
      return base;
    }

    return base;
  }

  async getPopupExtraCopyField(
    itemId: string,
    field: PopupExtraCopyField,
  ): Promise<string | null> {
    if (!this.isUnlocked()) return null;
    const item = this.decryptedItems.get(itemId);
    if (!item) return null;

    if (field === "notes") {
      if (item.kind.type === "secure_note") {
        return item.kind.body_markdown || item.notes || null;
      }
      return item.notes || null;
    }
    if (field === "email") {
      if (item.kind.type === "login") return item.kind.email || null;
      if (item.kind.type === "identity") return item.kind.email || null;
      return null;
    }
    if (item.kind.type === "card") {
      if (field === "card_number") return item.kind.number || null;
      if (field === "card_cvv") return item.kind.cvv || null;
    }
    if (item.kind.type === "api_credential") {
      if (field === "api_key") return item.kind.key || null;
      if (field === "api_secret") return item.kind.secret || null;
    }
    if (item.kind.type === "ssh_key") {
      if (field === "ssh_public_key") return item.kind.public_key || null;
    }
    return null;
  }

  generatePassword(options: PasswordOptions): Promise<GeneratedSecretResult> {
    return wasmGeneratePassword(options);
  }
}

function canonicalizeB64Url(value: string): string {
  return value.trim().replace(/=+$/, "");
}

function safeHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return "";
  }
}
