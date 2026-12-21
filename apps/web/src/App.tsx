import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import { ApiClient, ApiError } from "./api";
import { AuthView, EmergencyKitScreen } from "./components/AuthView";
import { PasswowldWordmark } from "./components/Brand";
import { CommandPalette } from "./components/CommandPalette";
import { GeneratorModal } from "./components/GeneratorModal";
import { ImportExportModal } from "./components/ImportExportModal";
import { ItemDetail } from "./components/ItemDetail";
import { ItemEditor } from "./components/ItemEditor";
import { ItemList } from "./components/ItemList";
import { LockScreen } from "./components/LockScreen";
import { RevisionHistoryModal } from "./components/RevisionHistoryModal";
import { SettingsView } from "./components/SettingsView";
import { Sidebar, type NavSection } from "./components/Sidebar";
import { TrashView } from "./components/TrashView";
import { VaultSharingModal } from "./components/VaultSharingModal";
import { WatchtowerView } from "./components/WatchtowerView";
import { ErrorBanner } from "./components/ui";
import {
  clearQuickPin,
  loadCache,
  loadQuickPin,
  MAX_QUICK_PIN_ATTEMPTS,
  recordQuickPinFailure,
  resetQuickPinFailures,
  saveCache,
  saveQuickPin,
} from "./db";
import type {
  AuthenticatedLoginResponse,
  EmergencyKit,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  ItemData,
  ItemEntry,
  ItemKindType,
  QuickPinEnvelope,
  RegisterPrepareResponse,
  VaultEntry,
  VaultMetadata,
} from "./types";
import {
  createEmptyItem,
  errorMessage,
  secondaryButtonClass,
} from "./utils";
import {
  buildEmergencyKit,
  decryptItem,
  decryptVault,
  generateSecretKey,
  getClient,
  loadWasm,
  nowRfc3339,
  parseWasmJson,
  searchItems,
  validateSecretKey,
} from "./wasm";

// Only non-secret UI preferences are stored in localStorage.
// Tokens live strictly in memory; IndexedDB holds encrypted envelopes only.
const LS_SERVER_URL = "passwowld.server_url";
const LS_EMAIL = "passwowld.email";
const LS_AUTO_LOCK_MIN = "passwowld.auto_lock_minutes";
const DEFAULT_SERVER_URL = "http://localhost:8080";

interface Session {
  api: ApiClient;
  client: PasswowldClient;
  accountId: string;
  email: string;
  accountKeyVersion: number;
}

interface PendingRegistration {
  prepare: RegisterPrepareResponse;
  email: string;
  masterPassword: string;
  secretKey: string;
  initialVaultName: string;
  kit: EmergencyKit;
}

interface EditorState {
  mode: "new" | "edit";
  vaultId: string;
  itemId: string | null;
  expectedRevision: number;
  initialItem: ItemData;
}

type Screen = "auth" | "emergency-kit" | "locked" | "vault";
type SyncStatus = "idle" | "syncing" | "error";

export default function App() {
  const [screen, setScreen] = useState<Screen>("auth");
  const [wasmError, setWasmError] = useState<string | null>(null);
  const [wasmReady, setWasmReady] = useState(false);

  const [serverUrl, setServerUrl] = useState(
    () => localStorage.getItem(LS_SERVER_URL) ?? DEFAULT_SERVER_URL,
  );
  const [email, setEmail] = useState(
    () => localStorage.getItem(LS_EMAIL) ?? "",
  );
  const [autoLockMinutes, setAutoLockMinutes] = useState<number>(() => {
    const raw = localStorage.getItem(LS_AUTO_LOCK_MIN);
    const parsed = raw !== null ? Number(raw) : 15;
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 15;
  });

  const [session, setSession] = useState<Session | null>(null);
  const sessionRef = useRef<Session | null>(null);

  const [vaults, setVaults] = useState<VaultEntry[]>([]);
  const [items, setItems] = useState<ItemEntry[]>([]);
  const vaultsRef = useRef<VaultEntry[]>([]);
  const itemsRef = useRef<ItemEntry[]>([]);
  const lastSyncSeqRef = useRef(0);
  const [lastSyncSeq, setLastSyncSeq] = useState(0);
  const [syncStatus, setSyncStatus] = useState<SyncStatus>("idle");
  const [syncError, setSyncError] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);
  const syncInFlightRef = useRef(false);
  const syncPendingRef = useRef(false);

  // Quick PIN state (envelope persisted in IndexedDB, never plaintext keys)
  const [hasQuickPin, setHasQuickPin] = useState(false);
  const [remainingPinAttempts, setRemainingPinAttempts] = useState(
    MAX_QUICK_PIN_ATTEMPTS,
  );
  const [lockError, setLockError] = useState<string | null>(null);
  const [lockBusy, setLockBusy] = useState(false);

  // Auth state
  const [authTab, setAuthTab] = useState<"login" | "register">("login");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [pendingRegistration, setPendingRegistration] =
    useState<PendingRegistration | null>(null);
  const [twoFactorChallenge, setTwoFactorChallenge] = useState<{
    challengeId: string;
    methods: string[];
    api: ApiClient;
    client: PasswowldClient;
    email: string;
  } | null>(null);

  // Workspace UI state
  const [nav, setNav] = useState<NavSection>({ type: "all" });
  const [search, setSearch] = useState("");
  const [rankedSearchIds, setRankedSearchIds] = useState<string[] | null>(null);
  const [kindFilter, setKindFilter] = useState<ItemKindType | "all">("all");
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [editorConflict, setEditorConflict] = useState<string | null>(null);
  const [mutationBusy, setMutationBusy] = useState(false);

  // Modals
  const [showGenerator, setShowGenerator] = useState(false);
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const [showImportExport, setShowImportExport] = useState(false);
  const [sharingVaultId, setSharingVaultId] = useState<string | null>(null);
  const [historyItem, setHistoryItem] = useState<ItemEntry | null>(null);

  useEffect(() => {
    let cancelled = false;
    loadWasm()
      .then(() => {
        if (!cancelled) setWasmReady(true);
      })
      .catch((err: unknown) => {
        if (!cancelled) setWasmError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Global Cmd/Ctrl + K shortcut for Command Palette
  useEffect(() => {
    if (screen !== "vault") return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowCommandPalette((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [screen]);

  const persistConnectionPrefs = useCallback((url: string, mail: string) => {
    localStorage.setItem(LS_SERVER_URL, url);
    localStorage.setItem(LS_EMAIL, mail);
  }, []);

  // -------------------------------------------------------------------------
  // Envelope application & decryption (inside WASM)
  // -------------------------------------------------------------------------

  const applyEnvelopes = useCallback(
    (
      client: PasswowldClient,
      vaultEnvelopes: EncryptedVaultEnvelope[],
      itemEnvelopes: EncryptedItemEnvelope[],
    ) => {
      const vaultMap = new Map(vaultsRef.current.map((v) => [v.envelope.id, v]));
      for (const envelope of vaultEnvelopes) {
        const existing = vaultMap.get(envelope.id);
        if (existing && existing.envelope.sync_seq >= envelope.sync_seq) {
          continue;
        }
        if (envelope.deleted_at) {
          vaultMap.delete(envelope.id);
          continue;
        }
        let metadata: VaultMetadata | null = null;
        let decryptError: string | null = null;
        try {
          metadata = decryptVault(client, envelope);
        } catch (err) {
          decryptError = errorMessage(err);
        }
        vaultMap.set(envelope.id, { envelope, metadata, decryptError });
      }
      const nextVaults = [...vaultMap.values()].sort((a, b) =>
        (a.metadata?.name ?? "").localeCompare(b.metadata?.name ?? ""),
      );

      const itemMap = new Map(itemsRef.current.map((i) => [i.envelope.id, i]));
      const upsertItem = (envelope: EncryptedItemEnvelope) => {
        if (envelope.deleted_at) {
          itemMap.delete(envelope.id);
          return;
        }
        const vault = vaultMap.get(envelope.vault_id);
        let data: ItemData | null = null;
        let decryptError: string | null = null;
        if (!vault) {
          decryptError = "Parent vault not available yet";
        } else {
          try {
            data = decryptItem(
              client,
              envelope,
              vault.envelope.wrapped_vault_key_b64,
            );
          } catch (err) {
            decryptError = errorMessage(err);
          }
        }
        itemMap.set(envelope.id, { envelope, data, decryptError });
      };
      for (const envelope of itemEnvelopes) {
        const existing = itemMap.get(envelope.id);
        if (existing && existing.envelope.sync_seq >= envelope.sync_seq) {
          continue;
        }
        upsertItem(envelope);
      }
      for (const entry of [...itemMap.values()]) {
        if (!entry.data && vaultMap.has(entry.envelope.vault_id)) {
          upsertItem(entry.envelope);
        }
      }
      for (const entry of [...itemMap.values()]) {
        if (!vaultMap.has(entry.envelope.vault_id)) {
          itemMap.delete(entry.envelope.id);
        }
      }
      const nextItems = [...itemMap.values()].sort((a, b) =>
        (a.data?.title ?? "").localeCompare(b.data?.title ?? ""),
      );

      vaultsRef.current = nextVaults;
      itemsRef.current = nextItems;
      setVaults(nextVaults);
      setItems(nextItems);
    },
    [],
  );

  const persistCache = useCallback(() => {
    const current = sessionRef.current;
    if (!current) return;
    void saveCache(
      current.api.baseUrl,
      current.accountId,
      lastSyncSeqRef.current,
      vaultsRef.current.map((v) => v.envelope),
      itemsRef.current.map((i) => i.envelope),
    );
  }, []);

  // -------------------------------------------------------------------------
  // Lock / Logout / Sync
  // -------------------------------------------------------------------------

  const clearDecryptedMemory = useCallback(() => {
    vaultsRef.current = [];
    itemsRef.current = [];
    setVaults([]);
    setItems([]);
    lastSyncSeqRef.current = 0;
    setLastSyncSeq(0);
    setSelectedItemId(null);
    setEditor(null);
    setHistoryItem(null);
    setShowCommandPalette(false);
    setShowGenerator(false);
    setShowImportExport(false);
    setSharingVaultId(null);
    setWorkspaceError(null);
    setEditorConflict(null);
  }, []);

  const logoutCompletely = useCallback(
    async (notice?: string) => {
      const current = sessionRef.current;
      if (current) {
        try {
          current.client.lock();
        } catch {
          // Already locked.
        }
        try {
          await clearQuickPin(current.api.baseUrl, current.accountId);
        } catch {
          // Best-effort.
        }
        try {
          await current.api.logout();
        } catch {
          current.api.clearTokens();
        }
      }
      sessionRef.current = null;
      setSession(null);
      setHasQuickPin(false);
      setRemainingPinAttempts(MAX_QUICK_PIN_ATTEMPTS);
      clearDecryptedMemory();
      setSyncStatus("idle");
      setSyncError(null);
      setLockError(null);
      setScreen("auth");
      if (notice) setAuthNotice(notice);
    },
    [clearDecryptedMemory],
  );

  const lockVault = useCallback(async () => {
    const current = sessionRef.current;
    if (!current) return;
    try {
      current.client.lock();
    } catch {
      // Already locked.
    }
    clearDecryptedMemory();
    setLockError(null);
    const pinRecord = await loadQuickPin(current.api.baseUrl, current.accountId);
    setHasQuickPin(pinRecord !== null);
    setRemainingPinAttempts(
      pinRecord
        ? Math.max(0, MAX_QUICK_PIN_ATTEMPTS - pinRecord.failed_attempts)
        : MAX_QUICK_PIN_ATTEMPTS,
    );
    setScreen("locked");
  }, [clearDecryptedMemory]);

  // Idle auto-lock timer
  useEffect(() => {
    if (screen !== "vault" || autoLockMinutes <= 0) return;
    let timer: ReturnType<typeof setTimeout>;
    const reset = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        void lockVault();
      }, autoLockMinutes * 60_000);
    };
    const events: (keyof WindowEventMap)[] = [
      "pointerdown",
      "keydown",
      "wheel",
      "touchstart",
    ];
    events.forEach((ev) => window.addEventListener(ev, reset, { passive: true }));
    reset();
    return () => {
      clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, reset));
    };
  }, [screen, autoLockMinutes, lockVault]);

  const sync = useCallback(async () => {
    const current = sessionRef.current;
    if (!current || !current.client.is_unlocked()) return;
    if (syncInFlightRef.current) {
      syncPendingRef.current = true;
      return;
    }
    syncInFlightRef.current = true;
    setSyncStatus("syncing");
    try {
      let since = lastSyncSeqRef.current;
      for (;;) {
        const page = await current.api.sync(since, 500);
        applyEnvelopes(current.client, page.vaults, page.items);
        since = Math.max(since, page.server_sync_seq);
        lastSyncSeqRef.current = since;
        setLastSyncSeq(since);
        if (!page.has_more) break;
      }
      persistCache();
      setLastSyncedAt(new Date());
      setSyncStatus("idle");
      setSyncError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        void logoutCompletely("Your session expired. Please log in again.");
        return;
      }
      setSyncStatus("error");
      setSyncError(errorMessage(err));
    } finally {
      syncInFlightRef.current = false;
      if (syncPendingRef.current) {
        syncPendingRef.current = false;
        void sync();
      }
    }
  }, [applyEnvelopes, logoutCompletely, persistCache]);

  // SSE subscription while vault is unlocked
  useEffect(() => {
    if (!session || screen !== "vault") return;
    const controller = new AbortController();
    void session.api.subscribeEvents((syncSeq) => {
      if (syncSeq > lastSyncSeqRef.current) {
        void sync();
      }
    }, controller.signal);
    return () => controller.abort();
  }, [session, screen, sync]);

  // Fuzzy search via WASM `search_items`
  useEffect(() => {
    const q = search.trim();
    if (!q || screen !== "vault") {
      setRankedSearchIds(null);
      return;
    }
    let cancelled = false;
    const decrypted = items
      .map((i) => i.data)
      .filter((d): d is ItemData => d !== null);
    void searchItems(decrypted, q, false)
      .then((hits) => {
        if (!cancelled) setRankedSearchIds(hits.map((h) => h.item_id));
      })
      .catch(() => {
        if (!cancelled) setRankedSearchIds([]);
      });
    return () => {
      cancelled = true;
    };
  }, [search, items, screen]);

  // -------------------------------------------------------------------------
  // Auth handlers (register, login, 2FA challenge, Quick PIN unlock)
  // -------------------------------------------------------------------------

  const completeAuthenticatedSession = async (
    api: ApiClient,
    client: PasswowldClient,
    loginEmail: string,
    payload: AuthenticatedLoginResponse,
  ) => {
    client.unlock_with_bundle(
      payload.account_id,
      payload.wrapped_account_key_b64,
      payload.account_key_version,
      payload.wrapped_identity_priv_b64,
    );
    api.setTokens(payload.access_token, payload.refresh_token);
    persistConnectionPrefs(api.baseUrl, loginEmail);

    const newSession: Session = {
      api,
      client,
      accountId: payload.account_id,
      email: loginEmail,
      accountKeyVersion: payload.account_key_version,
    };
    sessionRef.current = newSession;
    setSession(newSession);
    setTwoFactorChallenge(null);

    const pinRecord = await loadQuickPin(api.baseUrl, payload.account_id);
    setHasQuickPin(pinRecord !== null);
    setRemainingPinAttempts(
      pinRecord
        ? Math.max(0, MAX_QUICK_PIN_ATTEMPTS - pinRecord.failed_attempts)
        : MAX_QUICK_PIN_ATTEMPTS,
    );

    clearDecryptedMemory();
    const cached = await loadCache(api.baseUrl, payload.account_id);
    if (cached) {
      applyEnvelopes(client, cached.vaults, cached.items);
      lastSyncSeqRef.current = cached.last_sync_seq;
      setLastSyncSeq(cached.last_sync_seq);
    }
    setNav({ type: "all" });
    setScreen("vault");
    void sync();
  };

  const handleRegisterPrepare = async (input: {
    email: string;
    masterPassword: string;
    initialVaultName: string;
  }) => {
    setAuthBusy(true);
    setAuthError(null);
    setAuthNotice(null);
    try {
      const api = new ApiClient(serverUrl);
      const prepare = await api.registerPrepare(input.email);
      const secretKey = await generateSecretKey();
      const kit = await buildEmergencyKit(api.baseUrl, input.email, secretKey);
      persistConnectionPrefs(api.baseUrl, input.email);
      setPendingRegistration({
        prepare,
        email: input.email,
        masterPassword: input.masterPassword,
        secretKey,
        initialVaultName: input.initialVaultName,
        kit,
      });
      setScreen("emergency-kit");
    } catch (err) {
      setAuthError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleRegisterFinish = async () => {
    const pending = pendingRegistration;
    if (!pending) return;
    setAuthBusy(true);
    setAuthError(null);
    try {
      const api = new ApiClient(serverUrl);
      const client = await getClient();
      const registrationRequestB64 = client.begin_registration(
        pending.email,
        pending.masterPassword,
        pending.secretKey,
        pending.prepare.account_id,
        pending.prepare.account_salt_b64,
        JSON.stringify(pending.prepare.argon2),
      );
      const start = await api.registerStart(
        pending.prepare.registration_id,
        registrationRequestB64,
      );
      const finishJson = client.finish_registration(
        start.registration_response_b64,
        pending.initialVaultName,
        nowRfc3339(),
      );
      const finishFields = parseWasmJson<Record<string, unknown>>(finishJson);
      await api.registerFinish(pending.prepare.registration_id, finishFields);
      client.lock();
      setPendingRegistration(null);
      setEmail(pending.email);
      setAuthTab("login");
      setScreen("auth");
      setAuthNotice(
        "Account created. Log in with your master password and the secret key from your Emergency Kit.",
      );
    } catch (err) {
      setAuthError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogin = async (input: {
    email: string;
    masterPassword: string;
    secretKey: string;
    deviceName: string;
  }) => {
    setAuthBusy(true);
    setAuthError(null);
    setAuthNotice(null);
    try {
      if (!(await validateSecretKey(input.secretKey.trim()))) {
        throw new Error(
          "That secret key does not look valid. Check for typos — it starts with PW1-.",
        );
      }
      const api = new ApiClient(serverUrl);
      const client = await getClient();
      const prepare = await api.loginPrepare(input.email);
      const credentialRequestB64 = client.begin_login(
        input.email,
        input.masterPassword,
        input.secretKey.trim(),
        prepare.account_salt_b64,
        JSON.stringify(prepare.argon2),
      );
      const start = await api.loginStart(input.email, credentialRequestB64);
      let credentialFinalizationB64: string;
      try {
        credentialFinalizationB64 = client.finish_login(
          start.credential_response_b64,
        );
      } catch {
        throw new Error(
          "Login failed. Check your email, master password and secret key.",
        );
      }
      const finish = await api.loginFinish(
        start.login_id,
        credentialFinalizationB64,
        input.deviceName || "Web",
      );
      if (finish.status === "requires_2fa") {
        setTwoFactorChallenge({
          challengeId: finish.challenge_id,
          methods: finish.methods,
          api,
          client,
          email: input.email,
        });
        return;
      }
      await completeAuthenticatedSession(api, client, input.email, finish);
    } catch (err) {
      setAuthError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSubmit2fa = async (code: string) => {
    const ch = twoFactorChallenge;
    if (!ch) return;
    setAuthBusy(true);
    setAuthError(null);
    try {
      const payload = await ch.api.login2fa(ch.challengeId, code);
      await completeAuthenticatedSession(ch.api, ch.client, ch.email, payload);
    } catch (err) {
      setAuthError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleUnlockWithPin = async (pin: string) => {
    const current = sessionRef.current;
    if (!current) return;
    setLockBusy(true);
    setLockError(null);
    try {
      const record = await loadQuickPin(current.api.baseUrl, current.accountId);
      if (!record) {
        setHasQuickPin(false);
        setLockError("Quick PIN is no longer available. Use master password.");
        return;
      }
      try {
        current.client.unlock_with_quick_pin(
          pin,
          JSON.stringify(record.envelope),
        );
      } catch {
        const res = await recordQuickPinFailure(
          current.api.baseUrl,
          current.accountId,
        );
        setRemainingPinAttempts(res.remaining);
        if (res.wiped) {
          setHasQuickPin(false);
          setLockError(
            "Too many incorrect PIN attempts. Quick PIN has been wiped; please log in with your master password.",
          );
        } else {
          setLockError(`Incorrect PIN (${res.remaining} attempt(s) left).`);
        }
        return;
      }
      await resetQuickPinFailures(current.api.baseUrl, current.accountId);
      setRemainingPinAttempts(MAX_QUICK_PIN_ATTEMPTS);

      const cached = await loadCache(current.api.baseUrl, current.accountId);
      if (cached) {
        applyEnvelopes(current.client, cached.vaults, cached.items);
        lastSyncSeqRef.current = cached.last_sync_seq;
        setLastSyncSeq(cached.last_sync_seq);
      }
      setScreen("vault");
      void sync();
    } finally {
      setLockBusy(false);
    }
  };

  // -------------------------------------------------------------------------
  // Mutations (vaults & items)
  // -------------------------------------------------------------------------

  const runMutation = async (action: () => Promise<void>) => {
    setMutationBusy(true);
    setWorkspaceError(null);
    try {
      await action();
      await sync();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        void logoutCompletely("Your session expired. Please log in again.");
        return;
      }
      throw err;
    } finally {
      setMutationBusy(false);
    }
  };

  const handleCreateVault = async (name: string) => {
    const current = sessionRef.current;
    if (!current) return;
    try {
      await runMutation(async () => {
        const body = parseWasmJson<Record<string, unknown>>(
          current.client.create_vault(name, nowRfc3339()),
        );
        const created = await current.api.createVault(body);
        setNav({ type: "vault", vaultId: created.id });
      });
    } catch (err) {
      setWorkspaceError(errorMessage(err));
    }
  };

  const handleRenameVault = async (vault: VaultEntry, newName: string) => {
    const current = sessionRef.current;
    if (!current || !vault.metadata) return;
    try {
      await runMutation(async () => {
        const metadata: VaultMetadata = {
          ...vault.metadata,
          name: newName,
          updated_at: nowRfc3339(),
        } as VaultMetadata;
        const ciphertextB64 = current.client.encrypt_vault_metadata(
          JSON.stringify(metadata),
          vault.envelope.wrapped_vault_key_b64,
          vault.envelope.key_version,
          vault.envelope.revision + 1,
        );
        await current.api.updateVault(vault.envelope.id, {
          key_version: vault.envelope.key_version,
          wrapped_vault_key_b64: vault.envelope.wrapped_vault_key_b64,
          ciphertext_b64: ciphertextB64,
          expected_revision: vault.envelope.revision,
        });
      });
    } catch (err) {
      if (err instanceof ApiError && err.isConflict) {
        setWorkspaceError(
          "This vault was changed on another device. Synced latest version; please try again.",
        );
        void sync();
      } else {
        setWorkspaceError(errorMessage(err));
      }
    }
  };

  const handleDeleteVault = async (vault: VaultEntry) => {
    const current = sessionRef.current;
    if (!current) return;
    const name = vault.metadata?.name ?? "this vault";
    if (
      !window.confirm(
        `Delete vault "${name}" and all items in it? This cannot be undone.`,
      )
    ) {
      return;
    }
    try {
      await runMutation(async () => {
        await current.api.deleteVault(vault.envelope.id);
        setNav({ type: "all" });
        setSelectedItemId(null);
        setEditor(null);
      });
    } catch (err) {
      setWorkspaceError(errorMessage(err));
    }
  };

  const handleSaveItem = async (edited: ItemData) => {
    const current = sessionRef.current;
    if (!current || !editor) return;
    const vault = vaults.find((v) => v.envelope.id === editor.vaultId);
    if (!vault) {
      setWorkspaceError("Parent vault no longer exists.");
      return;
    }
    setEditorConflict(null);
    try {
      await runMutation(async () => {
        if (editor.mode === "new") {
          const body = parseWasmJson<Record<string, unknown>>(
            current.client.create_item(
              JSON.stringify(edited),
              vault.envelope.wrapped_vault_key_b64,
              nowRfc3339(),
            ),
          );
          const created = await current.api.createItem(editor.vaultId, body);
          setSelectedItemId(created.id);
        } else if (editor.itemId) {
          const body = parseWasmJson<Record<string, unknown>>(
            current.client.update_login_item(
              JSON.stringify(edited),
              vault.envelope.wrapped_vault_key_b64,
              editor.expectedRevision,
              nowRfc3339(),
            ),
          );
          await current.api.updateItem(editor.vaultId, editor.itemId, body);
          setSelectedItemId(editor.itemId);
        }
        setEditor(null);
      });
    } catch (err) {
      if (err instanceof ApiError && err.isConflict) {
        const currentRev = err.body?.current_item?.revision;
        setEditorConflict(
          "Conflict: this item changed on another device. Latest version synced; save again to overwrite or cancel.",
        );
        if (typeof currentRev === "number") {
          setEditor((prev) =>
            prev ? { ...prev, expectedRevision: currentRev } : prev,
          );
        }
        void sync();
      } else {
        setWorkspaceError(errorMessage(err));
      }
    }
  };

  const handleToggleFavorite = async (entry: ItemEntry, data: ItemData) => {
    const current = sessionRef.current;
    const vault = vaults.find((v) => v.envelope.id === entry.envelope.vault_id);
    if (!current || !vault) return;
    try {
      await runMutation(async () => {
        const next: ItemData = { ...data, favorite: !data.favorite };
        const body = parseWasmJson<Record<string, unknown>>(
          current.client.update_login_item(
            JSON.stringify(next),
            vault.envelope.wrapped_vault_key_b64,
            entry.envelope.revision,
            nowRfc3339(),
          ),
        );
        await current.api.updateItem(
          entry.envelope.vault_id,
          entry.envelope.id,
          body,
        );
      });
    } catch (err) {
      setWorkspaceError(errorMessage(err));
    }
  };

  const handleTrashItem = async (entry: ItemEntry) => {
    const current = sessionRef.current;
    if (!current) return;
    const title = entry.data?.title ?? "this item";
    if (!window.confirm(`Move "${title}" to Trash?`)) return;
    try {
      await runMutation(async () => {
        await current.api.deleteItem(entry.envelope.vault_id, entry.envelope.id);
        setSelectedItemId(null);
        setEditor(null);
      });
    } catch (err) {
      setWorkspaceError(errorMessage(err));
    }
  };

  const handleUpdateItemData = async (entry: ItemEntry, updated: ItemData) => {
    const current = sessionRef.current;
    const vault = vaults.find((v) => v.envelope.id === entry.envelope.vault_id);
    if (!current || !vault) return;
    await runMutation(async () => {
      const payload: ItemData = {
        ...updated,
        id: entry.envelope.id,
        vault_id: entry.envelope.vault_id,
      };
      const body = parseWasmJson<Record<string, unknown>>(
        current.client.update_login_item(
          JSON.stringify(payload),
          vault.envelope.wrapped_vault_key_b64,
          entry.envelope.revision,
          nowRfc3339(),
        ),
      );
      await current.api.updateItem(
        entry.envelope.vault_id,
        entry.envelope.id,
        body,
      );
    });
  };

  const handleRollbackItem = async (
    entry: ItemEntry,
    restoredData: ItemData,
  ) => {
    await handleUpdateItemData(entry, restoredData);
  };

  // -------------------------------------------------------------------------
  // Filtered lists & derived views
  // -------------------------------------------------------------------------

  const activeVaultId =
    nav.type === "vault" ? nav.vaultId : vaults[0]?.envelope.id ?? null;

  const visibleItems = useMemo(() => {
    let list = items;
    if (nav.type === "favorites") {
      list = list.filter((i) => i.data?.favorite);
    } else if (nav.type === "vault") {
      list = list.filter((i) => i.envelope.vault_id === nav.vaultId);
    }
    if (kindFilter !== "all") {
      list = list.filter((i) => i.data?.kind.type === kindFilter);
    }
    if (rankedSearchIds !== null) {
      const rank = new Map(rankedSearchIds.map((id, idx) => [id, idx]));
      list = list
        .filter((i) => rank.has(i.envelope.id))
        .sort(
          (a, b) =>
            (rank.get(a.envelope.id) ?? 9999) -
            (rank.get(b.envelope.id) ?? 9999),
        );
    }
    return list;
  }, [items, nav, kindFilter, rankedSearchIds]);

  const selectedItem = useMemo(
    () => items.find((i) => i.envelope.id === selectedItemId) ?? null,
    [items, selectedItemId],
  );

  const selectedItemVault = useMemo(
    () =>
      selectedItem
        ? vaults.find((v) => v.envelope.id === selectedItem.envelope.vault_id) ??
          null
        : null,
    [selectedItem, vaults],
  );

  const listHeading =
    nav.type === "favorites"
      ? "Favorites"
      : nav.type === "vault"
        ? (vaults.find((v) => v.envelope.id === nav.vaultId)?.metadata?.name ??
            "Vault")
        : "All items";

  const syncLabel =
    syncStatus === "syncing"
      ? "Syncing…"
      : syncStatus === "error"
        ? `Sync failed: ${syncError ?? "unknown error"}`
        : lastSyncedAt
          ? `Synced ${lastSyncedAt.toLocaleTimeString()} · seq ${lastSyncSeq}`
          : "Not synced yet";

  // -------------------------------------------------------------------------
  // Render
  // -------------------------------------------------------------------------

  const isAuthSurface =
    screen === "auth" || screen === "emergency-kit" || screen === "locked";

  return (
    <div
      className={`min-h-screen w-full ${
        isAuthSurface
          ? "bg-gradient-to-b from-ice via-page to-canvas"
          : "bg-page"
      }`}
    >
      <header className="no-print sticky top-0 z-30 border-b border-hairline bg-canvas/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <h1 className="text-[22px] leading-none">
              <PasswowldWordmark />
            </h1>
            {screen === "vault" && session ? (
              <span
                className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold sm:inline-flex ${
                  syncStatus === "error"
                    ? "border-danger-border bg-danger-bg text-danger"
                    : syncStatus === "syncing"
                      ? "border-blue-border bg-brand-soft text-brand"
                      : "border-safe-border bg-safe-bg text-safe"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full ${
                    syncStatus === "error"
                      ? "bg-danger"
                      : syncStatus === "syncing"
                        ? "animate-pulse bg-owl"
                        : "bg-safe"
                  }`}
                />
                {syncStatus === "error"
                  ? "Sync issue"
                  : syncStatus === "syncing"
                    ? "Syncing"
                    : "Live SSE"}
              </span>
            ) : (
              <span className="hidden rounded-full border border-blue-border bg-ice px-2.5 py-0.5 text-xs font-medium text-muted sm:inline-flex">
                Zero-knowledge web vault
                {wasmReady ? "" : wasmError ? "" : " · loading crypto module…"}
              </span>
            )}
          </div>
          {screen === "vault" && session ? (
            <div className="flex items-center gap-2">
              <span className="hidden rounded-full border border-hairline bg-ice px-3 py-1 text-xs font-medium text-muted md:inline">
                {session.email}
              </span>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => void lockVault()}
              >
                Lock
              </button>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => void logoutCompletely()}
              >
                Log out
              </button>
            </div>
          ) : null}
        </div>
      </header>

      <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 sm:py-8">
        {!wasmReady && !wasmError && screen === "vault" ? (
          <p className="mb-3 text-xs text-muted">Loading crypto module…</p>
        ) : null}
        {wasmError ? (
          <div className="mb-4">
            <ErrorBanner message={wasmError} />
          </div>
        ) : null}

      {screen === "auth" ? (
        <AuthView
          tab={authTab}
          onTabChange={setAuthTab}
          serverUrl={serverUrl}
          onServerUrlChange={setServerUrl}
          email={email}
          onEmailChange={setEmail}
          busy={authBusy}
          wasmReady={wasmReady}
          error={authError}
          notice={authNotice}
          twoFactorChallenge={
            twoFactorChallenge
              ? {
                  challengeId: twoFactorChallenge.challengeId,
                  methods: twoFactorChallenge.methods,
                }
              : null
          }
          onCancel2fa={() => {
            twoFactorChallenge?.client.lock();
            setTwoFactorChallenge(null);
            setAuthError(null);
          }}
          onSubmit2fa={(code) => void handleSubmit2fa(code)}
          onLogin={(input) => void handleLogin(input)}
          onRegister={(input) => void handleRegisterPrepare(input)}
        />
      ) : null}

      {screen === "emergency-kit" && pendingRegistration ? (
        <EmergencyKitScreen
          kit={pendingRegistration.kit}
          busy={authBusy}
          error={authError}
          onContinue={() => void handleRegisterFinish()}
          onCancel={() => {
            setPendingRegistration(null);
            setScreen("auth");
          }}
        />
      ) : null}

      {screen === "locked" && session ? (
        <LockScreen
          email={session.email}
          hasQuickPin={hasQuickPin}
          remainingPinAttempts={remainingPinAttempts}
          busy={lockBusy}
          error={lockError}
          onUnlockWithPin={(pin) => void handleUnlockWithPin(pin)}
          onUseFullLogin={() => {
            setEmail(session.email);
            setAuthTab("login");
            setScreen("auth");
          }}
          onLogout={() => void logoutCompletely()}
        />
      ) : null}

      {screen === "vault" && session ? (
        <main className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-hairline bg-canvas px-4 py-2.5 shadow-[0_1px_2px_rgba(26,27,36,0.04),0_6px_20px_rgba(35,69,230,0.04)]">
            <p
              aria-live="polite"
              className="inline-flex items-center gap-2 text-xs font-medium text-muted"
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${
                  syncStatus === "error"
                    ? "bg-danger"
                    : syncStatus === "syncing"
                      ? "animate-pulse bg-owl"
                      : "bg-safe"
                }`}
              />
              {syncLabel}
            </p>
            <button
              type="button"
              className={secondaryButtonClass}
              onClick={() => void sync()}
              disabled={syncStatus === "syncing"}
            >
              Sync now
            </button>
          </div>

          {workspaceError ? <ErrorBanner message={workspaceError} /> : null}

          <div className="grid gap-4 lg:grid-cols-[15rem_1fr]">
            <Sidebar
              vaults={vaults}
              items={items}
              nav={nav}
              onSelectNav={(next) => {
                setNav(next);
                setEditor(null);
                setWorkspaceError(null);
              }}
              busy={mutationBusy}
              onCreateVault={handleCreateVault}
              onRenameVault={handleRenameVault}
              onShareVault={(vault) => setSharingVaultId(vault.envelope.id)}
              onDeleteVault={handleDeleteVault}
              onOpenGenerator={() => setShowGenerator(true)}
              onOpenCommandPalette={() => setShowCommandPalette(true)}
              onOpenImportExport={() => setShowImportExport(true)}
            />

            <div className="min-w-0">
              {nav.type === "watchtower" ? (
                <WatchtowerView
                  items={items}
                  onSelectItem={(itemId) => {
                    setNav({ type: "all" });
                    setSelectedItemId(itemId);
                    setEditor(null);
                  }}
                />
              ) : nav.type === "trash" ? (
                <TrashView
                  api={session.api}
                  client={session.client}
                  vaults={vaults}
                  onRestored={() => void sync()}
                />
              ) : nav.type === "settings" ? (
                <SettingsView
                  api={session.api}
                  client={session.client}
                  email={session.email}
                  accountKeyVersion={session.accountKeyVersion}
                  autoLockMinutes={autoLockMinutes}
                  onAutoLockChange={(minutes) => {
                    setAutoLockMinutes(minutes);
                    localStorage.setItem(LS_AUTO_LOCK_MIN, String(minutes));
                  }}
                  hasQuickPin={hasQuickPin}
                  onSetQuickPin={async (envelope: QuickPinEnvelope) => {
                    await saveQuickPin(
                      session.api.baseUrl,
                      session.accountId,
                      envelope,
                    );
                    setHasQuickPin(true);
                    setRemainingPinAttempts(MAX_QUICK_PIN_ATTEMPTS);
                  }}
                  onRemoveQuickPin={async () => {
                    await clearQuickPin(session.api.baseUrl, session.accountId);
                    setHasQuickPin(false);
                  }}
                  onPasswordChanged={(newVersion) => {
                    const updated: Session = {
                      ...session,
                      accountKeyVersion: newVersion,
                    };
                    sessionRef.current = updated;
                    setSession(updated);
                    void clearQuickPin(session.api.baseUrl, session.accountId);
                    setHasQuickPin(false);
                    setRemainingPinAttempts(MAX_QUICK_PIN_ATTEMPTS);
                  }}
                />
              ) : (
                <div className="grid gap-4 md:grid-cols-[19rem_1fr]">
                  <ItemList
                    heading={listHeading}
                    items={visibleItems}
                    selectedItemId={selectedItemId}
                    search={search}
                    onSearchChange={setSearch}
                    kindFilter={kindFilter}
                    onKindFilterChange={setKindFilter}
                    canCreate={activeVaultId !== null}
                    onSelectItem={(item) => {
                      setSelectedItemId(item.envelope.id);
                      setEditor(null);
                      setEditorConflict(null);
                    }}
                    onNewItem={(kind) => {
                      if (!activeVaultId) return;
                      setEditorConflict(null);
                      setWorkspaceError(null);
                      setEditor({
                        mode: "new",
                        vaultId: activeVaultId,
                        itemId: null,
                        expectedRevision: 0,
                        initialItem: createEmptyItem(activeVaultId, kind),
                      });
                    }}
                  />

                  <div className="min-w-0">
                    {editor ? (
                      <ItemEditor
                        key={editor.itemId ?? `new-${editor.initialItem.kind.type}`}
                        mode={editor.mode}
                        initialItem={editor.initialItem}
                        busy={mutationBusy}
                        error={workspaceError}
                        conflict={editorConflict}
                        onSave={handleSaveItem}
                        onCancel={() => {
                          setEditor(null);
                          setEditorConflict(null);
                        }}
                        onDelete={
                          editor.mode === "edit" && selectedItem
                            ? () => handleTrashItem(selectedItem)
                            : undefined
                        }
                      />
                    ) : selectedItem ? (
                      <ItemDetail
                        api={session.api}
                        client={session.client}
                        item={selectedItem}
                        vaultName={
                          selectedItemVault?.metadata?.name ?? "Unknown vault"
                        }
                        busy={mutationBusy}
                        onEdit={() => {
                          if (!selectedItem.data) return;
                          setEditorConflict(null);
                          setEditor({
                            mode: "edit",
                            vaultId: selectedItem.envelope.vault_id,
                            itemId: selectedItem.envelope.id,
                            expectedRevision: selectedItem.envelope.revision,
                            initialItem: selectedItem.data,
                          });
                        }}
                        onToggleFavorite={(data) =>
                          void handleToggleFavorite(selectedItem, data)
                        }
                        onUpdateItem={(updated) =>
                          handleUpdateItemData(selectedItem, updated)
                        }
                        onOpenHistory={() => setHistoryItem(selectedItem)}
                        onDelete={() => void handleTrashItem(selectedItem)}
                      />
                    ) : (
                      <section className="flex h-56 flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-blue-border bg-ice/60 p-6 text-center text-sm text-muted">
                        <p className="font-medium text-ink">
                          Select an item or create a new one.
                        </p>
                        <p className="text-xs text-muted">
                          Everything is decrypted locally in WebAssembly.
                        </p>
                      </section>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </main>
      ) : null}

      {showGenerator ? (
        <GeneratorModal onClose={() => setShowGenerator(false)} />
      ) : null}

      {showCommandPalette && screen === "vault" ? (
        <CommandPalette
          items={items}
          onClose={() => setShowCommandPalette(false)}
          onSelectItem={(item) => {
            setNav({ type: "all" });
            setSelectedItemId(item.envelope.id);
            setEditor(null);
          }}
        />
      ) : null}

      {showImportExport && session ? (
        <ImportExportModal
          api={session.api}
          client={session.client}
          vaults={vaults}
          items={items}
          onImported={() => void sync()}
          onClose={() => setShowImportExport(false)}
        />
      ) : null}

      {sharingVaultId && session ? (
        (() => {
          const targetVault = vaults.find(
            (v) => v.envelope.id === sharingVaultId,
          );
          if (!targetVault) return null;
          return (
            <VaultSharingModal
              api={session.api}
              client={session.client}
              vault={targetVault}
              currentAccountId={session.accountId}
              onChanged={() => void sync()}
              onClose={() => setSharingVaultId(null)}
            />
          );
        })()
      ) : null}

      {historyItem && session ? (
        <RevisionHistoryModal
          api={session.api}
          client={session.client}
          item={historyItem}
          wrappedVaultKeyB64={
            vaults.find((v) => v.envelope.id === historyItem.envelope.vault_id)
              ?.envelope.wrapped_vault_key_b64 ?? ""
          }
          onRollback={(restored) => handleRollbackItem(historyItem, restored)}
          onClose={() => setHistoryItem(null)}
        />
      ) : null}
      </div>
    </div>
  );
}
