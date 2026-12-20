import QRCode from "qrcode";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import { ApiClient, ApiError } from "./api";
import { loadCache, saveCache } from "./db";
import type {
  EmergencyKit,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  ItemData,
  RegisterPrepareResponse,
  VaultMetadata,
} from "./types";
import {
  buildEmergencyKit,
  decryptItem,
  decryptVault,
  generateSecretKey,
  getClient,
  loadWasm,
  nowRfc3339,
  parseWasmJson,
  validateSecretKey,
} from "./wasm";

// Only the server URL and email are persisted (localStorage). Secrets,
// tokens and plaintext never touch persistent storage; the IndexedDB
// cache holds encrypted envelopes only (see db.ts).
const LS_SERVER_URL = "passwowld.server_url";
const LS_EMAIL = "passwowld.email";
const DEFAULT_SERVER_URL = "http://localhost:8080";

interface Session {
  api: ApiClient;
  client: PasswowldClient;
  accountId: string;
  email: string;
}

interface VaultEntry {
  envelope: EncryptedVaultEnvelope;
  metadata: VaultMetadata | null;
  decryptError: string | null;
}

interface ItemEntry {
  envelope: EncryptedItemEnvelope;
  data: ItemData | null;
  decryptError: string | null;
}

interface PendingRegistration {
  prepare: RegisterPrepareResponse;
  email: string;
  masterPassword: string;
  secretKey: string;
  initialVaultName: string;
  kit: EmergencyKit;
}

type Screen = "auth" | "emergency-kit" | "vault";
type SyncStatus = "idle" | "syncing" | "error";

function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

function downloadText(filename: string, text: string, mime: string): void {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Small UI primitives
// ---------------------------------------------------------------------------

function Field(props: {
  id: string;
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <div>
      <label
        htmlFor={props.id}
        className="mb-1 block text-sm font-medium text-neutral-700"
      >
        {props.label}
      </label>
      {props.children}
      {props.hint ? (
        <p className="mt-1 text-xs text-neutral-500">{props.hint}</p>
      ) : null}
    </div>
  );
}

const inputClass =
  "w-full rounded-md border border-neutral-300 bg-white px-3 py-2 text-sm " +
  "focus:border-neutral-900 focus:outline-none focus:ring-1 focus:ring-neutral-900 " +
  "disabled:bg-neutral-100 disabled:text-neutral-500";

const primaryButtonClass =
  "rounded-md bg-neutral-900 px-4 py-2 text-sm font-medium text-white " +
  "hover:bg-neutral-700 disabled:cursor-not-allowed disabled:bg-neutral-400";

const secondaryButtonClass =
  "rounded-md border border-neutral-300 bg-white px-3 py-1.5 text-sm " +
  "text-neutral-700 hover:bg-neutral-100 disabled:cursor-not-allowed disabled:text-neutral-400";

function ErrorBanner({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800"
    >
      {message}
    </div>
  );
}

function NoticeBanner({ message }: { message: string }) {
  return (
    <div
      role="status"
      className="rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800"
    >
      {message}
    </div>
  );
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className={secondaryButtonClass}
      aria-label={`Copy ${label}`}
      onClick={() => {
        void navigator.clipboard
          .writeText(value)
          .then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          })
          .catch(() => setCopied(false));
      }}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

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

  const persistConnectionPrefs = useCallback((url: string, mail: string) => {
    localStorage.setItem(LS_SERVER_URL, url);
    localStorage.setItem(LS_EMAIL, mail);
  }, []);

  // -------------------------------------------------------------------------
  // Envelope application + decryption (decryption happens inside WASM)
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
          continue; // stale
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
          continue; // stale
        }
        upsertItem(envelope);
      }
      // Retry items that previously failed because their vault was missing.
      for (const entry of [...itemMap.values()]) {
        if (!entry.data && vaultMap.has(entry.envelope.vault_id)) {
          upsertItem(entry.envelope);
        }
      }
      // Drop items whose vault was deleted.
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
  // Sync
  // -------------------------------------------------------------------------

  const lockLocally = useCallback((notice?: string) => {
    const current = sessionRef.current;
    if (current) {
      try {
        current.client.lock();
      } catch {
        // Already locked.
      }
      current.api.clearTokens();
    }
    sessionRef.current = null;
    setSession(null);
    vaultsRef.current = [];
    itemsRef.current = [];
    setVaults([]);
    setItems([]);
    lastSyncSeqRef.current = 0;
    setLastSyncSeq(0);
    setSyncStatus("idle");
    setSyncError(null);
    setScreen("auth");
    if (notice) setAuthNotice(notice);
  }, []);

  const sync = useCallback(async () => {
    const current = sessionRef.current;
    if (!current) return;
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
        lockLocally("Your session expired. Please log in again.");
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
  }, [applyEnvelopes, lockLocally, persistCache]);

  // SSE subscription while logged in.
  useEffect(() => {
    if (!session) return;
    const controller = new AbortController();
    void session.api.subscribeEvents((syncSeq) => {
      if (syncSeq > lastSyncSeqRef.current) {
        void sync();
      }
    }, controller.signal);
    return () => controller.abort();
  }, [session, sync]);

  // -------------------------------------------------------------------------
  // Auth state
  // -------------------------------------------------------------------------

  const [authTab, setAuthTab] = useState<"login" | "register">("login");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [pendingRegistration, setPendingRegistration] =
    useState<PendingRegistration | null>(null);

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
      // Drop the secret key / master password from memory and go to login.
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
      client.unlock_with_bundle(
        finish.account_id,
        finish.wrapped_account_key_b64,
        finish.account_key_version,
        finish.wrapped_identity_priv_b64,
      );
      api.setTokens(finish.access_token, finish.refresh_token);
      persistConnectionPrefs(api.baseUrl, input.email);

      const newSession: Session = {
        api,
        client,
        accountId: finish.account_id,
        email: input.email,
      };
      sessionRef.current = newSession;
      setSession(newSession);

      // Show the encrypted cache (decrypted after unlock) before sync ends.
      vaultsRef.current = [];
      itemsRef.current = [];
      lastSyncSeqRef.current = 0;
      setLastSyncSeq(0);
      const cached = await loadCache(api.baseUrl, finish.account_id);
      if (cached) {
        applyEnvelopes(client, cached.vaults, cached.items);
        lastSyncSeqRef.current = cached.last_sync_seq;
        setLastSyncSeq(cached.last_sync_seq);
      }
      setScreen("vault");
      void sync();
    } catch (err) {
      setAuthError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLock = async () => {
    const current = sessionRef.current;
    if (current) {
      try {
        await current.api.logout();
      } catch {
        // Best effort: lock locally regardless of server reachability.
      }
    }
    lockLocally();
  };

  // -------------------------------------------------------------------------
  // Render
  // -------------------------------------------------------------------------

  return (
    <div className="mx-auto min-h-screen w-full max-w-5xl px-4 py-6">
      <header className="no-print mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Passwowld</h1>
          <p className="text-xs text-neutral-500">
            Zero-knowledge web vault
            {wasmReady ? "" : wasmError ? "" : " · loading crypto module…"}
          </p>
        </div>
        {screen === "vault" && session ? (
          <div className="flex items-center gap-3">
            <span className="hidden text-sm text-neutral-600 sm:inline">
              {session.email}
            </span>
            <button
              type="button"
              className={secondaryButtonClass}
              onClick={() => void handleLock()}
            >
              Lock
            </button>
          </div>
        ) : null}
      </header>

      {wasmError ? (
        <div className="mb-4">
          <ErrorBanner message={wasmError} />
        </div>
      ) : null}

      {screen === "auth" ? (
        <AuthScreen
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

      {screen === "vault" && session ? (
        <VaultScreen
          session={session}
          vaults={vaults}
          items={items}
          syncStatus={syncStatus}
          syncError={syncError}
          lastSyncSeq={lastSyncSeq}
          lastSyncedAt={lastSyncedAt}
          onSync={() => void sync()}
          onSessionExpired={() =>
            lockLocally("Your session expired. Please log in again.")
          }
        />
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Auth screen
// ---------------------------------------------------------------------------

function AuthScreen(props: {
  tab: "login" | "register";
  onTabChange: (tab: "login" | "register") => void;
  serverUrl: string;
  onServerUrlChange: (url: string) => void;
  email: string;
  onEmailChange: (email: string) => void;
  busy: boolean;
  wasmReady: boolean;
  error: string | null;
  notice: string | null;
  onLogin: (input: {
    email: string;
    masterPassword: string;
    secretKey: string;
    deviceName: string;
  }) => void;
  onRegister: (input: {
    email: string;
    masterPassword: string;
    initialVaultName: string;
  }) => void;
}) {
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [deviceName, setDeviceName] = useState("Web");
  const [initialVaultName, setInitialVaultName] = useState("Personal");
  const [formError, setFormError] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setFormError(null);
    if (props.tab === "register") {
      if (masterPassword.length < 10) {
        setFormError("Use a master password of at least 10 characters.");
        return;
      }
      if (masterPassword !== confirmPassword) {
        setFormError("Master passwords do not match.");
        return;
      }
      props.onRegister({
        email: props.email.trim(),
        masterPassword,
        initialVaultName: initialVaultName.trim() || "Personal",
      });
    } else {
      props.onLogin({
        email: props.email.trim(),
        masterPassword,
        secretKey,
        deviceName: deviceName.trim(),
      });
    }
  };

  return (
    <main className="mx-auto w-full max-w-md rounded-lg border border-neutral-200 bg-white p-6 shadow-sm">
      <div
        role="tablist"
        aria-label="Authentication"
        className="mb-5 grid grid-cols-2 rounded-md bg-neutral-100 p-1"
      >
        {(["login", "register"] as const).map((tab) => (
          <button
            key={tab}
            type="button"
            role="tab"
            aria-selected={props.tab === tab}
            className={
              props.tab === tab
                ? "rounded bg-white px-3 py-1.5 text-sm font-medium shadow-sm"
                : "rounded px-3 py-1.5 text-sm text-neutral-600 hover:text-neutral-900"
            }
            onClick={() => props.onTabChange(tab)}
          >
            {tab === "login" ? "Log in" : "Create account"}
          </button>
        ))}
      </div>

      {props.notice ? (
        <div className="mb-4">
          <NoticeBanner message={props.notice} />
        </div>
      ) : null}
      {props.error ? (
        <div className="mb-4">
          <ErrorBanner message={props.error} />
        </div>
      ) : null}
      {formError ? (
        <div className="mb-4">
          <ErrorBanner message={formError} />
        </div>
      ) : null}

      <form onSubmit={submit} className="space-y-4">
        <Field id="server-url" label="Server URL">
          <input
            id="server-url"
            type="url"
            required
            className={inputClass}
            value={props.serverUrl}
            onChange={(e) => props.onServerUrlChange(e.target.value)}
            autoComplete="url"
            spellCheck={false}
          />
        </Field>
        <Field id="email" label="Email">
          <input
            id="email"
            type="email"
            required
            className={inputClass}
            value={props.email}
            onChange={(e) => props.onEmailChange(e.target.value)}
            autoComplete="username"
          />
        </Field>
        <Field
          id="master-password"
          label="Master password"
          hint={
            props.tab === "register"
              ? "At least 10 characters. It never leaves this device and cannot be recovered."
              : undefined
          }
        >
          <input
            id="master-password"
            type="password"
            required
            className={inputClass}
            value={masterPassword}
            onChange={(e) => setMasterPassword(e.target.value)}
            autoComplete={
              props.tab === "register" ? "new-password" : "current-password"
            }
          />
        </Field>

        {props.tab === "register" ? (
          <>
            <Field id="confirm-password" label="Confirm master password">
              <input
                id="confirm-password"
                type="password"
                required
                className={inputClass}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
              />
            </Field>
            <Field id="initial-vault" label="First vault name">
              <input
                id="initial-vault"
                type="text"
                className={inputClass}
                value={initialVaultName}
                onChange={(e) => setInitialVaultName(e.target.value)}
              />
            </Field>
          </>
        ) : (
          <>
            <Field
              id="secret-key"
              label="Secret key"
              hint="From your Emergency Kit. It starts with PW1-."
            >
              <input
                id="secret-key"
                type="text"
                required
                className={`${inputClass} font-mono`}
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
            <Field id="device-name" label="Device name">
              <input
                id="device-name"
                type="text"
                className={inputClass}
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
              />
            </Field>
          </>
        )}

        <button
          type="submit"
          className={`${primaryButtonClass} w-full`}
          disabled={props.busy || !props.wasmReady}
        >
          {props.busy
            ? "Working…"
            : props.tab === "login"
              ? "Unlock vault"
              : "Continue to Emergency Kit"}
        </button>
      </form>
    </main>
  );
}

// ---------------------------------------------------------------------------
// Emergency Kit screen
// ---------------------------------------------------------------------------

function EmergencyKitScreen(props: {
  kit: EmergencyKit;
  busy: boolean;
  error: string | null;
  onContinue: () => void;
  onCancel: () => void;
}) {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const { kit } = props;

  useEffect(() => {
    let cancelled = false;
    QRCode.toDataURL(kit.setup_uri, { width: 240, margin: 2 })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [kit.setup_uri]);

  const kitText = [
    "Passwowld Emergency Kit",
    "=======================",
    "",
    `Server URL: ${kit.server_url}`,
    `Email:      ${kit.email}`,
    `Secret Key: ${kit.secret_key}`,
    "",
    "Keep this somewhere safe and offline. Anyone with this kit and your",
    "master password can access your vault. Your master password is NOT",
    "in this kit and cannot be recovered if forgotten.",
    "",
    `Setup URI: ${kit.setup_uri}`,
    "",
  ].join("\n");

  return (
    <main className="mx-auto w-full max-w-2xl">
      <div className="no-print mb-4">
        <h2 className="text-lg font-semibold">Save your Emergency Kit</h2>
        <p className="mt-1 text-sm text-neutral-600">
          Your secret key is generated on this device and is required, together
          with your master password, to unlock your vault. The server never
          sees it and cannot recover it. Print or download this kit and store
          it somewhere safe before continuing.
        </p>
      </div>

      {props.error ? (
        <div className="no-print mb-4">
          <ErrorBanner message={props.error} />
        </div>
      ) : null}

      <section
        aria-label="Emergency Kit"
        className="print-area rounded-lg border border-neutral-300 bg-white p-6 shadow-sm"
      >
        <h3 className="text-base font-semibold">Passwowld Emergency Kit</h3>
        <dl className="mt-4 space-y-3 text-sm">
          <div>
            <dt className="font-medium text-neutral-500">Server URL</dt>
            <dd className="break-all font-mono">{kit.server_url}</dd>
          </div>
          <div>
            <dt className="font-medium text-neutral-500">Email</dt>
            <dd className="break-all font-mono">{kit.email}</dd>
          </div>
          <div>
            <dt className="font-medium text-neutral-500">Secret Key</dt>
            <dd className="break-all font-mono text-base font-semibold tracking-wide">
              {kit.secret_key}
            </dd>
          </div>
        </dl>
        {qrDataUrl ? (
          <figure className="mt-5">
            <img
              src={qrDataUrl}
              alt="QR code containing the Passwowld setup URI"
              width={240}
              height={240}
            />
            <figcaption className="mt-1 text-xs text-neutral-500">
              Scan to set up another device.
            </figcaption>
          </figure>
        ) : null}
        <p className="mt-5 text-xs text-neutral-600">
          Keep this somewhere safe and offline. Anyone with this kit and your
          master password can access your vault. Your master password is not
          in this kit and cannot be recovered if forgotten.
        </p>
      </section>

      <div className="no-print mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => window.print()}
        >
          Print
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() =>
            downloadText("passwowld-emergency-kit.txt", kitText, "text/plain")
          }
        >
          Download .txt
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() =>
            downloadText(
              "passwowld-emergency-kit.json",
              JSON.stringify(kit, null, 2),
              "application/json",
            )
          }
        >
          Download .json
        </button>
        <CopyButton value={kit.secret_key} label="secret key" />
      </div>

      <label className="no-print mt-5 flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={saved}
          onChange={(e) => setSaved(e.target.checked)}
        />
        <span>
          I have saved my Emergency Kit somewhere safe. I understand that
          without the secret key I cannot access my vault.
        </span>
      </label>

      <div className="no-print mt-5 flex gap-2">
        <button
          type="button"
          className={primaryButtonClass}
          disabled={!saved || props.busy}
          onClick={props.onContinue}
        >
          {props.busy ? "Creating account…" : "Create account"}
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          disabled={props.busy}
          onClick={props.onCancel}
        >
          Cancel
        </button>
      </div>
    </main>
  );
}

// ---------------------------------------------------------------------------
// Vault screen
// ---------------------------------------------------------------------------

interface ItemFormState {
  mode: "new" | "edit";
  vaultId: string;
  itemId: string | null;
  /** Decrypted item JSON the edit is based on (edit mode only). */
  baseData: ItemData | null;
  expectedRevision: number;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
}

function loginFields(data: ItemData): {
  username: string;
  password: string;
  url: string;
} {
  if (data.kind.type !== "login") {
    return { username: "", password: "", url: "" };
  }
  const kind = data.kind as {
    username?: string | null;
    password?: string | null;
    urls?: { uri: string }[];
  };
  return {
    username: kind.username ?? "",
    password: kind.password ?? "",
    url: kind.urls?.[0]?.uri ?? "",
  };
}

function VaultScreen(props: {
  session: Session;
  vaults: VaultEntry[];
  items: ItemEntry[];
  syncStatus: SyncStatus;
  syncError: string | null;
  lastSyncSeq: number;
  lastSyncedAt: Date | null;
  onSync: () => void;
  onSessionExpired: () => void;
}) {
  const { session, vaults, items } = props;
  const [selectedVaultId, setSelectedVaultId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [form, setForm] = useState<ItemFormState | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<string | null>(null);
  const [newVaultName, setNewVaultName] = useState("");
  const [renamingVaultId, setRenamingVaultId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const selectedVault = useMemo(
    () =>
      vaults.find((v) => v.envelope.id === selectedVaultId) ?? vaults[0] ?? null,
    [vaults, selectedVaultId],
  );

  const visibleItems = useMemo(() => {
    if (!selectedVault) return [];
    const query = search.trim().toLowerCase();
    return items.filter((item) => {
      if (item.envelope.vault_id !== selectedVault.envelope.id) return false;
      if (!query) return true;
      const title = item.data?.title ?? "";
      const { username, url } = item.data
        ? loginFields(item.data)
        : { username: "", url: "" };
      return [title, username, url].some((value) =>
        value.toLowerCase().includes(query),
      );
    });
  }, [items, selectedVault, search]);

  const runMutation = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      props.onSync();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        props.onSessionExpired();
        return;
      }
      throw err;
    } finally {
      setBusy(false);
    }
  };

  const handleCreateVault = async (event: FormEvent) => {
    event.preventDefault();
    const name = newVaultName.trim();
    if (!name) return;
    try {
      await runMutation(async () => {
        const body = parseWasmJson<Record<string, unknown>>(
          session.client.create_vault(name, nowRfc3339()),
        );
        const created = await session.api.createVault(body);
        setSelectedVaultId(created.id);
        setNewVaultName("");
      });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const handleRenameVault = async (vault: VaultEntry) => {
    const name = renameValue.trim();
    if (!name || !vault.metadata) return;
    try {
      await runMutation(async () => {
        const metadata: VaultMetadata = {
          ...vault.metadata,
          name,
          updated_at: nowRfc3339(),
        } as VaultMetadata;
        const ciphertextB64 = session.client.encrypt_vault_metadata(
          JSON.stringify(metadata),
          vault.envelope.wrapped_vault_key_b64,
          vault.envelope.key_version,
          vault.envelope.revision + 1,
        );
        await session.api.updateVault(vault.envelope.id, {
          key_version: vault.envelope.key_version,
          wrapped_vault_key_b64: vault.envelope.wrapped_vault_key_b64,
          ciphertext_b64: ciphertextB64,
          expected_revision: vault.envelope.revision,
        });
        setRenamingVaultId(null);
      });
    } catch (err) {
      if (err instanceof ApiError && err.isConflict) {
        setError(
          "This vault was changed on another device. The latest version has been loaded; please try renaming again.",
        );
        props.onSync();
      } else {
        setError(errorMessage(err));
      }
    }
  };

  const handleDeleteVault = async (vault: VaultEntry) => {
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
        await session.api.deleteVault(vault.envelope.id);
        if (selectedVaultId === vault.envelope.id) {
          setSelectedVaultId(null);
        }
        setForm(null);
      });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const openNewItem = () => {
    if (!selectedVault) return;
    setConflict(null);
    setError(null);
    setShowPassword(false);
    setForm({
      mode: "new",
      vaultId: selectedVault.envelope.id,
      itemId: null,
      baseData: null,
      expectedRevision: 0,
      title: "",
      username: "",
      password: "",
      url: "",
      notes: "",
    });
  };

  const openEditItem = (item: ItemEntry) => {
    if (!item.data) return;
    const fields = loginFields(item.data);
    setConflict(null);
    setError(null);
    setShowPassword(false);
    setForm({
      mode: "edit",
      vaultId: item.envelope.vault_id,
      itemId: item.envelope.id,
      baseData: item.data,
      expectedRevision: item.envelope.revision,
      title: item.data.title,
      username: fields.username,
      password: fields.password,
      url: fields.url,
      notes: item.data.notes ?? "",
    });
  };

  const handleSaveItem = async (event: FormEvent) => {
    event.preventDefault();
    if (!form) return;
    const vault = vaults.find((v) => v.envelope.id === form.vaultId);
    if (!vault) {
      setError("The vault for this item no longer exists.");
      return;
    }
    setConflict(null);
    try {
      await runMutation(async () => {
        if (form.mode === "new") {
          const body = parseWasmJson<Record<string, unknown>>(
            session.client.create_login_item(
              form.vaultId,
              vault.envelope.wrapped_vault_key_b64,
              form.title.trim(),
              form.username,
              form.password,
              form.url.trim(),
              form.notes,
              nowRfc3339(),
            ),
          );
          await session.api.createItem(form.vaultId, body);
        } else {
          if (!form.baseData || !form.itemId) {
            throw new Error("Missing item data for edit.");
          }
          const edited = structuredClone(form.baseData);
          edited.title = form.title.trim();
          edited.notes = form.notes ? form.notes : null;
          edited.updated_at = nowRfc3339();
          const kind = edited.kind as Record<string, unknown>;
          kind.username = form.username ? form.username : null;
          kind.password = form.password ? form.password : null;
          const existingUrls = Array.isArray(kind.urls)
            ? (kind.urls as { uri: string; match_mode?: string }[])
            : [];
          kind.urls = form.url.trim()
            ? [
                {
                  uri: form.url.trim(),
                  match_mode: existingUrls[0]?.match_mode ?? "base_domain",
                },
                ...existingUrls.slice(1),
              ]
            : existingUrls.slice(1);
          const body = parseWasmJson<Record<string, unknown>>(
            session.client.update_login_item(
              JSON.stringify(edited),
              vault.envelope.wrapped_vault_key_b64,
              form.expectedRevision,
              nowRfc3339(),
            ),
          );
          await session.api.updateItem(form.vaultId, form.itemId, body);
        }
        setForm(null);
      });
    } catch (err) {
      if (err instanceof ApiError && err.isConflict) {
        // Keep the user's edits in the form; resync so a second save is
        // based on the current server revision.
        const currentRevision = err.body?.current_item?.revision;
        setConflict(
          "This item was changed on another device while you were editing. " +
            "Your edits are still in the form below and the latest version " +
            "has been synced. Review, then save again to overwrite, or " +
            "cancel to keep the other device's version.",
        );
        if (typeof currentRevision === "number") {
          setForm((prev) =>
            prev ? { ...prev, expectedRevision: currentRevision } : prev,
          );
        }
        props.onSync();
      } else {
        setError(errorMessage(err));
      }
    }
  };

  const handleDeleteItem = async () => {
    if (!form || form.mode !== "edit" || !form.itemId) return;
    if (!window.confirm(`Delete "${form.title}"? This cannot be undone.`)) {
      return;
    }
    try {
      await runMutation(async () => {
        await session.api.deleteItem(form.vaultId, form.itemId as string);
        setForm(null);
      });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const syncLabel =
    props.syncStatus === "syncing"
      ? "Syncing…"
      : props.syncStatus === "error"
        ? `Sync failed: ${props.syncError ?? "unknown error"}`
        : props.lastSyncedAt
          ? `Synced ${props.lastSyncedAt.toLocaleTimeString()} · seq ${props.lastSyncSeq}`
          : "Not synced yet";

  return (
    <main>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <p aria-live="polite" className="text-sm text-neutral-600">
          {syncLabel}
        </p>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={props.onSync}
          disabled={props.syncStatus === "syncing"}
        >
          Sync now
        </button>
      </div>

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} />
        </div>
      ) : null}

      <div className="grid gap-4 md:grid-cols-[16rem_1fr]">
        {/* Vault list */}
        <section
          aria-label="Vaults"
          className="rounded-lg border border-neutral-200 bg-white p-4 shadow-sm"
        >
          <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-neutral-500">
            Vaults
          </h2>
          {vaults.length === 0 ? (
            <p className="text-sm text-neutral-500">
              No vaults yet. Create one below.
            </p>
          ) : (
            <ul className="space-y-1">
              {vaults.map((vault) => {
                const isSelected =
                  selectedVault?.envelope.id === vault.envelope.id;
                const itemCount = items.filter(
                  (i) => i.envelope.vault_id === vault.envelope.id,
                ).length;
                return (
                  <li key={vault.envelope.id}>
                    {renamingVaultId === vault.envelope.id ? (
                      <form
                        className="flex gap-1"
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handleRenameVault(vault);
                        }}
                      >
                        <label className="sr-only" htmlFor="rename-vault">
                          Vault name
                        </label>
                        <input
                          id="rename-vault"
                          className={inputClass}
                          value={renameValue}
                          onChange={(e) => setRenameValue(e.target.value)}
                          autoFocus
                        />
                        <button
                          type="submit"
                          className={secondaryButtonClass}
                          disabled={busy}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() => setRenamingVaultId(null)}
                        >
                          Cancel
                        </button>
                      </form>
                    ) : (
                      <div
                        className={
                          isSelected
                            ? "rounded-md bg-neutral-900 px-3 py-2 text-white"
                            : "rounded-md px-3 py-2 hover:bg-neutral-100"
                        }
                      >
                        <button
                          type="button"
                          className="w-full text-left"
                          aria-current={isSelected ? "true" : undefined}
                          onClick={() => {
                            setSelectedVaultId(vault.envelope.id);
                            setForm(null);
                          }}
                        >
                          <span className="block truncate text-sm font-medium">
                            {vault.metadata?.name ?? "(undecryptable vault)"}
                          </span>
                          <span
                            className={
                              isSelected
                                ? "block text-xs text-neutral-300"
                                : "block text-xs text-neutral-500"
                            }
                          >
                            {itemCount} item{itemCount === 1 ? "" : "s"}
                            {vault.decryptError
                              ? ` · decrypt failed: ${vault.decryptError}`
                              : ""}
                          </span>
                        </button>
                        {isSelected && vault.metadata ? (
                          <div className="mt-2 flex gap-1">
                            <button
                              type="button"
                              className="rounded border border-neutral-600 px-2 py-0.5 text-xs hover:bg-neutral-700"
                              onClick={() => {
                                setRenamingVaultId(vault.envelope.id);
                                setRenameValue(vault.metadata?.name ?? "");
                              }}
                            >
                              Rename
                            </button>
                            <button
                              type="button"
                              className="rounded border border-neutral-600 px-2 py-0.5 text-xs hover:bg-neutral-700"
                              disabled={busy}
                              onClick={() => void handleDeleteVault(vault)}
                            >
                              Delete
                            </button>
                          </div>
                        ) : null}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          <form onSubmit={(e) => void handleCreateVault(e)} className="mt-4">
            <Field id="new-vault-name" label="New vault">
              <div className="flex gap-1">
                <input
                  id="new-vault-name"
                  className={inputClass}
                  value={newVaultName}
                  onChange={(e) => setNewVaultName(e.target.value)}
                  placeholder="Vault name"
                />
                <button
                  type="submit"
                  className={secondaryButtonClass}
                  disabled={busy || !newVaultName.trim()}
                >
                  Add
                </button>
              </div>
            </Field>
          </form>
        </section>

        {/* Items */}
        <section
          aria-label="Items"
          className="rounded-lg border border-neutral-200 bg-white p-4 shadow-sm"
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-neutral-500">
              {selectedVault?.metadata?.name ?? "Items"}
            </h2>
            <button
              type="button"
              className={primaryButtonClass}
              onClick={openNewItem}
              disabled={!selectedVault || busy}
            >
              New login
            </button>
          </div>

          <Field id="item-search" label="Search items">
            <input
              id="item-search"
              type="search"
              className={inputClass}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Title, username or URL"
            />
          </Field>

          {visibleItems.length === 0 ? (
            <p className="mt-4 text-sm text-neutral-500">
              {search
                ? "No items match your search."
                : "No items in this vault yet."}
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-neutral-100">
              {visibleItems.map((item) => {
                const fields = item.data
                  ? loginFields(item.data)
                  : { username: "", password: "", url: "" };
                return (
                  <li key={item.envelope.id}>
                    <button
                      type="button"
                      className="w-full px-2 py-2 text-left hover:bg-neutral-50"
                      onClick={() => openEditItem(item)}
                      disabled={!item.data}
                    >
                      <span className="block truncate text-sm font-medium">
                        {item.data?.title ?? "(undecryptable item)"}
                      </span>
                      <span className="block truncate text-xs text-neutral-500">
                        {item.decryptError
                          ? `Decrypt failed: ${item.decryptError}`
                          : [fields.username, fields.url]
                              .filter(Boolean)
                              .join(" · ") || "Login"}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          {form ? (
            <form
              onSubmit={(e) => void handleSaveItem(e)}
              className="mt-5 space-y-4 rounded-md border border-neutral-200 bg-neutral-50 p-4"
              aria-label={form.mode === "new" ? "New login item" : "Edit login item"}
            >
              <h3 className="text-sm font-semibold">
                {form.mode === "new" ? "New login" : `Edit: ${form.title}`}
              </h3>
              {conflict ? <ErrorBanner message={conflict} /> : null}

              <Field id="item-title" label="Title">
                <input
                  id="item-title"
                  required
                  className={inputClass}
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                />
              </Field>
              <Field id="item-username" label="Username">
                <div className="flex gap-1">
                  <input
                    id="item-username"
                    className={inputClass}
                    value={form.username}
                    onChange={(e) =>
                      setForm({ ...form, username: e.target.value })
                    }
                    autoComplete="off"
                  />
                  <CopyButton value={form.username} label="username" />
                </div>
              </Field>
              <Field id="item-password" label="Password">
                <div className="flex gap-1">
                  <input
                    id="item-password"
                    type={showPassword ? "text" : "password"}
                    className={`${inputClass} font-mono`}
                    value={form.password}
                    onChange={(e) =>
                      setForm({ ...form, password: e.target.value })
                    }
                    autoComplete="off"
                  />
                  <button
                    type="button"
                    className={secondaryButtonClass}
                    aria-pressed={showPassword}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? "Hide" : "Show"}
                  </button>
                  <CopyButton value={form.password} label="password" />
                </div>
              </Field>
              <Field id="item-url" label="URL">
                <input
                  id="item-url"
                  type="text"
                  className={inputClass}
                  value={form.url}
                  onChange={(e) => setForm({ ...form, url: e.target.value })}
                  placeholder="https://example.com"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <Field id="item-notes" label="Notes">
                <textarea
                  id="item-notes"
                  className={inputClass}
                  rows={3}
                  value={form.notes}
                  onChange={(e) => setForm({ ...form, notes: e.target.value })}
                />
              </Field>

              <div className="flex flex-wrap gap-2">
                <button
                  type="submit"
                  className={primaryButtonClass}
                  disabled={busy || !form.title.trim()}
                >
                  {busy ? "Saving…" : "Save"}
                </button>
                <button
                  type="button"
                  className={secondaryButtonClass}
                  disabled={busy}
                  onClick={() => {
                    setForm(null);
                    setConflict(null);
                  }}
                >
                  Cancel
                </button>
                {form.mode === "edit" ? (
                  <button
                    type="button"
                    className="rounded-md border border-red-300 bg-white px-3 py-1.5 text-sm text-red-700 hover:bg-red-50 disabled:text-neutral-400"
                    disabled={busy}
                    onClick={() => void handleDeleteItem()}
                  >
                    Delete item
                  </button>
                ) : null}
              </div>
            </form>
          ) : null}
        </section>
      </div>
    </main>
  );
}
