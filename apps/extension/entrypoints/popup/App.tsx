import React, { useCallback, useEffect, useMemo, useState } from "react";
import { browser } from "wxt/browser";
import {
  CLIPBOARD_AUTO_CLEAR_MS,
  type CopyableField,
  type OriginMatchSummary,
  type PopupExtraCopyField,
  type PopupItemDetail,
  type PopupItemSummary,
  type PopupItemType,
  type PopupMessage,
  type PopupResponse,
  type PopupVaultSummary,
} from "../../src/shared/messages";
import type {
  GeneratedSecretResult,
  PasswordOptions,
  SyncStatus,
} from "../../src/shared/types";
import { OwlMark, PasswowldWordmark } from "./Brand";
import {
  BackIcon,
  CardIcon,
  ChevronRightIcon,
  CloseIcon,
  CodeIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  FolderIcon,
  LockIcon,
  LogOutIcon,
  MenuIcon,
  NoteIcon,
  PinIcon,
  RefreshIcon,
  SearchIcon,
  ShieldIcon,
  SparkleKeyIcon,
  StarFilledIcon,
  TerminalIcon,
  UserBadgeIcon,
} from "./Icons";

type PopupView = "vault" | "detail" | "generator";
type ItemTypeFilter =
  | "all"
  | "login"
  | "card"
  | "secure_note"
  | "ssh_key"
  | "api_credential";

const TYPE_FILTERS: ReadonlyArray<{ id: ItemTypeFilter; label: string }> = [
  { id: "all", label: "All types" },
  { id: "login", label: "Logins" },
  { id: "card", label: "Cards" },
  { id: "secure_note", label: "Notes" },
  { id: "ssh_key", label: "SSH keys" },
  { id: "api_credential", label: "API credentials" },
];

function initialFor(title: string): string {
  const trimmed = title.trim();
  return trimmed ? trimmed.slice(0, 1).toUpperCase() : "P";
}

function renderItemSquircle(
  title: string,
  itemType: PopupItemType = "login",
): React.ReactElement {
  let content: React.ReactNode = initialFor(title);
  if (itemType === "card") content = <CardIcon size={15} />;
  else if (itemType === "secure_note") content = <NoteIcon size={15} />;
  else if (itemType === "ssh_key") content = <TerminalIcon size={15} />;
  else if (itemType === "api_credential") content = <CodeIcon size={15} />;
  else if (itemType === "identity") content = <UserBadgeIcon size={15} />;
  return (
    <span className="item-squircle" aria-hidden="true">
      {content}
    </span>
  );
}

function formatHost(origin: string): string {
  if (!origin) return "";
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function entropyClass(tier: string): string {
  const normalized = tier.toLowerCase();
  if (normalized.includes("weak") || normalized.includes("poor")) {
    return "entropy-text weak";
  }
  if (normalized.includes("fair") || normalized.includes("medium")) {
    return "entropy-text fair";
  }
  return "entropy-text";
}

function typeFilterLabel(id: ItemTypeFilter): string {
  return TYPE_FILTERS.find((f) => f.id === id)?.label ?? id;
}

async function sendPopup<T extends PopupResponse = PopupResponse>(
  msg: PopupMessage,
): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

async function copySecret(value: string, clearAfterMs: number): Promise<void> {
  await navigator.clipboard.writeText(value);
  setTimeout(() => {
    void navigator.clipboard
      .readText()
      .then((cur) => {
        if (cur === value) {
          return navigator.clipboard.writeText("");
        }
        return undefined;
      })
      .catch(() => undefined);
  }, clearAfterMs);
}

export function App(): React.ReactElement {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Login state
  const [serverUrl, setServerUrl] = useState("http://127.0.0.1:8080");
  const [email, setEmail] = useState("");
  const [masterPassword, setMasterPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [requireLegacySecretKey, setRequireLegacySecretKey] = useState(false);
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [twoFactorCode, setTwoFactorCode] = useState("");

  // Quick PIN state
  const [pin, setPin] = useState("");
  const [newPin, setNewPin] = useState("");
  const [showPinSetup, setShowPinSetup] = useState(false);

  // Navigation & Drawer state
  const [view, setView] = useState<PopupView>("vault");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [vaults, setVaults] = useState<PopupVaultSummary[]>([]);
  const [selectedVaultId, setSelectedVaultId] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<ItemTypeFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");

  // Active tab & items state
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [activeTabUrl, setActiveTabUrl] = useState("");
  const [tabOrigin, setTabOrigin] = useState("");
  const [tabMatches, setTabMatches] = useState<OriginMatchSummary[]>([]);
  const [items, setItems] = useState<PopupItemSummary[]>([]);

  // Detail state
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [detail, setDetail] = useState<PopupItemDetail | null>(null);
  const [revealedPassword, setRevealedPassword] = useState<string | null>(null);
  const [totpRemaining, setTotpRemaining] = useState<number | null>(null);

  // Generator state
  const [genOpts, setGenOpts] = useState<PasswordOptions>({
    length: 20,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: true,
  });
  const [generated, setGenerated] = useState<GeneratedSecretResult | null>(null);

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((cur) => (cur === msg ? null : cur)), 2800);
  }, []);

  const loadTabMatches = useCallback(async () => {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const tab = tabs[0];
    setActiveTabId(typeof tab?.id === "number" ? tab.id : null);
    setActiveTabUrl(tab?.url ?? "");
    if (!tab?.url) {
      setTabOrigin("");
      setTabMatches([]);
      return;
    }
    const res = await sendPopup({ type: "POPUP_GET_TAB_MATCHES", tabUrl: tab.url });
    if (res.ok && "matches" in res) {
      setTabOrigin(res.origin);
      setTabMatches(res.matches);
    }
  }, []);

  const loadVaults = useCallback(async () => {
    const res = await sendPopup({ type: "POPUP_GET_VAULTS" });
    if (res.ok && "vaults" in res) {
      setVaults(res.vaults);
    }
  }, []);

  const loadItems = useCallback(
    async (query: string, vaultId: string | null) => {
      const res = await sendPopup({
        type: "POPUP_LIST_ITEMS",
        query,
        vaultId,
      });
      if (res.ok && "items" in res) {
        setItems(res.items);
        return;
      }
      const fallback = await sendPopup({ type: "POPUP_SEARCH", query });
      if (fallback.ok && "results" in fallback) {
        setItems(
          fallback.results.map((hit) => ({
            itemId: hit.itemId,
            vaultId: "",
            title: hit.title,
            username: hit.username,
            subtitle: hit.subtitle,
            itemType: "login",
            favorite: false,
            hasTotp: hit.hasTotp,
            hasPasskey: false,
          })),
        );
      }
    },
    [],
  );

  const loadDetail = useCallback(async (itemId: string) => {
    const res = await sendPopup({ type: "POPUP_GET_ITEM_DETAIL", itemId });
    if (res.ok && "detail" in res) {
      setDetail(res.detail);
      setTotpRemaining(
        typeof res.detail.totpRemainingSeconds === "number"
          ? res.detail.totpRemainingSeconds
          : null,
      );
    } else if (!res.ok) {
      setError(res.error);
    }
  }, []);

  const hydrateUnlocked = useCallback(async () => {
    await Promise.all([
      loadTabMatches(),
      loadVaults(),
      loadItems(searchQuery, selectedVaultId),
    ]);
  }, [loadItems, loadTabMatches, loadVaults, searchQuery, selectedVaultId]);

  const refreshStatus = useCallback(async () => {
    try {
      const res = await sendPopup({ type: "POPUP_GET_STATUS" });
      if (res.ok && "status" in res) {
        setStatus(res.status);
        if (res.status.unlocked) {
          await Promise.all([loadTabMatches(), loadVaults(), loadItems("", null)]);
        }
      } else if (!res.ok) {
        setError(res.error);
      }
    } finally {
      setLoading(false);
    }
  }, [loadItems, loadTabMatches, loadVaults]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  useEffect(() => {
    if (!status?.unlocked) return;
    let cancelled = false;
    void (async () => {
      const res = await sendPopup({
        type: "POPUP_LIST_ITEMS",
        query: searchQuery,
        vaultId: selectedVaultId,
      });
      if (!cancelled && res.ok && "items" in res) {
        setItems(res.items);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [searchQuery, selectedVaultId, status?.unlocked]);

  useEffect(() => {
    if (view !== "detail" || !selectedItemId || !detail?.hasTotp) return;
    const timer = setInterval(() => {
      setTotpRemaining((prev) => {
        if (prev === null) return null;
        if (prev <= 1) {
          void loadDetail(selectedItemId);
          return detail.totpPeriod ?? 30;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [detail?.hasTotp, detail?.totpPeriod, loadDetail, selectedItemId, view]);

  useEffect(() => {
    if (view !== "generator" || generated !== null || !status?.unlocked) return;
    void sendPopup({ type: "POPUP_GENERATE_PASSWORD", options: genOpts }).then(
      (res) => {
        if (res.ok && "generated" in res) {
          setGenerated(res.generated);
        }
      },
    );
  }, [genOpts, generated, status?.unlocked, view]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (drawerOpen) {
        setDrawerOpen(false);
      } else if (showPinSetup) {
        setShowPinSetup(false);
      } else if (view === "detail") {
        setView("vault");
        setSelectedItemId(null);
        setDetail(null);
        setRevealedPassword(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen, showPinSetup, view]);

  const handleStartQrLogin = async () => {
    setError(null);
    setBusy(true);
    try {
      const tabs = await browser.tabs.query({
        active: true,
        currentWindow: true,
      });
      const tab = tabs[0];
      if (typeof tab?.id !== "number" || typeof tab.windowId !== "number") {
        setError("No active browser tab found.");
        return;
      }
      if (tab.url && /^https?:\/\//i.test(tab.url)) {
        try {
          const originPattern = `${new URL(tab.url).origin}/*`;
          await browser.permissions?.request?.({ origins: [originPattern] });
        } catch {
          // Best-effort host permission request; proceed if already allowed.
        }
      }
      const res = await sendPopup({
        type: "POPUP_START_QR_LOGIN",
        tabId: tab.id,
        windowId: tab.windowId,
      });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      window.close();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not start QR picker on this tab.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await sendPopup({
        type: "POPUP_LOGIN",
        serverUrl,
        email,
        masterPassword,
        secretKey: requireLegacySecretKey ? secretKey : undefined,
      });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      if ("loginStatus" in res && res.loginStatus === "requires_legacy_secret_key") {
        setRequireLegacySecretKey(true);
        setError(
          "This is a legacy v1 account. Enter your PW1-… Secret Key to unlock.",
        );
        return;
      }
      if ("loginStatus" in res && res.loginStatus === "requires_2fa") {
        setChallengeId(res.challengeId);
        return;
      }
      if ("status" in res) {
        setStatus(res.status);
        setMasterPassword("");
        setSecretKey("");
        setRequireLegacySecretKey(false);
        setView("vault");
        await hydrateUnlocked();
      }
    } finally {
      setBusy(false);
    }
  };

  const handle2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challengeId) return;
    setError(null);
    setBusy(true);
    try {
      const res = await sendPopup({
        type: "POPUP_LOGIN_2FA",
        challengeId,
        code: twoFactorCode,
      });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      if ("status" in res) {
        setChallengeId(null);
        setTwoFactorCode("");
        setMasterPassword("");
        setStatus(res.status);
        setView("vault");
        await hydrateUnlocked();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await sendPopup({ type: "POPUP_UNLOCK_PIN", pin });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      if ("status" in res) {
        setPin("");
        setStatus(res.status);
        setView("vault");
        await hydrateUnlocked();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSetPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const res = await sendPopup({ type: "POPUP_SET_PIN", pin: newPin });
    if (!res.ok) {
      setError(res.error);
      return;
    }
    if ("status" in res) {
      setStatus(res.status);
      setNewPin("");
      setShowPinSetup(false);
      flashNotice("Quick PIN saved.");
    }
  };

  const handleLock = async () => {
    setDrawerOpen(false);
    setShowPinSetup(false);
    setSelectedItemId(null);
    setDetail(null);
    setRevealedPassword(null);
    const res = await sendPopup({ type: "POPUP_LOCK" });
    if (res.ok && "status" in res) {
      setStatus(res.status);
      setTabMatches([]);
      setItems([]);
      setVaults([]);
      setSearchQuery("");
      setSelectedVaultId(null);
      setTypeFilter("all");
      setView("vault");
    }
  };

  const handleLogout = async () => {
    setDrawerOpen(false);
    setShowPinSetup(false);
    setSelectedItemId(null);
    setDetail(null);
    setRevealedPassword(null);
    const res = await sendPopup({ type: "POPUP_LOGOUT" });
    if (res.ok && "status" in res) {
      setStatus(res.status);
      setTabMatches([]);
      setItems([]);
      setVaults([]);
      setSearchQuery("");
      setSelectedVaultId(null);
      setTypeFilter("all");
      setView("vault");
    }
  };

  const handleSync = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await sendPopup({ type: "POPUP_SYNC_NOW" });
      if (res.ok && "status" in res) {
        setStatus(res.status);
        await hydrateUnlocked();
        if (selectedItemId && view === "detail") {
          await loadDetail(selectedItemId);
        }
        flashNotice("Vault synced.");
      } else if (!res.ok) {
        setError(res.error);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleCopyItemField = async (itemId: string, field: CopyableField) => {
    setError(null);
    const res = await sendPopup({ type: "POPUP_COPY_FIELD", itemId, field });
    if (!res.ok || !("value" in res)) {
      setError(res.ok ? "Field unavailable." : res.error);
      return;
    }
    await copySecret(res.value, res.clearAfterMs);
    flashNotice(`Copied ${field} (clears in ${Math.round(res.clearAfterMs / 1000)}s).`);
  };

  const handleCopyExtraField = async (
    itemId: string,
    field: PopupExtraCopyField,
    label: string,
  ) => {
    setError(null);
    const res = await sendPopup({
      type: "POPUP_COPY_EXTRA_FIELD",
      itemId,
      field,
    });
    if (!res.ok || !("value" in res)) {
      setError(res.ok ? "Field unavailable." : res.error);
      return;
    }
    await copySecret(res.value, res.clearAfterMs);
    flashNotice(`Copied ${label} (clears in ${Math.round(res.clearAfterMs / 1000)}s).`);
  };

  const handleToggleRevealPassword = async (itemId: string) => {
    if (revealedPassword !== null) {
      setRevealedPassword(null);
      return;
    }
    const res = await sendPopup({
      type: "POPUP_COPY_FIELD",
      itemId,
      field: "password",
    });
    if (res.ok && "value" in res) {
      setRevealedPassword(res.value);
    } else if (!res.ok) {
      setError(res.error);
    }
  };

  const handleFillItem = async (itemId: string) => {
    setError(null);
    if (activeTabId === null || !activeTabUrl) {
      await handleCopyItemField(itemId, "password");
      return;
    }
    const res = await sendPopup({
      type: "POPUP_FILL_ACTIVE_TAB",
      itemId,
      tabId: activeTabId,
      tabUrl: activeTabUrl,
    });
    if (res.ok) {
      flashNotice("Autofilled active tab.");
      return;
    }
    setError(res.error);
  };

  const handleOpenDetail = async (itemId: string) => {
    setError(null);
    setRevealedPassword(null);
    setSelectedItemId(itemId);
    setDetail(null);
    setView("detail");
    await loadDetail(itemId);
  };

  const handleBackToVault = () => {
    setView("vault");
    setSelectedItemId(null);
    setDetail(null);
    setRevealedPassword(null);
  };

  const handleGenerate = async () => {
    setError(null);
    const res = await sendPopup({
      type: "POPUP_GENERATE_PASSWORD",
      options: genOpts,
    });
    if (!res.ok || !("generated" in res)) {
      setError(res.ok ? "Failed to generate." : res.error);
      return;
    }
    setGenerated(res.generated);
  };

  const currentHost = useMemo(() => formatHost(tabOrigin), [tabOrigin]);
  const activeVaultName = useMemo(() => {
    if (!selectedVaultId) return null;
    return vaults.find((v) => v.vaultId === selectedVaultId)?.name ?? null;
  }, [selectedVaultId, vaults]);

  const showSuggestions =
    searchQuery.trim().length === 0 &&
    (typeFilter === "all" || typeFilter === "login") &&
    tabMatches.some((m) => !selectedVaultId || m.vaultId === selectedVaultId);

  const visibleSuggestions = useMemo(() => {
    if (!showSuggestions) return [];
    return tabMatches.filter(
      (m) => !selectedVaultId || m.vaultId === selectedVaultId,
    );
  }, [selectedVaultId, showSuggestions, tabMatches]);

  const suggestionIds = useMemo(
    () => new Set(visibleSuggestions.map((m) => m.itemId)),
    [visibleSuggestions],
  );

  const filteredItems = useMemo(() => {
    return items.filter((item) => {
      if (typeFilter !== "all" && item.itemType !== typeFilter) return false;
      if (showSuggestions && suggestionIds.has(item.itemId)) return false;
      return true;
    });
  }, [items, showSuggestions, suggestionIds, typeFilter]);

  const selectedDetailMatchesTab = useMemo(() => {
    if (!detail) return false;
    return tabMatches.some((m) => m.itemId === detail.itemId);
  }, [detail, tabMatches]);

  const totalVaultItemCount = useMemo(() => {
    if (vaults.length > 0) {
      return vaults.reduce((sum, v) => sum + v.itemCount, 0);
    }
    return status?.itemCount ?? 0;
  }, [status?.itemCount, vaults]);

  if (loading) {
    return (
      <div className="app">
        <div className="content-center">
          <OwlMark size={32} />
          <p className="muted">Loading Passwowld…</p>
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // Locked / Login / 2FA / Quick PIN Screen
  // ---------------------------------------------------------------------------
  if (!status?.unlocked) {
    return (
      <div className="app">
        <header className="auth-header">
          <PasswowldWordmark />
        </header>

        <div className="auth-body">
          {error && <div className="error">{error}</div>}

          <div className="auth-hero">
            <div className="auth-owl">
              <OwlMark size={36} />
            </div>
            <h1 className="auth-title">
              {challengeId
                ? "Verify identity"
                : status?.loggedIn && status.hasQuickPin
                  ? "Welcome back"
                  : "Sign in to Passwowld"}
            </h1>
            <p className="auth-subtitle">
              {challengeId
                ? "Enter your 2FA code or recovery code."
                : status?.loggedIn && status.hasQuickPin
                  ? `Signed in as ${status.accountEmail}`
                  : "Unlock with your Master Password and 128-bit Secret Key."}
            </p>
          </div>

          <div className="auth-card">
            {challengeId ? (
              <form onSubmit={(e) => void handle2fa(e)} className="auth-form">
                <label>
                  Verification code
                  <input
                    className="mono"
                    type="text"
                    value={twoFactorCode}
                    onChange={(e) => setTwoFactorCode(e.target.value)}
                    placeholder="123456"
                    required
                    autoFocus
                  />
                </label>
                <button className="btn btn-full" type="submit" disabled={busy}>
                  Verify &amp; Unlock
                </button>
              </form>
            ) : status?.loggedIn && status.hasQuickPin ? (
              <form onSubmit={(e) => void handleUnlockPin(e)} className="auth-form">
                <label>
                  Quick PIN
                  <input
                    type="password"
                    value={pin}
                    onChange={(e) => setPin(e.target.value)}
                    placeholder="Enter PIN"
                    required
                    autoFocus
                  />
                </label>
                <button className="btn btn-full" type="submit" disabled={busy}>
                  Unlock
                </button>
                <button
                  className="auth-link-btn"
                  type="button"
                  onClick={() => void handleLogout()}
                >
                  Sign in with Master Password
                </button>
              </form>
            ) : (
              <form onSubmit={(e) => void handleLogin(e)} className="auth-form">
                <button
                  className="btn btn-secondary btn-full"
                  type="button"
                  disabled={busy}
                  onClick={() => void handleStartQrLogin()}
                >
                  Scan QR on this page (Web版QRでログイン)
                </button>
                <label>
                  Server URL
                  <input
                    className="mono"
                    type="url"
                    value={serverUrl}
                    onChange={(e) => setServerUrl(e.target.value)}
                    required
                  />
                </label>
                <label>
                  Email
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    required
                  />
                </label>
                <label>
                  Master Password
                  <input
                    type="password"
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    required
                  />
                </label>
                {requireLegacySecretKey ? (
                  <label>
                    Legacy Secret Key (v1 account)
                    <input
                      className="mono"
                      type="text"
                      value={secretKey}
                      onChange={(e) => setSecretKey(e.target.value)}
                      placeholder="PW1-..."
                      required
                    />
                  </label>
                ) : null}
                <button className="btn btn-full" type="submit" disabled={busy}>
                  {busy ? "Signing in…" : "Sign in"}
                </button>
              </form>
            )}
          </div>
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // Unlocked Clean Workspace
  // ---------------------------------------------------------------------------
  return (
    <div className="app">
      {/* Top Header Bar (48px) */}
      <header className="top-header">
        <button
          type="button"
          className="icon-ghost-btn"
          aria-label="Open menu"
          aria-expanded={drawerOpen}
          title="Vaults and menu"
          onClick={() => setDrawerOpen(true)}
        >
          <MenuIcon size={18} />
          {(selectedVaultId !== null || typeFilter !== "all") && (
            <span className="menu-active-dot" aria-hidden="true" />
          )}
        </button>

        <div className="header-search">
          <span className="header-search-icon" aria-hidden="true">
            <SearchIcon size={14} />
          </span>
          <input
            type="text"
            className="header-search-input"
            aria-label="Search Passwowld"
            placeholder={
              activeVaultName
                ? `Search ${activeVaultName}…`
                : "Search Passwowld…"
            }
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              if (view !== "vault") {
                setView("vault");
                setSelectedItemId(null);
                setDetail(null);
                setRevealedPassword(null);
              }
            }}
          />
          {searchQuery && (
            <button
              type="button"
              className="header-search-clear"
              aria-label="Clear search"
              onClick={() => setSearchQuery("")}
            >
              <CloseIcon size={12} />
            </button>
          )}
        </div>

        <button
          type="button"
          className={`icon-ghost-btn ${view === "generator" ? "active" : ""}`}
          aria-label={
            view === "generator" ? "Back to vault" : "Open password generator"
          }
          title={
            view === "generator" ? "Back to vault" : "Password generator"
          }
          onClick={() => {
            if (view === "generator") {
              setView("vault");
            } else {
              setSelectedItemId(null);
              setDetail(null);
              setRevealedPassword(null);
              setView("generator");
            }
          }}
        >
          <SparkleKeyIcon size={16} />
        </button>
      </header>

      {/* Quiet filter context line — only shown when narrowed by type in the drawer */}
      {view === "vault" && typeFilter !== "all" && (
        <div className="active-filter-bar">
          <span>Filtered by {typeFilterLabel(typeFilter)}</span>
          <button
            type="button"
            className="active-filter-clear"
            onClick={() => setTypeFilter("all")}
          >
            Clear
          </button>
        </div>
      )}

      {/* Main Scrollable Workspace */}
      <main className="scroll-body">
        {showPinSetup && (
          <form onSubmit={(e) => void handleSetPin(e)} className="pin-setup">
            <label>
              New Quick PIN (min 4 chars)
              <input
                type="password"
                value={newPin}
                onChange={(e) => setNewPin(e.target.value)}
                required
                autoFocus
              />
            </label>
            <div className="row">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowPinSetup(false)}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-sm">
                Save PIN
              </button>
            </div>
          </form>
        )}

        {/* Mode A: Unified Vault List */}
        {view === "vault" && (
          <div className="vault-body">
            {(error || notice) && (
              <div className="banner-stack">
                {error && <div className="error">{error}</div>}
                {notice && <div className="notice">{notice}</div>}
              </div>
            )}

            {showSuggestions && visibleSuggestions.length > 0 && (
              <section className="section-block" aria-label="Tab suggestions">
                <div className="section-header">
                  <span className="section-label">
                    SUGGESTED FOR {(currentHost || "THIS TAB").toUpperCase()}
                  </span>
                  <span className="section-count">
                    {visibleSuggestions.length}
                  </span>
                </div>
                <div className="item-card suggested">
                  {visibleSuggestions.map((m) => (
                    <div key={m.itemId} className="item-row">
                      <button
                        type="button"
                        className="item-row-main"
                        onClick={() => void handleOpenDetail(m.itemId)}
                      >
                        {renderItemSquircle(m.title, "login")}
                        <div className="item-meta">
                          <div className="item-title">{m.title}</div>
                          <div className="item-sub">
                            {m.username || currentHost || "Login"}
                          </div>
                        </div>
                      </button>
                      <button
                        type="button"
                        className="fill-btn"
                        onClick={() => void handleFillItem(m.itemId)}
                      >
                        Fill
                      </button>
                    </div>
                  ))}
                </div>
              </section>
            )}

            <section className="section-block" aria-label="Vault items">
              <div className="section-header">
                <span className="section-label">
                  {searchQuery.trim()
                    ? "RESULTS"
                    : activeVaultName
                      ? activeVaultName.toUpperCase()
                      : "ALL ITEMS"}
                </span>
                <span className="section-count">{filteredItems.length}</span>
              </div>

              {filteredItems.length === 0 ? (
                <div className="empty-state">
                  {searchQuery.trim()
                    ? `No items match "${searchQuery.trim()}".`
                    : visibleSuggestions.length > 0
                      ? "All matching items are suggested above."
                      : "No items in this view yet."}
                </div>
              ) : (
                <div className="item-card">
                  {filteredItems.map((item) => (
                    <div key={item.itemId} className="item-row">
                      <button
                        type="button"
                        className="item-row-main"
                        onClick={() => void handleOpenDetail(item.itemId)}
                      >
                        {renderItemSquircle(item.title, item.itemType)}
                        <div className="item-meta">
                          <div className="item-title-row">
                            <span className="item-title">{item.title}</span>
                            {item.favorite && (
                              <StarFilledIcon size={11} className="star-icon" />
                            )}
                          </div>
                          <div className="item-sub">
                            {item.username || item.subtitle}
                          </div>
                        </div>
                      </button>
                      <div className="item-trailing">
                        {item.hasTotp && <span className="tag-2fa">2FA</span>}
                        <ChevronRightIcon size={14} className="chevron" />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}

        {/* Mode B: Item Detail View */}
        {view === "detail" && (
          <div className="detail-view">
            <div className="detail-header">
              <button
                type="button"
                className="icon-ghost-btn"
                aria-label="Back to vault"
                onClick={handleBackToVault}
              >
                <BackIcon size={17} />
              </button>
              {detail && renderItemSquircle(detail.title, detail.itemType)}
              <div className="detail-title-wrap">
                <div className="detail-title">
                  {detail ? detail.title : "Loading…"}
                </div>
                {detail && (
                  <div className="detail-vault-name">{detail.vaultName}</div>
                )}
              </div>
            </div>

            <div className="detail-body">
              {(error || notice) && (
                <div className="banner-stack">
                  {error && <div className="error">{error}</div>}
                  {notice && <div className="notice">{notice}</div>}
                </div>
              )}

              {!detail ? (
                <div className="empty-state">Loading item details…</div>
              ) : (
                <>
                  {detail.itemType === "login" && selectedDetailMatchesTab && (
                    <button
                      type="button"
                      className="btn btn-full"
                      onClick={() => void handleFillItem(detail.itemId)}
                    >
                      Fill on {currentHost || "this site"}
                    </button>
                  )}

                  {/* Credentials Card */}
                  {((detail.itemType === "login" &&
                    (Boolean(detail.username) ||
                      Boolean(detail.email && detail.email !== detail.username) ||
                      detail.hasPassword)) ||
                    (detail.itemType === "card" &&
                      (Boolean(detail.cardholderName) ||
                        Boolean(detail.cardLast4) ||
                        Boolean(detail.cardExpiry))) ||
                    (detail.itemType === "identity" &&
                      (Boolean(detail.identityFullName) ||
                        Boolean(detail.identityEmail))) ||
                    detail.itemType === "ssh_key" ||
                    (detail.itemType === "api_credential" &&
                      (Boolean(detail.apiService) ||
                        Boolean(detail.apiEndpoint)))) && (
                    <div className="detail-card">
                      {detail.itemType === "login" && (
                        <>
                          {detail.username && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Username
                                </div>
                                <div className="detail-field-value">
                                  {detail.username}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="icon-ghost-btn sm"
                                aria-label="Copy username"
                                title="Copy username"
                                onClick={() =>
                                  void handleCopyItemField(
                                    detail.itemId,
                                    "username",
                                  )
                                }
                              >
                                <CopyIcon size={15} />
                              </button>
                            </div>
                          )}

                          {detail.email && detail.email !== detail.username && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">Email</div>
                                <div className="detail-field-value">
                                  {detail.email}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="icon-ghost-btn sm"
                                aria-label="Copy email"
                                title="Copy email"
                                onClick={() =>
                                  void handleCopyExtraField(
                                    detail.itemId,
                                    "email",
                                    "email",
                                  )
                                }
                              >
                                <CopyIcon size={15} />
                              </button>
                            </div>
                          )}

                          {detail.hasPassword && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Password
                                </div>
                                <div className="detail-field-value mono">
                                  {revealedPassword ?? "••••••••••••"}
                                </div>
                              </div>
                              <div className="detail-field-actions">
                                <button
                                  type="button"
                                  className="icon-ghost-btn sm"
                                  aria-label={
                                    revealedPassword
                                      ? "Hide password"
                                      : "Reveal password"
                                  }
                                  title={
                                    revealedPassword
                                      ? "Hide password"
                                      : "Reveal password"
                                  }
                                  onClick={() =>
                                    void handleToggleRevealPassword(
                                      detail.itemId,
                                    )
                                  }
                                >
                                  {revealedPassword ? (
                                    <EyeOffIcon size={15} />
                                  ) : (
                                    <EyeIcon size={15} />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  className="icon-ghost-btn sm"
                                  aria-label="Copy password"
                                  title="Copy password"
                                  onClick={() =>
                                    void handleCopyItemField(
                                      detail.itemId,
                                      "password",
                                    )
                                  }
                                >
                                  <CopyIcon size={15} />
                                </button>
                              </div>
                            </div>
                          )}
                        </>
                      )}

                      {detail.itemType === "card" && (
                        <>
                          {detail.cardholderName && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Cardholder
                                </div>
                                <div className="detail-field-value">
                                  {detail.cardholderName}
                                </div>
                              </div>
                            </div>
                          )}
                          {detail.cardLast4 && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">Number</div>
                                <div className="detail-field-value mono">
                                  •••• •••• •••• {detail.cardLast4}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="icon-ghost-btn sm"
                                aria-label="Copy card number"
                                title="Copy card number"
                                onClick={() =>
                                  void handleCopyExtraField(
                                    detail.itemId,
                                    "card_number",
                                    "card number",
                                  )
                                }
                              >
                                <CopyIcon size={15} />
                              </button>
                            </div>
                          )}
                          {detail.cardExpiry && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">Expiry</div>
                                <div className="detail-field-value mono">
                                  {detail.cardExpiry}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() =>
                                  void handleCopyExtraField(
                                    detail.itemId,
                                    "card_cvv",
                                    "CVV",
                                  )
                                }
                              >
                                Copy CVV
                              </button>
                            </div>
                          )}
                        </>
                      )}

                      {detail.itemType === "identity" && (
                        <>
                          {detail.identityFullName && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Full name
                                </div>
                                <div className="detail-field-value">
                                  {detail.identityFullName}
                                </div>
                              </div>
                            </div>
                          )}
                          {detail.identityEmail && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">Email</div>
                                <div className="detail-field-value">
                                  {detail.identityEmail}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="icon-ghost-btn sm"
                                aria-label="Copy email"
                                title="Copy email"
                                onClick={() =>
                                  void handleCopyExtraField(
                                    detail.itemId,
                                    "email",
                                    "email",
                                  )
                                }
                              >
                                <CopyIcon size={15} />
                              </button>
                            </div>
                          )}
                        </>
                      )}

                      {detail.itemType === "ssh_key" && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">
                              Fingerprint
                            </div>
                            <div className="detail-field-value mono">
                              {detail.sshFingerprint || "SSH key"}
                            </div>
                          </div>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "ssh_public_key",
                                "public key",
                              )
                            }
                          >
                            Public key
                          </button>
                        </div>
                      )}

                      {detail.itemType === "api_credential" && (
                        <>
                          {detail.apiService && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Service
                                </div>
                                <div className="detail-field-value">
                                  {detail.apiService}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() =>
                                  void handleCopyExtraField(
                                    detail.itemId,
                                    "api_key",
                                    "API key",
                                  )
                                }
                              >
                                Copy key
                              </button>
                            </div>
                          )}
                          {detail.apiEndpoint && (
                            <div className="detail-field">
                              <div className="detail-field-info">
                                <div className="detail-field-label">
                                  Endpoint
                                </div>
                                <div className="detail-field-value mono">
                                  {detail.apiEndpoint}
                                </div>
                              </div>
                              {detail.hasPassword && (
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  onClick={() =>
                                    void handleCopyExtraField(
                                      detail.itemId,
                                      "api_secret",
                                      "API secret",
                                    )
                                  }
                                >
                                  Secret
                                </button>
                              )}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}

                  {/* TOTP Spotlight Card */}
                  {detail.itemType === "login" && detail.hasTotp && (
                    <div className="totp-card">
                      <div className="detail-field-info">
                        <div className="detail-field-label">One-time code</div>
                        <div className="totp-inline">
                          <span className="totp-code">
                            {detail.totpCode
                              ? formatTotpCode(detail.totpCode)
                              : "------"}
                          </span>
                          <span className="totp-countdown">
                            {(() => {
                              const period = detail.totpPeriod ?? 30;
                              const rem = totpRemaining ?? period;
                              const r = 7;
                              const c = 2 * Math.PI * r;
                              const offset =
                                c * (1 - Math.max(0, rem) / period);
                              return (
                                <svg
                                  className="totp-ring"
                                  viewBox="0 0 18 18"
                                  aria-hidden="true"
                                >
                                  <circle
                                    cx="9"
                                    cy="9"
                                    r={r}
                                    fill="none"
                                    stroke="#D8E4FF"
                                    strokeWidth="2"
                                  />
                                  <circle
                                    cx="9"
                                    cy="9"
                                    r={r}
                                    fill="none"
                                    stroke={rem <= 5 ? "#D97706" : "#5068FC"}
                                    strokeWidth="2"
                                    strokeDasharray={c}
                                    strokeDashoffset={offset}
                                    strokeLinecap="round"
                                    transform="rotate(-90 9 9)"
                                  />
                                </svg>
                              );
                            })()}
                            <span>
                              {totpRemaining ?? detail.totpPeriod ?? 30}s
                            </span>
                          </span>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="icon-ghost-btn sm"
                        aria-label="Copy one-time code"
                        title="Copy one-time code"
                        onClick={() =>
                          void handleCopyItemField(detail.itemId, "totp")
                        }
                      >
                        <CopyIcon size={15} />
                      </button>
                    </div>
                  )}

                  {/* Websites & Passkeys Card */}
                  {(detail.urls.length > 0 || detail.passkeyCount > 0) && (
                    <div className="detail-card">
                      {detail.urls.map((url) => (
                        <div key={url} className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Website</div>
                            <div className="detail-url">{url}</div>
                          </div>
                        </div>
                      ))}

                      {detail.passkeyCount > 0 && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Passkeys</div>
                            <div className="detail-field-value">
                              {detail.passkeyCount}{" "}
                              {detail.passkeyCount === 1
                                ? "passkey"
                                : "passkeys"}
                            </div>
                          </div>
                          <span className="detail-status-text">Active</span>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Notes Card */}
                  {detail.notes && (
                    <div className="detail-card">
                      <div className="detail-field">
                        <div className="detail-field-info">
                          <div className="detail-field-label">Notes</div>
                          <div className="detail-notes">{detail.notes}</div>
                        </div>
                        <button
                          type="button"
                          className="icon-ghost-btn sm"
                          aria-label="Copy notes"
                          title="Copy notes"
                          onClick={() =>
                            void handleCopyExtraField(
                              detail.itemId,
                              "notes",
                              "notes",
                            )
                          }
                        >
                          <CopyIcon size={15} />
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="detail-updated">
                    Updated {detail.updatedAt.slice(0, 10)}
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        {/* Mode C: Password Generator */}
        {view === "generator" && (
          <div className="gen-body">
            {(error || notice) && (
              <div className="banner-stack">
                {error && <div className="error">{error}</div>}
                {notice && <div className="notice">{notice}</div>}
              </div>
            )}

            <div className="section-header">
              <h2 className="section-label">Password generator</h2>
            </div>

            <div className="gen-card">
              {generated && (
                <>
                  <div className="gen-output-box">
                    <div className="gen-output">{generated.secret}</div>
                    <button
                      type="button"
                      className="icon-ghost-btn sm"
                      aria-label="Copy generated password"
                      title="Copy password"
                      onClick={() => {
                        void copySecret(
                          generated.secret,
                          CLIPBOARD_AUTO_CLEAR_MS,
                        );
                        flashNotice("Copied password (clears in 30s).");
                      }}
                    >
                      <CopyIcon size={15} />
                    </button>
                  </div>
                  <div className="gen-meta-row">
                    <span className={entropyClass(generated.entropy.tier)}>
                      {generated.entropy.tier.replace("_", " ")}
                    </span>
                    <span>{generated.entropy.bits.toFixed(0)} bits</span>
                  </div>
                </>
              )}
              <label className="gen-slider-label">
                <span>Length: {genOpts.length}</span>
                <input
                  type="range"
                  min={8}
                  max={64}
                  value={genOpts.length}
                  onChange={(e) =>
                    setGenOpts((o) => ({
                      ...o,
                      length: Number(e.target.value),
                    }))
                  }
                />
              </label>
              <div className="gen-options">
                <label className="gen-checkbox">
                  <input
                    type="checkbox"
                    checked={genOpts.uppercase}
                    onChange={(e) =>
                      setGenOpts((o) => ({
                        ...o,
                        uppercase: e.target.checked,
                      }))
                    }
                  />
                  Uppercase (A–Z)
                </label>
                <label className="gen-checkbox">
                  <input
                    type="checkbox"
                    checked={genOpts.lowercase}
                    onChange={(e) =>
                      setGenOpts((o) => ({
                        ...o,
                        lowercase: e.target.checked,
                      }))
                    }
                  />
                  Lowercase (a–z)
                </label>
                <label className="gen-checkbox">
                  <input
                    type="checkbox"
                    checked={genOpts.digits}
                    onChange={(e) =>
                      setGenOpts((o) => ({ ...o, digits: e.target.checked }))
                    }
                  />
                  Numbers (0–9)
                </label>
                <label className="gen-checkbox">
                  <input
                    type="checkbox"
                    checked={genOpts.symbols}
                    onChange={(e) =>
                      setGenOpts((o) => ({ ...o, symbols: e.target.checked }))
                    }
                  />
                  Symbols
                </label>
                <label className="gen-checkbox">
                  <input
                    type="checkbox"
                    checked={genOpts.exclude_ambiguous}
                    onChange={(e) =>
                      setGenOpts((o) => ({
                        ...o,
                        exclude_ambiguous: e.target.checked,
                      }))
                    }
                  />
                  Avoid ambiguous
                </label>
              </div>
              <button
                type="button"
                className="btn btn-full"
                onClick={() => void handleGenerate()}
              >
                <RefreshIcon size={14} />
                Regenerate
              </button>
            </div>
          </div>
        )}
      </main>

      {/* Minimal Bottom Bar (44px, borderless 2-tab + ghost Lock) */}
      <footer className="bottom-bar">
        <div className="bottom-tabs" role="tablist" aria-label="View switch">
          <button
            type="button"
            role="tab"
            aria-selected={view === "vault" || view === "detail"}
            className={`bottom-tab ${view === "vault" || view === "detail" ? "active" : ""}`}
            onClick={() => {
              if (view === "detail") {
                handleBackToVault();
              } else {
                setView("vault");
              }
            }}
          >
            <ShieldIcon size={14} />
            Vault
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "generator"}
            className={`bottom-tab ${view === "generator" ? "active" : ""}`}
            onClick={() => {
              setSelectedItemId(null);
              setDetail(null);
              setRevealedPassword(null);
              setView("generator");
            }}
          >
            <SparkleKeyIcon size={14} />
            Generator
          </button>
        </div>

        <button
          type="button"
          className="icon-ghost-btn sm"
          aria-label="Lock vault"
          title="Lock vault"
          onClick={() => void handleLock()}
        >
          <LockIcon size={15} />
        </button>
      </footer>

      {/* Slide-Over Vault & Account Drawer */}
      {drawerOpen && (
        <div
          className="drawer-backdrop"
          role="presentation"
          onClick={() => setDrawerOpen(false)}
        >
          <aside
            className="drawer-panel"
            role="dialog"
            aria-modal="true"
            aria-label="Vaults and account menu"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="drawer-header">
              <PasswowldWordmark />
              <button
                type="button"
                className="icon-ghost-btn sm"
                aria-label="Close menu"
                onClick={() => setDrawerOpen(false)}
              >
                <CloseIcon size={16} />
              </button>
            </div>

            <div className="drawer-account">
              <div className="account-avatar" aria-hidden="true">
                {initialFor(status.accountEmail ?? "P")}
              </div>
              <div className="account-meta">
                <div className="account-email">
                  {status.accountEmail ?? "Passwowld account"}
                </div>
                <div className="account-sub">
                  {status.syncing ? "Syncing…" : "Synced"}
                </div>
              </div>
            </div>

            <div className="drawer-scroll">
              <div>
                <div className="drawer-section-label">Vaults</div>
                <div className="drawer-list">
                  <button
                    type="button"
                    className={`drawer-item ${selectedVaultId === null ? "active" : ""}`}
                    onClick={() => {
                      setSelectedVaultId(null);
                      setView("vault");
                      setDrawerOpen(false);
                    }}
                  >
                    <span className="drawer-icon" aria-hidden="true">
                      <ShieldIcon size={14} />
                    </span>
                    <span className="drawer-item-label">All items</span>
                    <span className="drawer-count">{totalVaultItemCount}</span>
                  </button>

                  {vaults.map((v) => (
                    <button
                      key={v.vaultId}
                      type="button"
                      className={`drawer-item ${selectedVaultId === v.vaultId ? "active" : ""}`}
                      onClick={() => {
                        setSelectedVaultId(v.vaultId);
                        setView("vault");
                        setDrawerOpen(false);
                      }}
                    >
                      <span className="drawer-icon" aria-hidden="true">
                        <FolderIcon size={14} />
                      </span>
                      <span className="drawer-item-label">{v.name}</span>
                      <span className="drawer-count">{v.itemCount}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="drawer-divider" />

              <div>
                <div className="drawer-section-label">Type</div>
                <div className="drawer-list">
                  {TYPE_FILTERS.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      className={`drawer-item ${typeFilter === f.id ? "active" : ""}`}
                      onClick={() => {
                        setTypeFilter(f.id);
                        setView("vault");
                        setDrawerOpen(false);
                      }}
                    >
                      <span className="drawer-item-label">{f.label}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="drawer-divider" />

              <div>
                <div className="drawer-section-label">Account</div>
                <div className="drawer-list">
                  <button
                    type="button"
                    className="drawer-item"
                    disabled={busy}
                    onClick={() => {
                      setDrawerOpen(false);
                      void handleSync();
                    }}
                  >
                    <span className="drawer-icon" aria-hidden="true">
                      <RefreshIcon size={14} />
                    </span>
                    <span className="drawer-item-label">
                      {status.syncing ? "Syncing…" : "Sync now"}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="drawer-item"
                    onClick={() => {
                      setDrawerOpen(false);
                      setView("vault");
                      setShowPinSetup(true);
                    }}
                  >
                    <span className="drawer-icon" aria-hidden="true">
                      <PinIcon size={14} />
                    </span>
                    <span className="drawer-item-label">
                      {status.hasQuickPin ? "Change PIN" : "Set PIN"}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="drawer-item"
                    onClick={() => void handleLock()}
                  >
                    <span className="drawer-icon" aria-hidden="true">
                      <LockIcon size={14} />
                    </span>
                    <span className="drawer-item-label">Lock vault</span>
                  </button>

                  <button
                    type="button"
                    className="drawer-item danger"
                    onClick={() => void handleLogout()}
                  >
                    <span className="drawer-icon" aria-hidden="true">
                      <LogOutIcon size={14} />
                    </span>
                    <span className="drawer-item-label">Sign out</span>
                  </button>
                </div>
              </div>
            </div>

            <div className="drawer-footer">
              <span
                className={`sync-dot ${status.syncing ? "syncing" : ""}`}
                aria-hidden="true"
              />
              <span>
                {status.syncing ? "Syncing" : `Synced · seq ${status.lastSyncSeq}`} ·{" "}
                {status.itemCount} items
              </span>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
