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
  BoltFillIcon,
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
type ItemTypeFilter = "all" | "login" | "card" | "secure_note" | "ssh_key" | "api_credential";

const TYPE_FILTERS: ReadonlyArray<{ id: ItemTypeFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "login", label: "Login" },
  { id: "card", label: "Card" },
  { id: "secure_note", label: "Note" },
  { id: "ssh_key", label: "SSH" },
  { id: "api_credential", label: "API" },
];

const BADGE_PALETTES: ReadonlyArray<{ bg: string; fg: string; border: string }> = [
  { bg: "#EEF2FF", fg: "#2345E6", border: "#C7DCFF" },
  { bg: "#EAF6FD", fg: "#0369A1", border: "#BAE6FD" },
  { bg: "#ECFDF5", fg: "#15803D", border: "#BBF7D0" },
  { bg: "#F5F3FF", fg: "#6D28D9", border: "#DDD6FE" },
  { bg: "#FFFBEB", fg: "#B45309", border: "#FDE68A" },
  { bg: "#FDF2F8", fg: "#BE185D", border: "#FBCFE8" },
];

function badgeStyleFor(seed: string, itemType?: PopupItemType): React.CSSProperties {
  if (itemType === "card") {
    return { background: "#EAF6FD", color: "#0369A1", borderColor: "#BAE6FD" };
  }
  if (itemType === "secure_note") {
    return { background: "#FFFBEB", color: "#B45309", borderColor: "#FDE68A" };
  }
  if (itemType === "ssh_key") {
    return { background: "#F5F3FF", color: "#6D28D9", borderColor: "#DDD6FE" };
  }
  if (itemType === "api_credential") {
    return { background: "#ECFDF5", color: "#15803D", borderColor: "#BBF7D0" };
  }
  let hash = 0;
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  const palette = BADGE_PALETTES[Math.abs(hash) % BADGE_PALETTES.length]!;
  return {
    background: palette.bg,
    color: palette.fg,
    borderColor: palette.border,
  };
}

function initialFor(title: string): string {
  const trimmed = title.trim();
  return trimmed ? trimmed.slice(0, 1).toUpperCase() : "P";
}

function renderItemBadge(
  title: string,
  itemType: PopupItemType = "login",
  small = false,
): React.ReactElement {
  const cls = small ? "item-badge sm" : "item-badge";
  const style = badgeStyleFor(title, itemType);
  let content: React.ReactNode = initialFor(title);
  if (itemType === "card") content = <CardIcon size={small ? 14 : 16} />;
  else if (itemType === "secure_note") content = <NoteIcon size={small ? 14 : 16} />;
  else if (itemType === "ssh_key") content = <TerminalIcon size={small ? 14 : 16} />;
  else if (itemType === "api_credential") content = <CodeIcon size={small ? 14 : 16} />;
  else if (itemType === "identity") content = <UserBadgeIcon size={small ? 14 : 16} />;
  return (
    <span className={cls} style={style} aria-hidden="true">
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

function entropyBadgeClass(tier: string): string {
  const normalized = tier.toLowerCase();
  if (normalized.includes("weak") || normalized.includes("poor")) {
    return "entropy-pill weak";
  }
  if (normalized.includes("fair") || normalized.includes("medium")) {
    return "entropy-pill fair";
  }
  return "entropy-pill";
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
    setTimeout(() => setNotice((cur) => (cur === msg ? null : cur)), 3200);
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
      // Safe fallback if connected to an older backend implementing only POPUP_SEARCH.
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

  // Live search + vault filter refresh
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

  // Live TOTP countdown when viewing item detail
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

  // Auto-generate initial password when opening generator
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

  // Escape closes drawer / returns from detail view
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
        secretKey,
      });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      if ("loginStatus" in res && res.loginStatus === "requires_2fa") {
        setChallengeId(res.challengeId);
        return;
      }
      if ("status" in res) {
        setStatus(res.status);
        setMasterPassword("");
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
      flashNotice("Quick PIN saved (encrypted in IndexedDB).");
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
    // Graceful fallback: copy password if tab page has no content script (e.g. restricted URL).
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
          <div className="auth-owl-badge">
            <OwlMark size={26} />
          </div>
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
          <span className="locked-pill">
            <span className="sync-dot locked" aria-hidden="true" />
            Locked
          </span>
        </header>

        <div className="auth-body">
          {error && <div className="error">{error}</div>}

          <div className="auth-shell">
            <div className="auth-hero">
              <div className="auth-owl-badge">
                <OwlMark size={26} />
              </div>
              <h1 className="auth-title">
                {challengeId
                  ? "Verify Identity"
                  : status?.loggedIn && status.hasQuickPin
                    ? "Welcome back"
                    : "Zero-Knowledge Vault"}
              </h1>
              <p className="auth-subtitle">
                {challengeId
                  ? "Enter your 2FA TOTP or recovery code."
                  : status?.loggedIn && status.hasQuickPin
                    ? `Signed in as ${status.accountEmail}`
                    : "Unlock with your Master Password and 128-bit Secret Key."}
              </p>
            </div>

            {challengeId ? (
              <form onSubmit={(e) => void handle2fa(e)} className="list">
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
              <form onSubmit={(e) => void handleUnlockPin(e)} className="list">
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
                  className="btn btn-secondary btn-full"
                  type="button"
                  onClick={() => void handleLogout()}
                >
                  Sign in with Master Password
                </button>
              </form>
            ) : (
              <form onSubmit={(e) => void handleLogin(e)} className="list">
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
                <label>
                  Secret Key (PW1-...)
                  <input
                    className="mono"
                    type="text"
                    value={secretKey}
                    onChange={(e) => setSecretKey(e.target.value)}
                    placeholder="PW1-..."
                    required
                  />
                </label>
                <button className="btn btn-full" type="submit" disabled={busy}>
                  {busy ? "Signing in…" : "Sign in"}
                </button>
              </form>
            )}
          </div>
        </div>

        <footer className="bottom-bar">
          <span className="footer-meta">
            <span className="sync-dot locked" aria-hidden="true" />
            <span>
              {status
                ? `seq ${status.lastSyncSeq} • ${status.itemCount} items`
                : "Disconnected"}
            </span>
          </span>
        </footer>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // Unlocked Proton Pass-Inspired Workspace
  // ---------------------------------------------------------------------------
  return (
    <div className="app">
      {/* Unified Top Header Bar */}
      <header className="top-header">
        <button
          type="button"
          className="menu-btn"
          aria-label="Open menu"
          aria-expanded={drawerOpen}
          title="Vaults & account menu"
          onClick={() => setDrawerOpen(true)}
        >
          <MenuIcon size={18} />
          {selectedVaultId && (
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
            aria-label="Search in Passwowld"
            placeholder={
              activeVaultName
                ? `Search in ${activeVaultName}…`
                : "Search in Passwowld…"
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
              <CloseIcon size={11} />
            </button>
          )}
        </div>

        <button
          type="button"
          className={`quick-fab ${view === "generator" ? "active" : ""}`}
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
          {view === "generator" ? (
            <ShieldIcon size={16} />
          ) : (
            <SparkleKeyIcon size={16} />
          )}
        </button>
      </header>

      {/* Compact Type Filter & Status Strip */}
      {view === "vault" && (
        <div className="filter-strip">
          <div className="filter-chips" role="tablist" aria-label="Filter items">
            {TYPE_FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                role="tab"
                aria-selected={typeFilter === f.id}
                className={`chip ${typeFilter === f.id ? "active" : ""}`}
                onClick={() => setTypeFilter(f.id)}
              >
                {f.label}
              </button>
            ))}
          </div>
          <span className={`sync-pill ${status.syncing ? "syncing" : ""}`}>
            <span
              className={`sync-dot ${status.syncing ? "syncing" : ""}`}
              aria-hidden="true"
            />
            {status.syncing ? "Syncing" : "Synced"}
          </span>
        </div>
      )}

      {/* Main Scrollable Workspace */}
      <main className="scroll-body">
        {error && <div className="error">{error}</div>}
        {notice && <div className="notice">{notice}</div>}

        {showPinSetup && (
          <form onSubmit={(e) => void handleSetPin(e)} className="list pin-card">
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
                className="btn btn-secondary btn-xs"
                onClick={() => setShowPinSetup(false)}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-xs">
                Save PIN
              </button>
            </div>
          </form>
        )}

        {/* Mode A: Unified Vault List (Suggestions + All Items) */}
        {view === "vault" && (
          <>
            {showSuggestions && visibleSuggestions.length > 0 && (
              <section className="section-block" aria-label="Tab suggestions">
                <div className="section-header">
                  <span className="section-label suggestions">
                    SUGGESTIONS FOR {(currentHost || "THIS TAB").toUpperCase()}
                  </span>
                  <span className="section-count">
                    {visibleSuggestions.length}
                  </span>
                </div>
                <div className="grouped-card suggestions">
                  {visibleSuggestions.map((m) => (
                    <div key={m.itemId} className="suggestion-row">
                      <div className="suggestion-top">
                        <button
                          type="button"
                          className="item-row-main"
                          onClick={() => void handleOpenDetail(m.itemId)}
                        >
                          {renderItemBadge(m.title, "login")}
                          <div className="item-meta">
                            <div className="item-title">{m.title}</div>
                            <div className="item-sub">
                              {m.username || currentHost || "Login"}
                            </div>
                          </div>
                          <ChevronRightIcon size={14} className="chevron" />
                        </button>
                      </div>
                      <div className="suggestion-actions">
                        <button
                          type="button"
                          className="btn btn-xs"
                          onClick={() => void handleFillItem(m.itemId)}
                        >
                          <BoltFillIcon size={11} />
                          Fill
                        </button>
                        <button
                          type="button"
                          className="btn btn-soft btn-xs"
                          onClick={() =>
                            void handleCopyItemField(m.itemId, "username")
                          }
                        >
                          User
                        </button>
                        <button
                          type="button"
                          className="btn btn-soft btn-xs"
                          onClick={() =>
                            void handleCopyItemField(m.itemId, "password")
                          }
                        >
                          Pass
                        </button>
                        {m.hasTotp && (
                          <button
                            type="button"
                            className="btn btn-totp btn-xs"
                            onClick={() =>
                              void handleCopyItemField(m.itemId, "totp")
                            }
                          >
                            2FA
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            <section className="section-block" aria-label="Vault items">
              <div className="section-header">
                <span className="section-label">
                  {searchQuery.trim()
                    ? "SEARCH RESULTS"
                    : activeVaultName
                      ? activeVaultName.toUpperCase()
                      : showSuggestions && visibleSuggestions.length > 0
                        ? "OTHER ITEMS"
                        : "ALL ITEMS"}
                </span>
                <span className="section-count">{filteredItems.length}</span>
              </div>

              {filteredItems.length === 0 ? (
                <div className="empty-card">
                  {searchQuery.trim()
                    ? `No items match "${searchQuery.trim()}".`
                    : visibleSuggestions.length > 0
                      ? "All matching items are shown in suggestions above."
                      : "No items in this view yet."}
                </div>
              ) : (
                <div className="grouped-card">
                  {filteredItems.map((item) => (
                    <div key={item.itemId} className="item-row">
                      <button
                        type="button"
                        className="item-row-main"
                        onClick={() => void handleOpenDetail(item.itemId)}
                      >
                        {renderItemBadge(item.title, item.itemType)}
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
                        {item.hasTotp && (
                          <span className="badge-2fa">2FA</span>
                        )}
                        <ChevronRightIcon size={14} className="chevron" />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}

        {/* Mode B: In-Popup Item Detail View */}
        {view === "detail" && (
          <div className="list">
            <div className="detail-topbar">
              <button
                type="button"
                className="back-btn"
                onClick={handleBackToVault}
              >
                <BackIcon size={15} />
                Back
              </button>
              {detail && renderItemBadge(detail.title, detail.itemType, true)}
              <div className="detail-title-wrap">
                <div className="detail-title">
                  {detail ? detail.title : "Loading…"}
                </div>
                {detail && (
                  <span className="detail-vault-pill">{detail.vaultName}</span>
                )}
              </div>
            </div>

            {!detail ? (
              <div className="empty-card">Loading item details…</div>
            ) : (
              <>
                {detail.itemType === "login" && selectedDetailMatchesTab && (
                  <button
                    type="button"
                    className="btn btn-full"
                    onClick={() => void handleFillItem(detail.itemId)}
                  >
                    <BoltFillIcon size={13} />
                    Fill on {currentHost || "this site"}
                  </button>
                )}

                <div className="grouped-card">
                  {detail.itemType === "login" && (
                    <>
                      {detail.username && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Username</div>
                            <div className="detail-field-value">
                              {detail.username}
                            </div>
                          </div>
                          <button
                            type="button"
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyItemField(detail.itemId, "username")
                            }
                          >
                            <CopyIcon size={12} />
                            Copy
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
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "email",
                                "email",
                              )
                            }
                          >
                            <CopyIcon size={12} />
                            Copy
                          </button>
                        </div>
                      )}

                      {detail.hasPassword && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Password</div>
                            <div className="detail-field-value mono">
                              {revealedPassword ?? "••••••••••••"}
                            </div>
                          </div>
                          <div className="detail-field-actions">
                            <button
                              type="button"
                              className="btn btn-secondary btn-icon-xs"
                              aria-label={
                                revealedPassword
                                  ? "Hide password"
                                  : "Reveal password"
                              }
                              onClick={() =>
                                void handleToggleRevealPassword(detail.itemId)
                              }
                            >
                              {revealedPassword ? (
                                <EyeOffIcon size={14} />
                              ) : (
                                <EyeIcon size={14} />
                              )}
                            </button>
                            <button
                              type="button"
                              className="btn btn-xs"
                              onClick={() =>
                                void handleCopyItemField(
                                  detail.itemId,
                                  "password",
                                )
                              }
                            >
                              <CopyIcon size={12} />
                              Copy
                            </button>
                          </div>
                        </div>
                      )}

                      {detail.hasTotp && (
                        <div className="totp-block">
                          <div>
                            <div className="detail-field-label">
                              One-Time Code (2FA)
                            </div>
                            <div className="totp-code">
                              {detail.totpCode
                                ? formatTotpCode(detail.totpCode)
                                : "------"}
                            </div>
                            <div className="totp-timer">
                              <span>
                                Refreshes in{" "}
                                {totpRemaining ?? detail.totpPeriod ?? 30}s
                              </span>
                            </div>
                          </div>
                          <div className="detail-field-actions">
                            {(() => {
                              const period = detail.totpPeriod ?? 30;
                              const rem = totpRemaining ?? period;
                              const r = 11;
                              const c = 2 * Math.PI * r;
                              const offset = c * (1 - Math.max(0, rem) / period);
                              return (
                                <svg
                                  className="totp-ring"
                                  viewBox="0 0 28 28"
                                  aria-hidden="true"
                                >
                                  <circle
                                    cx="14"
                                    cy="14"
                                    r={r}
                                    fill="none"
                                    stroke="#C7DCFF"
                                    strokeWidth="2.5"
                                  />
                                  <circle
                                    cx="14"
                                    cy="14"
                                    r={r}
                                    fill="none"
                                    stroke={rem <= 5 ? "#D97706" : "#5068FC"}
                                    strokeWidth="2.5"
                                    strokeDasharray={c}
                                    strokeDashoffset={offset}
                                    strokeLinecap="round"
                                    transform="rotate(-90 14 14)"
                                  />
                                </svg>
                              );
                            })()}
                            <button
                              type="button"
                              className="btn btn-totp btn-xs"
                              onClick={() =>
                                void handleCopyItemField(detail.itemId, "totp")
                              }
                            >
                              Copy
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
                            <div className="detail-field-label">Cardholder</div>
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
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "card_number",
                                "card number",
                              )
                            }
                          >
                            Copy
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
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "card_cvv",
                                "CVV",
                              )
                            }
                          >
                            CVV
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
                            <div className="detail-field-label">Full Name</div>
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
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "email",
                                "email",
                              )
                            }
                          >
                            Copy
                          </button>
                        </div>
                      )}
                    </>
                  )}

                  {detail.itemType === "ssh_key" && (
                    <div className="detail-field">
                      <div className="detail-field-info">
                        <div className="detail-field-label">Fingerprint</div>
                        <div className="detail-field-value mono">
                          {detail.sshFingerprint || "SSH key"}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-soft btn-xs"
                        onClick={() =>
                          void handleCopyExtraField(
                            detail.itemId,
                            "ssh_public_key",
                            "public key",
                          )
                        }
                      >
                        Public Key
                      </button>
                    </div>
                  )}

                  {detail.itemType === "api_credential" && (
                    <>
                      {detail.apiService && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Service</div>
                            <div className="detail-field-value">
                              {detail.apiService}
                            </div>
                          </div>
                          <button
                            type="button"
                            className="btn btn-soft btn-xs"
                            onClick={() =>
                              void handleCopyExtraField(
                                detail.itemId,
                                "api_key",
                                "API key",
                              )
                            }
                          >
                            Key
                          </button>
                        </div>
                      )}
                      {detail.apiEndpoint && (
                        <div className="detail-field">
                          <div className="detail-field-info">
                            <div className="detail-field-label">Endpoint</div>
                            <div className="detail-field-value mono">
                              {detail.apiEndpoint}
                            </div>
                          </div>
                          {detail.hasPassword && (
                            <button
                              type="button"
                              className="btn btn-xs"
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

                {(detail.urls.length > 0 || detail.passkeyCount > 0) && (
                  <div className="grouped-card">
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
                            {detail.passkeyCount} hardware-bound{" "}
                            {detail.passkeyCount === 1 ? "passkey" : "passkeys"}
                          </div>
                        </div>
                        <span className="sync-pill">Active</span>
                      </div>
                    )}
                  </div>
                )}

                {detail.notes && (
                  <div className="grouped-card">
                    <div className="detail-field">
                      <div className="detail-field-label">Notes</div>
                      <button
                        type="button"
                        className="btn btn-soft btn-xs"
                        onClick={() =>
                          void handleCopyExtraField(
                            detail.itemId,
                            "notes",
                            "notes",
                          )
                        }
                      >
                        <CopyIcon size={12} />
                        Copy
                      </button>
                    </div>
                    <div className="detail-notes">{detail.notes}</div>
                  </div>
                )}

                <div className="detail-updated">
                  Updated {detail.updatedAt.slice(0, 10)}
                </div>
              </>
            )}
          </div>
        )}

        {/* Mode C: Password Generator */}
        {view === "generator" && (
          <div className="list">
            <h2 className="gen-heading">Password Generator</h2>
            <div className="gen-card">
              {generated && (
                <>
                  <div className="gen-output">{generated.secret}</div>
                  <div className="row">
                    <span className={entropyBadgeClass(generated.entropy.tier)}>
                      {generated.entropy.bits.toFixed(0)} bits •{" "}
                      {generated.entropy.tier.replace("_", " ")}
                    </span>
                    <button
                      type="button"
                      className="btn btn-soft btn-xs"
                      onClick={() => {
                        void copySecret(
                          generated.secret,
                          CLIPBOARD_AUTO_CLEAR_MS,
                        );
                        flashNotice("Copied password (auto-clears in 30s).");
                      }}
                    >
                      <CopyIcon size={12} />
                      Copy
                    </button>
                  </div>
                </>
              )}
              <label>
                Length: {genOpts.length}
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
              <div className="checkbox-row">
                <label>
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
                  A-Z
                </label>
                <label>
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
                  a-z
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={genOpts.digits}
                    onChange={(e) =>
                      setGenOpts((o) => ({ ...o, digits: e.target.checked }))
                    }
                  />
                  0-9
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={genOpts.symbols}
                    onChange={(e) =>
                      setGenOpts((o) => ({ ...o, symbols: e.target.checked }))
                    }
                  />
                  Symbols
                </label>
                <label>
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
                  No ambiguous
                </label>
              </div>
              <button
                type="button"
                className="btn btn-full"
                onClick={() => void handleGenerate()}
              >
                <RefreshIcon size={14} />
                Generate Password
              </button>
            </div>
          </div>
        )}
      </main>

      {/* Slim Bottom Utility Bar */}
      <footer className="bottom-bar">
        <div className="bottom-switch" role="tablist" aria-label="View switch">
          <button
            type="button"
            role="tab"
            aria-selected={view === "vault" || view === "detail"}
            className={`switch-btn ${view === "vault" || view === "detail" ? "active" : ""}`}
            onClick={() => {
              if (view === "detail") {
                handleBackToVault();
              } else {
                setView("vault");
              }
            }}
          >
            <ShieldIcon size={12} />
            Vault
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === "generator"}
            className={`switch-btn ${view === "generator" ? "active" : ""}`}
            onClick={() => {
              setSelectedItemId(null);
              setDetail(null);
              setRevealedPassword(null);
              setView("generator");
            }}
          >
            <SparkleKeyIcon size={12} />
            Generator
          </button>
        </div>

        <span className="footer-meta">
          <span
            className={`sync-dot ${status.syncing ? "syncing" : ""}`}
            aria-hidden="true"
          />
          <span>
            seq {status.lastSyncSeq} • {status.itemCount} items
          </span>
        </span>

        <button
          type="button"
          className="footer-lock-btn"
          aria-label="Lock vault"
          onClick={() => void handleLock()}
        >
          <LockIcon size={12} />
          Lock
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
                className="drawer-close"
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
                  {status.syncing ? "Syncing vault…" : "Zero-knowledge synced"}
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
                    <span className="drawer-vault-badge" aria-hidden="true">
                      <ShieldIcon size={13} />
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
                      <span
                        className="drawer-vault-badge"
                        style={
                          v.color
                            ? { background: `${v.color}1a`, color: v.color }
                            : undefined
                        }
                        aria-hidden="true"
                      >
                        <FolderIcon size={13} />
                      </span>
                      <span className="drawer-item-label">{v.name}</span>
                      <span className="drawer-count">{v.itemCount}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="drawer-divider" />

              <div>
                <div className="drawer-section-label">Account &amp; Sync</div>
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
                    <RefreshIcon size={15} />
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
                    <PinIcon size={15} />
                    <span className="drawer-item-label">
                      {status.hasQuickPin ? "Change PIN" : "Set PIN"}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="drawer-item"
                    onClick={() => void handleLock()}
                  >
                    <LockIcon size={15} />
                    <span className="drawer-item-label">Lock vault</span>
                  </button>

                  <button
                    type="button"
                    className="drawer-item danger"
                    onClick={() => void handleLogout()}
                  >
                    <LogOutIcon size={15} />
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
                seq {status.lastSyncSeq} • {status.itemCount} items
              </span>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
