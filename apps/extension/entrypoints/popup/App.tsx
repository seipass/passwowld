import React, { useCallback, useEffect, useState } from "react";
import { browser } from "wxt/browser";
import {
  CLIPBOARD_AUTO_CLEAR_MS,
  type CopyableField,
  type OriginMatchSummary,
  type PaletteSearchSummary,
  type PopupMessage,
  type PopupResponse,
} from "../../src/shared/messages";
import type {
  GeneratedSecretResult,
  PasswordOptions,
  SyncStatus,
} from "../../src/shared/types";
import { OwlMark, PasswowldWordmark } from "./Brand";

type ActiveTab = "tab" | "search" | "generator";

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
    void navigator.clipboard.readText().then((cur) => {
      if (cur === value) {
        return navigator.clipboard.writeText("");
      }
      return undefined;
    }).catch(() => undefined);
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

  // Unlocked views
  const [activeTab, setActiveTab] = useState<ActiveTab>("tab");
  const [tabOrigin, setTabOrigin] = useState("");
  const [tabMatches, setTabMatches] = useState<OriginMatchSummary[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<PaletteSearchSummary[]>([]);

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
    setTimeout(() => setNotice((cur) => (cur === msg ? null : cur)), 3500);
  }, []);

  const loadTabMatches = useCallback(async () => {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const url = tabs[0]?.url;
    if (!url) return;
    const res = await sendPopup({ type: "POPUP_GET_TAB_MATCHES", tabUrl: url });
    if (res.ok && "matches" in res) {
      setTabOrigin(res.origin);
      setTabMatches(res.matches);
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const res = await sendPopup({ type: "POPUP_GET_STATUS" });
      if (res.ok && "status" in res) {
        setStatus(res.status);
        if (res.status.unlocked) {
          await loadTabMatches();
        }
      } else if (!res.ok) {
        setError(res.error);
      }
    } finally {
      setLoading(false);
    }
  }, [loadTabMatches]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  useEffect(() => {
    if (!status?.unlocked || activeTab !== "search") return;
    let cancelled = false;
    void sendPopup({ type: "POPUP_SEARCH", query: searchQuery }).then((res) => {
      if (!cancelled && res.ok && "results" in res) {
        setSearchResults(res.results);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [activeTab, searchQuery, status?.unlocked]);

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
        await loadTabMatches();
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
        await loadTabMatches();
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
        await loadTabMatches();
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
    const res = await sendPopup({ type: "POPUP_LOCK" });
    if (res.ok && "status" in res) {
      setStatus(res.status);
      setTabMatches([]);
      setSearchResults([]);
    }
  };

  const handleSync = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await sendPopup({ type: "POPUP_SYNC_NOW" });
      if (res.ok && "status" in res) {
        setStatus(res.status);
        await loadTabMatches();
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

  if (loading) {
    return (
      <div className="app">
        <div className="content content-center">
          <div className="auth-owl-badge">
            <OwlMark size={26} />
          </div>
          <p className="muted">Loading Passwowld…</p>
        </div>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="header">
        <div className="brand-group">
          <PasswowldWordmark />
          {status?.unlocked && (
            <span className="sync-pill">
              <span
                className={`sync-dot ${status.syncing ? "syncing" : ""}`}
                aria-hidden="true"
              />
              {status.syncing ? "Syncing" : "Synced"}
            </span>
          )}
        </div>
        {status?.unlocked && (
          <div className="header-actions">
            <button
              className="btn btn-secondary btn-xs"
              disabled={busy}
              onClick={() => void handleSync()}
            >
              {status.syncing ? "Syncing…" : "Sync"}
            </button>
            <button
              className="btn btn-soft btn-xs"
              onClick={() => void handleLock()}
            >
              Lock
            </button>
          </div>
        )}
      </header>

      {!status?.unlocked ? (
        <div className="content">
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
                  onClick={() =>
                    void sendPopup({ type: "POPUP_LOGOUT" }).then(() =>
                      refreshStatus(),
                    )
                  }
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
      ) : (
        <>
          <div className="tabs-wrap">
            <nav className="tabs">
              <button
                className={`tab ${activeTab === "tab" ? "active" : ""}`}
                onClick={() => setActiveTab("tab")}
              >
                This Tab
              </button>
              <button
                className={`tab ${activeTab === "search" ? "active" : ""}`}
                onClick={() => setActiveTab("search")}
              >
                Search
              </button>
              <button
                className={`tab ${activeTab === "generator" ? "active" : ""}`}
                onClick={() => setActiveTab("generator")}
              >
                Generator
              </button>
            </nav>
          </div>

          <div className="content">
            {error && <div className="error">{error}</div>}
            {notice && <div className="notice">{notice}</div>}

            {activeTab === "tab" && (
              <div className="list">
                <div className="origin-pill">
                  {tabOrigin || "No active HTTP(S) origin"}
                </div>
                {tabMatches.length === 0 ? (
                  <div className="empty-card">
                    No saved logins match this origin.
                  </div>
                ) : (
                  tabMatches.map((m) => (
                    <div key={m.itemId} className="item-card">
                      <div className="item-meta">
                        <div className="item-title">{m.title}</div>
                        <div className="item-sub">{m.username}</div>
                      </div>
                      <div className="item-actions">
                        <button
                          className="btn btn-soft btn-xs"
                          onClick={() =>
                            void handleCopyItemField(m.itemId, "username")
                          }
                        >
                          User
                        </button>
                        <button
                          className="btn btn-xs"
                          onClick={() =>
                            void handleCopyItemField(m.itemId, "password")
                          }
                        >
                          Pass
                        </button>
                        {m.hasTotp && (
                          <button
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
                  ))
                )}
              </div>
            )}

            {activeTab === "search" && (
              <div className="list">
                <input
                  type="text"
                  placeholder="Fuzzy search vault…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  autoFocus
                />
                {searchResults.length === 0 ? (
                  <div className="empty-card">No matching items.</div>
                ) : (
                  searchResults.map((item) => (
                    <div key={item.itemId} className="item-card">
                      <div className="item-meta">
                        <div className="item-title">{item.title}</div>
                        <div className="item-sub">
                          {item.username || item.subtitle}
                        </div>
                      </div>
                      <div className="item-actions">
                        <button
                          className="btn btn-soft btn-xs"
                          onClick={() =>
                            void handleCopyItemField(item.itemId, "username")
                          }
                        >
                          User
                        </button>
                        <button
                          className="btn btn-xs"
                          onClick={() =>
                            void handleCopyItemField(item.itemId, "password")
                          }
                        >
                          Pass
                        </button>
                        {item.hasTotp && (
                          <button
                            className="btn btn-totp btn-xs"
                            onClick={() =>
                              void handleCopyItemField(item.itemId, "totp")
                            }
                          >
                            2FA
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {activeTab === "generator" && (
              <div className="gen-card">
                {generated && (
                  <>
                    <div className="gen-output">{generated.secret}</div>
                    <div className="row">
                      <span className={entropyBadgeClass(generated.entropy.tier)}>
                        {generated.entropy.bits.toFixed(0)} bits •{" "}
                        {generated.entropy.tier}
                      </span>
                      <button
                        className="btn btn-soft btn-xs"
                        onClick={() => {
                          void copySecret(
                            generated.secret,
                            CLIPBOARD_AUTO_CLEAR_MS,
                          );
                          flashNotice("Copied password (auto-clears in 30s).");
                        }}
                      >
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
                </div>
                <button
                  className="btn btn-full"
                  onClick={() => void handleGenerate()}
                >
                  Generate Password
                </button>
              </div>
            )}

            {showPinSetup && (
              <form
                onSubmit={(e) => void handleSetPin(e)}
                className="list pin-card"
              >
                <label>
                  New Quick PIN (min 4 chars)
                  <input
                    type="password"
                    value={newPin}
                    onChange={(e) => setNewPin(e.target.value)}
                    required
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
          </div>
        </>
      )}

      <footer className="footer">
        <span className="footer-meta">
          {status && (
            <span
              className={`sync-dot ${status.syncing ? "syncing" : status.unlocked ? "" : "locked"}`}
              aria-hidden="true"
            />
          )}
          <span>
            {status
              ? `seq ${status.lastSyncSeq} • ${status.itemCount} items`
              : "Disconnected"}
          </span>
        </span>
        {status?.unlocked && !showPinSetup && (
          <button
            className="btn btn-secondary btn-xs"
            onClick={() => setShowPinSetup(true)}
          >
            {status.hasQuickPin ? "Change PIN" : "Set PIN"}
          </button>
        )}
      </footer>
    </div>
  );
}
