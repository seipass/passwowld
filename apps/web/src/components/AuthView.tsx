import QRCode from "qrcode";
import { useEffect, useState, type FormEvent } from "react";
import type { EmergencyKit } from "../types";
import {
  cardClass,
  downloadText,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import { PasswowldOwlIcon, PasswowldWordmark } from "./Brand";
import { CopyButton, ErrorBanner, Field, NoticeBanner } from "./ui";

export type AuthTab = "login" | "register" | "recover";

export function AuthView(props: {
  tab: AuthTab;
  onTabChange: (tab: AuthTab) => void;
  serverUrl: string;
  onServerUrlChange: (url: string) => void;
  email: string;
  onEmailChange: (email: string) => void;
  requireLegacySecretKey: boolean;
  onClearLegacySecretKey: () => void;
  busy: boolean;
  wasmReady: boolean;
  error: string | null;
  notice: string | null;
  twoFactorChallenge: { challengeId: string; methods: string[] } | null;
  onCancel2fa: () => void;
  onSubmit2fa: (code: string) => void;
  onLogin: (input: {
    email: string;
    masterPassword: string;
    secretKey?: string;
    deviceName: string;
  }) => void;
  onRegister: (input: {
    email: string;
    masterPassword: string;
    initialVaultName: string;
  }) => void;
  onRecover: (input: {
    email: string;
    recoveryKey: string;
    newMasterPassword: string;
  }) => void;
}) {
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [deviceName, setDeviceName] = useState("Web");
  const [initialVaultName, setInitialVaultName] = useState("Personal");
  const [twoFactorCode, setTwoFactorCode] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [showServerUrl, setShowServerUrl] = useState(false);

  if (props.twoFactorChallenge) {
    return (
      <main className="mx-auto mt-4 w-full max-w-md sm:mt-8">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-brand-soft">
            <PasswowldOwlIcon size={28} />
          </div>
          <PasswowldWordmark className="text-2xl" />
        </div>

        <div className={`${cardClass} p-6 sm:p-7`}>
          <h2 className="text-lg font-semibold tracking-tight text-ink">
            Two-factor verification
          </h2>
          <p className="mt-1 text-sm text-muted">
            Enter a 6-digit code from your authenticator app or an unused recovery
            code.
          </p>

          {props.error ? (
            <div className="mt-4">
              <ErrorBanner message={props.error} />
            </div>
          ) : null}

          <form
            className="mt-5 space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              const trimmed = twoFactorCode.trim();
              if (!trimmed) return;
              props.onSubmit2fa(trimmed);
            }}
          >
            <Field id="twofa-code" label="Verification or recovery code">
              <input
                id="twofa-code"
                type="text"
                required
                autoFocus
                className={`${inputClass} font-mono tracking-wider`}
                value={twoFactorCode}
                onChange={(e) => setTwoFactorCode(e.target.value)}
                placeholder="123456 or ABCD-EFGH-JKLM"
                autoComplete="one-time-code"
              />
            </Field>
            <div className="flex gap-2">
              <button
                type="submit"
                className={`${primaryButtonClass} flex-1`}
                disabled={props.busy || !twoFactorCode.trim()}
              >
                {props.busy ? "Verifying…" : "Verify & unlock"}
              </button>
              <button
                type="button"
                className={secondaryButtonClass}
                disabled={props.busy}
                onClick={() => {
                  setTwoFactorCode("");
                  props.onCancel2fa();
                }}
              >
                Back
              </button>
            </div>
          </form>
        </div>
      </main>
    );
  }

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
    } else if (props.tab === "recover") {
      if (masterPassword.length < 10) {
        setFormError("Use a new master password of at least 10 characters.");
        return;
      }
      if (masterPassword !== confirmPassword) {
        setFormError("Master passwords do not match.");
        return;
      }
      props.onRecover({
        email: props.email.trim(),
        recoveryKey: recoveryKey.trim(),
        newMasterPassword: masterPassword,
      });
    } else {
      props.onLogin({
        email: props.email.trim(),
        masterPassword,
        secretKey: props.requireLegacySecretKey ? secretKey.trim() : undefined,
        deviceName: deviceName.trim(),
      });
    }
  };

  return (
    <main className="mx-auto mt-2 w-full max-w-md sm:mt-6">
      <div className="mb-6 flex flex-col items-center text-center">
        <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-brand-soft">
          <PasswowldOwlIcon size={32} />
        </div>
        <PasswowldWordmark className="text-[28px]" />
        <p className="mt-2 text-[13.5px] text-muted">
          Zero-knowledge password manager. Your keys never leave this device.
        </p>
      </div>

      <div className={`${cardClass} p-6 sm:p-7`}>
        {props.tab !== "recover" ? (
          <div
            role="tablist"
            aria-label="Authentication"
            className="mb-5 grid grid-cols-2 rounded-lg bg-surface p-0.5"
          >
            {(["login", "register"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={props.tab === tab}
                className={
                  props.tab === tab
                    ? "rounded-md bg-canvas px-3 py-1.5 text-[13px] font-medium text-ink shadow-[0_1px_2px_rgba(15,23,42,0.06)] transition-colors duration-150"
                    : "rounded-md px-3 py-1.5 text-[13px] font-medium text-muted transition-colors duration-150 hover:text-ink"
                }
                onClick={() => {
                  setFormError(null);
                  props.onTabChange(tab);
                }}
              >
                {tab === "login" ? "Log in" : "Create account"}
              </button>
            ))}
          </div>
        ) : (
          <div className="mb-5">
            <h2 className="text-base font-semibold text-ink">
              Reset master password
            </h2>
            <p className="mt-1 text-xs text-muted">
              Enter your Recovery Key (PW1-…) to reset your master password
              without losing your encrypted vaults.
            </p>
          </div>
        )}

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
          <Field id="email" label="Email">
            <input
              id="email"
              type="email"
              required
              className={inputClass}
              value={props.email}
              onChange={(e) => {
                props.onEmailChange(e.target.value);
                if (props.requireLegacySecretKey) {
                  props.onClearLegacySecretKey();
                }
              }}
              autoComplete="username"
            />
          </Field>

          {props.tab === "recover" ? (
            <>
              <Field
                id="recovery-key"
                label="Recovery Key"
                hint="Starts with PW1-. From your saved Recovery Kit."
              >
                <input
                  id="recovery-key"
                  type="text"
                  required
                  className={`${inputClass} font-mono`}
                  value={recoveryKey}
                  onChange={(e) => setRecoveryKey(e.target.value)}
                  placeholder="PW1-…"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <Field
                id="master-password"
                label="New master password"
                hint="At least 10 characters."
              >
                <input
                  id="master-password"
                  type="password"
                  required
                  className={inputClass}
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  autoComplete="new-password"
                />
              </Field>
              <Field id="confirm-password" label="Confirm new master password">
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
            </>
          ) : (
            <>
              <Field
                id="master-password"
                label="Master password"
                hint={
                  props.tab === "register"
                    ? "At least 10 characters. You can also save an optional Recovery Key for password reset."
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
                    props.tab === "register"
                      ? "new-password"
                      : "current-password"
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
                  {props.requireLegacySecretKey ? (
                    <Field
                      id="secret-key"
                      label="Legacy Secret Key (v1 account)"
                      hint="This account uses legacy v1 login. Enter your PW1-… Secret Key to unlock (you can upgrade to password-only login in Settings)."
                    >
                      <input
                        id="secret-key"
                        type="text"
                        required
                        autoFocus
                        className={`${inputClass} font-mono`}
                        value={secretKey}
                        onChange={(e) => setSecretKey(e.target.value)}
                        placeholder="PW1-…"
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </Field>
                  ) : null}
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
            </>
          )}

          <button
            type="submit"
            className={`${primaryButtonClass} w-full py-2.5`}
            disabled={props.busy || !props.wasmReady}
          >
            {props.busy
              ? "Working…"
              : props.tab === "login"
                ? "Log in"
                : props.tab === "register"
                  ? "Create account"
                  : "Reset password & log in"}
          </button>

          {props.tab === "login" ? (
            <div className="pt-1 text-center">
              <button
                type="button"
                className="text-xs font-medium text-brand hover:underline"
                onClick={() => {
                  setFormError(null);
                  setMasterPassword("");
                  setConfirmPassword("");
                  props.onTabChange("recover");
                }}
              >
                Forgot password? Recover with Recovery Key
              </button>
            </div>
          ) : props.tab === "recover" ? (
            <div className="pt-1 text-center">
              <button
                type="button"
                className="text-xs font-medium text-muted hover:text-ink"
                onClick={() => {
                  setFormError(null);
                  setMasterPassword("");
                  setConfirmPassword("");
                  props.onTabChange("login");
                }}
              >
                Back to log in
              </button>
            </div>
          ) : null}
          {showServerUrl ? (
            <div className="pt-1">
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
            </div>
          ) : null}
        </form>

        <div className="mt-4 border-t border-hairline pt-3 text-center">
          <button
            type="button"
            className="text-[11.5px] text-subtle hover:text-muted"
            onClick={() => setShowServerUrl((v) => !v)}
          >
            {showServerUrl ? "Hide server URL" : "Custom server URL"}
          </button>
        </div>
      </div>
    </main>
  );
}

export function RecoveryKitModal(props: {
  kit: EmergencyKit;
  title?: string;
  onClose: () => void;
}) {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const { kit } = props;

  useEffect(() => {
    let cancelled = false;
    QRCode.toDataURL(kit.setup_uri, { width: 200, margin: 2 })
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
    "Passwowld Recovery Kit",
    "======================",
    "",
    `Server URL:   ${kit.server_url}`,
    `Email:        ${kit.email}`,
    `Recovery Key: ${kit.secret_key}`,
    "",
    "You do NOT need this key for daily login — only your email and master",
    "password. Store this Recovery Kit somewhere safe and offline so you can",
    "reset your master password without losing your vault if you forget it.",
    "",
  ].join("\n");

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Recovery Kit"
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4 backdrop-blur-[1px]"
    >
      <div
        className={`${cardClass} max-h-[90vh] w-full max-w-lg overflow-y-auto p-6`}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.06em] text-kicker">
              Optional Offline Backup
            </p>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-ink">
              {props.title ?? "Your Recovery Key is ready"}
            </h2>
          </div>
          <PasswowldOwlIcon size={26} />
        </div>

        <p className="mt-2 text-xs leading-relaxed text-muted">
          You only need your email and master password to sign in on any device.
          Save this Recovery Key offline if you want a way to reset your master
          password later — you can also regenerate it anytime in Settings.
        </p>

        <div className="mt-4 rounded-xl border border-hairline bg-page p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-brand">
            Recovery Key
          </div>
          <div className="mt-1 break-all font-mono text-[15px] font-semibold tracking-wide text-ink">
            {kit.secret_key}
          </div>
          {qrDataUrl ? (
            <div className="mt-3 flex items-center gap-4 border-t border-hairline-subtle pt-3">
              <img
                src={qrDataUrl}
                alt="Recovery Key QR code"
                width={112}
                height={112}
                className="rounded-lg border border-hairline bg-canvas p-1"
              />
              <p className="text-xs leading-relaxed text-muted">
                Keep this offline. Anyone with your Recovery Key can reset your
                master password and decrypt your vault.
              </p>
            </div>
          ) : null}
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <button
            type="button"
            className={secondaryButtonClass}
            onClick={() =>
              downloadText("passwowld-recovery-kit.txt", kitText, "text/plain")
            }
          >
            Download .txt
          </button>
          <button
            type="button"
            className={secondaryButtonClass}
            onClick={() => window.print()}
          >
            Print
          </button>
          <CopyButton value={kit.secret_key} label="recovery key" sensitive />
        </div>

        <div className="mt-5 flex justify-end border-t border-hairline pt-4">
          <button
            type="button"
            className={primaryButtonClass}
            onClick={props.onClose}
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
