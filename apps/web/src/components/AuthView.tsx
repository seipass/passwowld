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

export function AuthView(props: {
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
  twoFactorChallenge: { challengeId: string; methods: string[] } | null;
  onCancel2fa: () => void;
  onSubmit2fa: (code: string) => void;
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
  const [twoFactorCode, setTwoFactorCode] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  if (props.twoFactorChallenge) {
    return (
      <main className="mx-auto mt-4 w-full max-w-md sm:mt-8">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl border border-blue-border bg-ice shadow-[0_6px_20px_rgba(35,69,230,0.08)]">
            <PasswowldOwlIcon size={32} />
          </div>
          <PasswowldWordmark className="text-2xl" />
        </div>

        <div className={`${cardClass} p-6 sm:p-7`}>
          <h2 className="text-lg font-bold tracking-tight text-ink">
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
    <main className="mx-auto mt-2 w-full max-w-md sm:mt-6">
      <div className="mb-6 flex flex-col items-center text-center">
        <div className="mb-3 flex h-16 w-16 items-center justify-center rounded-2xl border border-blue-border bg-canvas shadow-[0_8px_24px_rgba(35,69,230,0.08)]">
          <PasswowldOwlIcon size={38} />
        </div>
        <PasswowldWordmark className="text-3xl" />
        <p className="mt-2 text-sm text-muted">
          2SKD zero-knowledge encryption. Your keys never leave this device.
        </p>
      </div>

      <div className={`${cardClass} p-6 sm:p-7`}>
        <div
          role="tablist"
          aria-label="Authentication"
          className="mb-5 grid grid-cols-2 rounded-full border border-hairline bg-ice p-1"
        >
          {(["login", "register"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={props.tab === tab}
              className={
                props.tab === tab
                  ? "rounded-full bg-canvas px-3 py-1.5 text-sm font-semibold text-brand shadow-sm transition-all"
                  : "rounded-full px-3 py-1.5 text-sm font-medium text-muted transition-colors hover:text-ink"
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
            className={`${primaryButtonClass} w-full py-2.5`}
            disabled={props.busy || !props.wasmReady}
          >
            {props.busy
              ? "Working…"
              : props.tab === "login"
                ? "Unlock vault"
                : "Continue to Emergency Kit"}
          </button>
        </form>
      </div>
    </main>
  );
}

export function EmergencyKitScreen(props: {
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
      <div className="no-print mb-5">
        <div className="mb-2 inline-flex items-center gap-2 rounded-full border border-blue-border bg-ice px-3 py-1 text-xs font-semibold text-brand">
          <PasswowldOwlIcon size={16} />
          Offline Recovery Backup
        </div>
        <h2 className="text-2xl font-bold tracking-tight text-ink">
          Save your Emergency Kit
        </h2>
        <p className="mt-1.5 text-sm leading-relaxed text-muted">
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
        className="print-area rounded-2xl border border-blue-border bg-canvas p-6 shadow-[0_1px_2px_rgba(26,27,36,0.04),0_8px_28px_rgba(35,69,230,0.06)]"
      >
        <div className="flex items-center justify-between gap-3 border-b border-hairline pb-4">
          <div>
            <h3 className="text-base font-bold text-ink">
              Passwowld Emergency Kit
            </h3>
            <p className="text-xs text-muted">
              Keep this document safe and offline
            </p>
          </div>
          <PasswowldOwlIcon size={32} />
        </div>

        <dl className="mt-5 space-y-3 text-sm">
          <div className="rounded-xl border border-hairline bg-page p-3">
            <dt className="text-xs font-semibold uppercase tracking-wide text-muted">
              Server URL
            </dt>
            <dd className="mt-0.5 break-all font-mono text-ink">
              {kit.server_url}
            </dd>
          </div>
          <div className="rounded-xl border border-hairline bg-page p-3">
            <dt className="text-xs font-semibold uppercase tracking-wide text-muted">
              Email
            </dt>
            <dd className="mt-0.5 break-all font-mono text-ink">{kit.email}</dd>
          </div>
          <div className="rounded-xl border border-blue-border bg-ice p-4">
            <dt className="text-xs font-semibold uppercase tracking-wide text-brand">
              Secret Key
            </dt>
            <dd className="mt-1 break-all font-mono text-base font-bold tracking-wide text-ink">
              {kit.secret_key}
            </dd>
          </div>
        </dl>

        {qrDataUrl ? (
          <figure className="mt-5 flex flex-col items-start gap-1.5 rounded-xl border border-hairline bg-page p-4 sm:flex-row sm:items-center sm:gap-5">
            <img
              src={qrDataUrl}
              alt="QR code containing the Passwowld setup URI"
              width={180}
              height={180}
              className="rounded-xl border border-hairline bg-canvas p-1.5"
            />
            <figcaption className="text-xs leading-relaxed text-muted">
              Scan to set up another device.
            </figcaption>
          </figure>
        ) : null}

        <p className="mt-5 rounded-xl border border-warn-border bg-warn-bg px-3.5 py-2.5 text-xs leading-relaxed text-warn">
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
        <CopyButton value={kit.secret_key} label="secret key" sensitive />
      </div>

      <label className="no-print mt-5 flex cursor-pointer items-start gap-2.5 rounded-xl border border-hairline bg-canvas p-3.5 text-sm text-ink">
        <input
          type="checkbox"
          className="mt-0.5 h-4 w-4 rounded"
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
