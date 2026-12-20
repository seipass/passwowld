import QRCode from "qrcode";
import { useEffect, useState, type FormEvent } from "react";
import type { EmergencyKit } from "../types";
import {
  downloadText,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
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
      <main className="mx-auto w-full max-w-md rounded-lg border border-neutral-200 bg-white p-6 shadow-sm">
        <h2 className="text-base font-semibold text-neutral-900">
          Two-factor verification
        </h2>
        <p className="mt-1 text-sm text-neutral-600">
          Enter a 6-digit code from your authenticator app or an unused recovery
          code.
        </p>

        {props.error ? (
          <div className="mt-4">
            <ErrorBanner message={props.error} />
          </div>
        ) : null}

        <form
          className="mt-4 space-y-4"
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
        <CopyButton value={kit.secret_key} label="secret key" sensitive />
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
