import QRCode from "qrcode";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type {
  EmergencyKit,
  QuickPinEnvelope,
  RecoveryKeyStatusResponse,
  SessionInfo,
  SetRecoveryKeyRequest,
  TotpSetupResponse,
  TwoFactorStatusResponse,
} from "../types";
import {
  cardClass,
  dangerButtonClass,
  downloadText,
  errorMessage,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import {
  buildEmergencyKit,
  generateSecretKey,
  parseWasmJson,
  validateSecretKey,
} from "../wasm";
import { CopyButton, ErrorBanner, Field, NoticeBanner } from "./ui";

const AUTO_LOCK_OPTIONS = [
  { value: 0, label: "Never (stay unlocked)" },
  { value: 5, label: "5 minutes" },
  { value: 15, label: "15 minutes" },
  { value: 30, label: "30 minutes" },
  { value: 60, label: "1 hour" },
  { value: 480, label: "8 hours" },
];

export function SettingsView(props: {
  api: ApiClient;
  client: PasswowldClient;
  email: string;
  accountSaltB64: string;
  kdfVersion: number;
  accountKeyVersion: number;
  autoLockMinutes: number;
  onAutoLockChange: (minutes: number) => void;
  hasQuickPin: boolean;
  onSetQuickPin: (envelope: QuickPinEnvelope) => Promise<void>;
  onRemoveQuickPin: () => Promise<void>;
  onPasswordChanged: (newVersion: number, newKdfVersion: number) => void;
  onShowRecoveryKit: (kit: EmergencyKit, title?: string) => void;
}) {
  // 2FA state
  const [status2fa, setStatus2fa] = useState<TwoFactorStatusResponse | null>(
    null,
  );
  const [setup2fa, setSetup2fa] = useState<TotpSetupResponse | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [confirmCode, setConfirmCode] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [twoFaBusy, setTwoFaBusy] = useState(false);
  const [twoFaError, setTwoFaError] = useState<string | null>(null);
  const [twoFaNotice, setTwoFaNotice] = useState<string | null>(null);

  // Sessions state
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [sessionsBusy, setSessionsBusy] = useState(false);

  // Master password change state
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [newPwConfirm, setNewPwConfirm] = useState("");
  const [pwSecretKey, setPwSecretKey] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwNotice, setPwNotice] = useState<string | null>(null);

  // Recovery Key state
  const [rkStatus, setRkStatus] = useState<RecoveryKeyStatusResponse | null>(
    null,
  );
  const [rkBusy, setRkBusy] = useState(false);
  const [rkError, setRkError] = useState<string | null>(null);
  const [rkNotice, setRkNotice] = useState<string | null>(null);

  // Quick PIN state
  const [pinValue, setPinValue] = useState("");
  const [pinConfirm, setPinConfirm] = useState("");
  const [pinBusy, setPinBusy] = useState(false);
  const [pinError, setPinError] = useState<string | null>(null);
  const [pinNotice, setPinNotice] = useState<string | null>(null);

  const load2fa = useCallback(async () => {
    try {
      setStatus2fa(await props.api.get2faStatus());
    } catch (err) {
      setTwoFaError(errorMessage(err));
    }
  }, [props.api]);

  const loadSessions = useCallback(async () => {
    try {
      const res = await props.api.listSessions();
      setSessions(res.sessions);
      setSessionsError(null);
    } catch (err) {
      setSessionsError(errorMessage(err));
    }
  }, [props.api]);

  const loadRecoveryStatus = useCallback(async () => {
    try {
      setRkStatus(await props.api.getRecoveryKeyStatus());
      setRkError(null);
    } catch (err) {
      setRkError(errorMessage(err));
    }
  }, [props.api]);

  useEffect(() => {
    void load2fa();
    void loadSessions();
    void loadRecoveryStatus();
  }, [load2fa, loadSessions, loadRecoveryStatus]);

  useEffect(() => {
    if (!setup2fa) {
      setQrUrl(null);
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(setup2fa.otpauth_uri, { width: 200, margin: 2 })
      .then((url) => {
        if (!cancelled) setQrUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [setup2fa]);

  const start2faSetup = async () => {
    setTwoFaBusy(true);
    setTwoFaError(null);
    setTwoFaNotice(null);
    setRecoveryCodes(null);
    try {
      setSetup2fa(await props.api.setupTotp2fa());
    } catch (err) {
      setTwoFaError(errorMessage(err));
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handleConfirm2fa = async (e: FormEvent) => {
    e.preventDefault();
    if (!setup2fa) return;
    setTwoFaBusy(true);
    setTwoFaError(null);
    try {
      const res = await props.api.confirmTotp2fa(
        setup2fa.setup_id,
        confirmCode.trim(),
      );
      setRecoveryCodes(res.recovery_codes);
      setSetup2fa(null);
      setConfirmCode("");
      setTwoFaNotice(
        "Two-factor authentication is now enabled. Save your recovery codes below — they will not be shown again.",
      );
      await load2fa();
    } catch (err) {
      setTwoFaError(errorMessage(err));
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handleDisable2fa = async (e: FormEvent) => {
    e.preventDefault();
    setTwoFaBusy(true);
    setTwoFaError(null);
    setTwoFaNotice(null);
    try {
      await props.api.disableTotp2fa(disableCode.trim());
      setDisableCode("");
      setRecoveryCodes(null);
      setTwoFaNotice("Two-factor authentication disabled.");
      await load2fa();
    } catch (err) {
      setTwoFaError(errorMessage(err));
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setPwError(null);
    setPwNotice(null);
    if (newPw.length < 10) {
      setPwError("New master password must be at least 10 characters.");
      return;
    }
    if (newPw !== newPwConfirm) {
      setPwError("New master passwords do not match.");
      return;
    }
    setPwBusy(true);
    try {
      const prepare = await props.api.passwordChangePrepare();
      const currentKdf = prepare.current_kdf_version ?? props.kdfVersion;
      const sk = currentKdf === 1 ? pwSecretKey.trim() : "";
      if (currentKdf === 1 && !(await validateSecretKey(sk))) {
        throw new Error("Invalid legacy Secret Key format or checksum.");
      }
      const startReq = parseWasmJson<{
        current_credential_request_b64: string;
        new_registration_request_b64: string;
      }>(
        props.client.password_change_start_v2(
          props.email,
          curPw,
          newPw,
          JSON.stringify(prepare),
          sk,
        ),
      );
      const startRes = await props.api.passwordChangeStart(
        prepare.password_change_id,
        startReq.current_credential_request_b64,
        startReq.new_registration_request_b64,
      );
      const nextVersion =
        (props.client.account_key_version() || props.accountKeyVersion) + 1;
      const finishPayload = parseWasmJson<{
        current_credential_finalization_b64: string;
        new_registration_upload_b64: string;
        wrapped_account_key_b64: string;
        wrapped_identity_priv_b64: string;
        account_key_version: number;
      }>(
        props.client.password_change_finish(
          JSON.stringify(startRes),
          nextVersion,
        ),
      );
      const finishRes = await props.api.passwordChangeFinish({
        password_change_id: prepare.password_change_id,
        ...finishPayload,
      });
      props.client.confirm_password_change(finishRes.account_key_version);
      setCurPw("");
      setNewPw("");
      setNewPwConfirm("");
      setPwSecretKey("");
      const nextKdf = prepare.new_kdf_version ?? 2;
      props.onPasswordChanged(finishRes.account_key_version, nextKdf);
      setPwNotice(
        `Master password updated (key v${finishRes.account_key_version}). ${finishRes.revoked_sessions} other session(s) revoked.`,
      );
      await loadSessions();
    } catch (err) {
      setPwError(errorMessage(err));
    } finally {
      setPwBusy(false);
    }
  };

  const handleGenerateRecoveryKey = async () => {
    setRkBusy(true);
    setRkError(null);
    setRkNotice(null);
    try {
      let saltB64 = props.accountSaltB64;
      if (!saltB64) {
        const prep = await props.api.loginPrepare(props.email);
        saltB64 = prep.account_salt_b64;
      }
      const rk = await generateSecretKey();
      const bundle = parseWasmJson<SetRecoveryKeyRequest>(
        props.client.create_recovery_key_bundle(rk, saltB64),
      );
      const updated = await props.api.setRecoveryKey(bundle);
      setRkStatus(updated);
      const kit = await buildEmergencyKit(props.api.baseUrl, props.email, rk);
      props.onShowRecoveryKit(
        kit,
        rkStatus?.configured ? "Recovery Key rotated" : "Recovery Key created",
      );
      setRkNotice("Recovery Key saved. Keep your Recovery Kit offline.");
    } catch (err) {
      setRkError(errorMessage(err));
    } finally {
      setRkBusy(false);
    }
  };

  const handleSavePin = async (e: FormEvent) => {
    e.preventDefault();
    setPinError(null);
    setPinNotice(null);
    if (pinValue.length < 4) {
      setPinError("PIN must be at least 4 characters.");
      return;
    }
    if (pinValue !== pinConfirm) {
      setPinError("PINs do not match.");
      return;
    }
    setPinBusy(true);
    try {
      const env = parseWasmJson<QuickPinEnvelope>(
        props.client.create_quick_pin_envelope(pinValue),
      );
      await props.onSetQuickPin(env);
      setPinValue("");
      setPinConfirm("");
      setPinNotice("Quick PIN enabled on this device.");
    } catch (err) {
      setPinError(errorMessage(err));
    } finally {
      setPinBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-ink">
          Settings
        </h2>
        <p className="mt-0.5 text-[13px] text-muted">
          Security, authentication, and active device management for{" "}
          <span className="font-medium text-ink">{props.email}</span>.
        </p>
      </div>

      {/* --- Auto-lock & Quick PIN --- */}
      <section className={`${cardClass} p-5 sm:p-6`}>
        <h2 className="text-[17px] font-semibold tracking-tight text-ink">
          Auto-lock &amp; Quick PIN
        </h2>
        <div className="mt-3 max-w-xs">
          <Field id="auto-lock-select" label="Idle auto-lock timeout">
            <select
              id="auto-lock-select"
              className={inputClass}
              value={props.autoLockMinutes}
              onChange={(e) => props.onAutoLockChange(Number(e.target.value))}
            >
              {AUTO_LOCK_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </Field>
        </div>

        <div className="mt-4 border-t border-hairline pt-4">
          <h3 className="text-sm font-semibold text-ink">
            Quick PIN unlock
          </h3>
          <p className="mt-0.5 text-xs text-muted">
            Stores an Argon2id + XChaCha20-Poly1305 wrapped key envelope in
            IndexedDB. Wiped after 5 failed attempts or on logout.
          </p>
          {pinError ? (
            <div className="mt-2">
              <ErrorBanner message={pinError} />
            </div>
          ) : null}
          {pinNotice ? (
            <div className="mt-2">
              <NoticeBanner message={pinNotice} />
            </div>
          ) : null}

          <form
            onSubmit={(e) => void handleSavePin(e)}
            className="mt-3 flex flex-wrap items-end gap-2"
          >
            <Field id="pin-new" label={props.hasQuickPin ? "New PIN" : "Set PIN"}>
              <input
                id="pin-new"
                type="password"
                inputMode="numeric"
                className={`${inputClass} w-36 font-mono`}
                value={pinValue}
                onChange={(e) => setPinValue(e.target.value)}
                autoComplete="off"
              />
            </Field>
            <Field id="pin-confirm" label="Confirm PIN">
              <input
                id="pin-confirm"
                type="password"
                inputMode="numeric"
                className={`${inputClass} w-36 font-mono`}
                value={pinConfirm}
                onChange={(e) => setPinConfirm(e.target.value)}
                autoComplete="off"
              />
            </Field>
            <button
              type="submit"
              className={primaryButtonClass}
              disabled={pinBusy}
            >
              {props.hasQuickPin ? "Update PIN" : "Enable PIN"}
            </button>
            {props.hasQuickPin ? (
              <button
                type="button"
                className={dangerButtonClass}
                disabled={pinBusy}
                onClick={() => {
                  void props.onRemoveQuickPin().then(() => {
                    setPinNotice("Quick PIN removed from this device.");
                  });
                }}
              >
                Remove PIN
              </button>
            ) : null}
          </form>
        </div>
      </section>

      {/* --- Recovery Key (Optional Password Reset) --- */}
      <section className={`${cardClass} p-5 sm:p-6`}>
        <h2 className="text-[17px] font-semibold tracking-tight text-ink">
          Recovery Key
        </h2>
        <p className="mt-1 text-xs text-muted">
          You don&apos;t need a Recovery Key to sign in — only your email and
          master password. Save a Recovery Key offline if you want a
          zero-knowledge way to reset a forgotten master password without losing
          your vault.
        </p>
        <p className="mt-2 text-xs text-ink">
          Status:{" "}
          <span className="font-medium">
            {rkStatus
              ? rkStatus.configured
                ? `Configured${
                    rkStatus.updated_at
                      ? ` · updated ${new Date(rkStatus.updated_at).toLocaleDateString()}`
                      : ""
                  }`
                : "Not configured"
              : "Checking…"}
          </span>
        </p>
        {rkError ? (
          <div className="mt-3">
            <ErrorBanner message={rkError} />
          </div>
        ) : null}
        {rkNotice ? (
          <div className="mt-3">
            <NoticeBanner message={rkNotice} />
          </div>
        ) : null}
        <div className="mt-3">
          <button
            type="button"
            className={primaryButtonClass}
            disabled={rkBusy}
            onClick={() => void handleGenerateRecoveryKey()}
          >
            {rkBusy
              ? "Generating…"
              : rkStatus?.configured
                ? "Rotate Recovery Key"
                : "Generate Recovery Key"}
          </button>
        </div>
      </section>

      {/* --- Account 2FA --- */}
      <section className={`${cardClass} p-5 sm:p-6`}>
        <h2 className="text-[17px] font-semibold tracking-tight text-ink">
          Two-factor authentication (TOTP)
        </h2>
        <p className="mt-1 text-xs text-muted">
          {status2fa
            ? status2fa.totp_enabled
              ? `Enabled · ${status2fa.recovery_codes_remaining} unused recovery code(s) remaining.`
              : "Not enabled."
            : "Checking status…"}
        </p>

        {twoFaError ? (
          <div className="mt-3">
            <ErrorBanner message={twoFaError} />
          </div>
        ) : null}
        {twoFaNotice ? (
          <div className="mt-3">
            <NoticeBanner message={twoFaNotice} />
          </div>
        ) : null}

        {recoveryCodes ? (
          <div className="mt-4 rounded-xl border border-warn-border bg-warn-bg p-4">
            <p className="text-sm font-semibold text-warn">
              Save these 10 single-use recovery codes now:
            </p>
            <div className="mt-2.5 grid grid-cols-2 gap-1.5 font-mono text-xs text-ink">
              {recoveryCodes.map((code) => (
                <div
                  key={code}
                  className="rounded-lg border border-warn-border/60 bg-canvas px-2 py-1.5 text-center font-medium"
                >
                  {code}
                </div>
              ))}
            </div>
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() =>
                  downloadText(
                    "passwowld-recovery-codes.txt",
                    recoveryCodes.join("\n") + "\n",
                    "text/plain",
                  )
                }
              >
                Download .txt
              </button>
              <CopyButton
                value={recoveryCodes.join("\n")}
                label="recovery codes"
                sensitive
              />
            </div>
          </div>
        ) : null}

        {status2fa && !status2fa.totp_enabled && !setup2fa ? (
          <div className="mt-3">
            <button
              type="button"
              className={primaryButtonClass}
              disabled={twoFaBusy}
              onClick={() => void start2faSetup()}
            >
              Set up authenticator app
            </button>
          </div>
        ) : null}

        {setup2fa ? (
          <form
            onSubmit={(e) => void handleConfirm2fa(e)}
            className="mt-4 space-y-3"
          >
            {qrUrl ? (
              <img
                src={qrUrl}
                alt="2FA TOTP setup QR code"
                width={200}
                height={200}
                className="rounded-xl border border-hairline bg-canvas p-1.5"
              />
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded-md bg-page px-2.5 py-1 font-mono text-xs font-medium text-ink">
                {setup2fa.secret_base32}
              </code>
              <CopyButton
                value={setup2fa.secret_base32}
                label="2FA secret"
                sensitive
              />
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <Field id="twofa-confirm" label="Enter 6-digit code to confirm">
                <input
                  id="twofa-confirm"
                  className={`${inputClass} w-40 font-mono`}
                  value={confirmCode}
                  onChange={(e) => setConfirmCode(e.target.value)}
                  placeholder="123456"
                  required
                />
              </Field>
              <button
                type="submit"
                className={primaryButtonClass}
                disabled={twoFaBusy}
              >
                Confirm & enable
              </button>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => setSetup2fa(null)}
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}

        {status2fa?.totp_enabled ? (
          <form
            onSubmit={(e) => void handleDisable2fa(e)}
            className="mt-4 flex flex-wrap items-end gap-2 border-t border-hairline pt-4"
          >
            <Field
              id="twofa-disable"
              label="Current TOTP or recovery code"
            >
              <input
                id="twofa-disable"
                className={`${inputClass} w-48 font-mono`}
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                required
              />
            </Field>
            <button
              type="submit"
              className={dangerButtonClass}
              disabled={twoFaBusy}
            >
              Disable 2FA
            </button>
          </form>
        ) : null}
      </section>

      {/* --- Master Password change --- */}
      <section className={`${cardClass} p-5 sm:p-6`}>
        <h2 className="text-[17px] font-semibold tracking-tight text-ink">
          Change master password
        </h2>
        <p className="mt-1 text-xs text-muted">
          Re-wraps your Account Key and Identity Keypair locally in WASM and
          revokes all other active sessions.
        </p>

        {pwError ? (
          <div className="mt-3">
            <ErrorBanner message={pwError} />
          </div>
        ) : null}
        {pwNotice ? (
          <div className="mt-3">
            <NoticeBanner message={pwNotice} />
          </div>
        ) : null}

        <form
          onSubmit={(e) => void handlePasswordChange(e)}
          className="mt-3 grid gap-3 sm:grid-cols-2"
        >
          <Field id="pw-current" label="Current master password">
            <input
              id="pw-current"
              type="password"
              required
              className={inputClass}
              value={curPw}
              onChange={(e) => setCurPw(e.target.value)}
              autoComplete="current-password"
            />
          </Field>
          {props.kdfVersion === 1 ? (
            <Field
              id="pw-secret-key"
              label="Legacy Secret Key (PW1-...)"
              hint="Required once to upgrade this v1 account to password-only login."
            >
              <input
                id="pw-secret-key"
                type="text"
                required
                className={`${inputClass} font-mono`}
                value={pwSecretKey}
                onChange={(e) => setPwSecretKey(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
          ) : null}
          <Field id="pw-new" label="New master password">
            <input
              id="pw-new"
              type="password"
              required
              className={inputClass}
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
          <Field id="pw-new-confirm" label="Confirm new master password">
            <input
              id="pw-new-confirm"
              type="password"
              required
              className={inputClass}
              value={newPwConfirm}
              onChange={(e) => setNewPwConfirm(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
          <div className="sm:col-span-2">
            <button
              type="submit"
              className={primaryButtonClass}
              disabled={pwBusy}
            >
              {pwBusy ? "Updating…" : "Update master password"}
            </button>
          </div>
        </form>
      </section>

      {/* --- Active devices / sessions --- */}
      <section className={`${cardClass} p-5 sm:p-6`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-[17px] font-semibold tracking-tight text-ink">
              Active devices &amp; sessions
            </h2>
            <p className="text-xs text-muted">
              Revoke access from devices you no longer use.
            </p>
          </div>
          <div className="flex gap-1.5">
            <button
              type="button"
              className={secondaryButtonClass}
              disabled={sessionsBusy}
              onClick={() => void loadSessions()}
            >
              Refresh
            </button>
            <button
              type="button"
              className={dangerButtonClass}
              disabled={sessionsBusy || sessions.length <= 1}
              onClick={() => {
                setSessionsBusy(true);
                void props.api
                  .revokeOtherSessions()
                  .then(() => loadSessions())
                  .catch((err: unknown) => setSessionsError(errorMessage(err)))
                  .finally(() => setSessionsBusy(false));
              }}
            >
              Sign out other devices
            </button>
          </div>
        </div>

        {sessionsError ? (
          <div className="mt-3">
            <ErrorBanner message={sessionsError} />
          </div>
        ) : null}

        <ul className="mt-3 divide-y divide-hairline-subtle">
          {sessions.map((s) => (
            <li
              key={s.id}
              className="flex flex-wrap items-center justify-between gap-2 py-3"
            >
              <div>
                <div className="flex items-center gap-2 text-sm font-medium text-ink">
                  <span>{s.device_name || "Unknown device"}</span>
                  {s.is_current ? (
                    <span className="text-[11px] font-medium text-safe">
                      This device
                    </span>
                  ) : null}
                </div>
                <p className="text-xs text-muted">
                  Last active {new Date(s.last_used_at).toLocaleString()} ·
                  Signed in {new Date(s.created_at).toLocaleDateString()}
                </p>
              </div>
              {!s.is_current ? (
                <button
                  type="button"
                  className={dangerButtonClass}
                  disabled={sessionsBusy}
                  onClick={() => {
                    setSessionsBusy(true);
                    void props.api
                      .revokeSession(s.id)
                      .then(() => loadSessions())
                      .catch((err: unknown) =>
                        setSessionsError(errorMessage(err)),
                      )
                      .finally(() => setSessionsBusy(false));
                  }}
                >
                  Revoke
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
