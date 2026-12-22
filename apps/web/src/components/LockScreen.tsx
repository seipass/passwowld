import { useState, type FormEvent } from "react";
import {
  cardClass,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import { PasswowldOwlIcon, PasswowldWordmark } from "./Brand";
import { ErrorBanner, Field } from "./ui";

export function LockScreen(props: {
  email: string;
  kdfVersion: number;
  hasQuickPin: boolean;
  remainingPinAttempts: number;
  busy: boolean;
  error: string | null;
  onUnlockWithPin: (pin: string) => void;
  onUnlockWithPassword: (masterPassword: string, legacySecretKey?: string) => void;
  onLogout: () => void;
}) {
  const [mode, setMode] = useState<"pin" | "password">(
    props.hasQuickPin ? "pin" : "password",
  );
  const [pin, setPin] = useState("");
  const [password, setPassword] = useState("");
  const [legacySecretKey, setLegacySecretKey] = useState("");

  const activeMode = props.hasQuickPin ? mode : "password";

  const submitPin = (e: FormEvent) => {
    e.preventDefault();
    if (!pin.trim()) return;
    props.onUnlockWithPin(pin);
    setPin("");
  };

  const submitPassword = (e: FormEvent) => {
    e.preventDefault();
    if (!password) return;
    props.onUnlockWithPassword(
      password,
      props.kdfVersion === 1 ? legacySecretKey.trim() : undefined,
    );
    setPassword("");
  };

  return (
    <main className="mx-auto mt-4 w-full max-w-md sm:mt-10">
      <div className="mb-6 flex flex-col items-center text-center">
        <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-brand-soft">
          <PasswowldOwlIcon size={32} />
        </div>
        <PasswowldWordmark className="text-2xl" />
      </div>

      <div className={`${cardClass} p-6 sm:p-7`}>
        <h2 className="text-lg font-semibold tracking-tight text-ink">
          Vault locked
        </h2>
        <p className="mt-1 text-sm text-muted">
          Signed in as <span className="font-medium text-ink">{props.email}</span>.
          Encryption keys were cleared from memory.
        </p>

        {props.error ? (
          <div className="mt-4">
            <ErrorBanner message={props.error} />
          </div>
        ) : null}

        {activeMode === "pin" ? (
          <form onSubmit={submitPin} className="mt-5 space-y-4">
            <Field
              id="quick-pin-input"
              label="Quick PIN"
              hint={`${props.remainingPinAttempts} attempt${
                props.remainingPinAttempts === 1 ? "" : "s"
              } remaining before Quick PIN is cleared.`}
            >
              <input
                id="quick-pin-input"
                type="password"
                inputMode="numeric"
                autoFocus
                required
                className={`${inputClass} font-mono tracking-widest`}
                value={pin}
                onChange={(e) => setPin(e.target.value)}
                placeholder="Enter PIN"
                autoComplete="off"
              />
            </Field>
            <button
              type="submit"
              className={`${primaryButtonClass} w-full py-2.5`}
              disabled={props.busy || pin.length < 4}
            >
              {props.busy ? "Unlocking…" : "Unlock with PIN"}
            </button>
          </form>
        ) : (
          <form onSubmit={submitPassword} className="mt-5 space-y-4">
            <Field id="lock-master-password" label="Master password">
              <input
                id="lock-master-password"
                type="password"
                autoFocus
                required
                className={inputClass}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
              />
            </Field>
            {props.kdfVersion === 1 ? (
              <Field
                id="lock-legacy-sk"
                label="Legacy Secret Key (v1 account)"
              >
                <input
                  id="lock-legacy-sk"
                  type="text"
                  required
                  className={`${inputClass} font-mono`}
                  value={legacySecretKey}
                  onChange={(e) => setLegacySecretKey(e.target.value)}
                  placeholder="PW1-…"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
            ) : null}
            <button
              type="submit"
              className={`${primaryButtonClass} w-full py-2.5`}
              disabled={props.busy || !password}
            >
              {props.busy ? "Unlocking…" : "Unlock vault"}
            </button>
          </form>
        )}

        <div className="mt-5 flex flex-wrap gap-2">
          {props.hasQuickPin ? (
            <button
              type="button"
              className={`${secondaryButtonClass} flex-1`}
              onClick={() =>
                setMode(activeMode === "pin" ? "password" : "pin")
              }
            >
              {activeMode === "pin"
                ? "Use master password"
                : "Use Quick PIN"}
            </button>
          ) : null}
          <button
            type="button"
            className={`${secondaryButtonClass} ${props.hasQuickPin ? "" : "w-full"}`}
            onClick={props.onLogout}
          >
            Log out
          </button>
        </div>
      </div>
    </main>
  );
}
