import { useState, type FormEvent } from "react";
import { inputClass, primaryButtonClass, secondaryButtonClass } from "../utils";
import { ErrorBanner, Field } from "./ui";

export function LockScreen(props: {
  email: string;
  hasQuickPin: boolean;
  remainingPinAttempts: number;
  busy: boolean;
  error: string | null;
  onUnlockWithPin: (pin: string) => void;
  onUseFullLogin: () => void;
  onLogout: () => void;
}) {
  const [pin, setPin] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!pin.trim()) return;
    props.onUnlockWithPin(pin);
    setPin("");
  };

  return (
    <main className="mx-auto w-full max-w-md rounded-lg border border-neutral-200 bg-white p-6 shadow-sm">
      <h2 className="text-base font-semibold text-neutral-900">Vault locked</h2>
      <p className="mt-1 text-sm text-neutral-600">
        Signed in as <span className="font-medium">{props.email}</span>. All
        encryption keys were wiped from memory.
      </p>

      {props.error ? (
        <div className="mt-4">
          <ErrorBanner message={props.error} />
        </div>
      ) : null}

      {props.hasQuickPin ? (
        <form onSubmit={submit} className="mt-4 space-y-4">
          <Field
            id="quick-pin-input"
            label="Quick PIN"
            hint={`${props.remainingPinAttempts} attempt${
              props.remainingPinAttempts === 1 ? "" : "s"
            } remaining before the Quick PIN envelope is wiped.`}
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
            className={`${primaryButtonClass} w-full`}
            disabled={props.busy || pin.length < 4}
          >
            {props.busy ? "Unlocking…" : "Unlock with PIN"}
          </button>
        </form>
      ) : (
        <p className="mt-4 text-sm text-neutral-600">
          Quick PIN is not configured on this device. Unlock using your master
          password and secret key.
        </p>
      )}

      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          className={`${secondaryButtonClass} flex-1`}
          onClick={props.onUseFullLogin}
        >
          Use master password
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={props.onLogout}
        >
          Log out
        </button>
      </div>
    </main>
  );
}
