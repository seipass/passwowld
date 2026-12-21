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
    <main className="mx-auto mt-4 w-full max-w-md sm:mt-10">
      <div className="mb-6 flex flex-col items-center text-center">
        <div className="mb-3 flex h-16 w-16 items-center justify-center rounded-2xl border border-blue-border bg-ice shadow-[0_8px_24px_rgba(35,69,230,0.08)]">
          <PasswowldOwlIcon size={36} />
        </div>
        <PasswowldWordmark className="text-2xl" />
      </div>

      <div className={`${cardClass} p-6 sm:p-7`}>
        <div className="mb-1 inline-flex items-center gap-1.5 rounded-full border border-blue-border bg-brand-soft px-2.5 py-0.5 text-[11px] font-semibold text-brand">
          Zeroized in memory
        </div>
        <h2 className="mt-2 text-lg font-bold tracking-tight text-ink">
          Vault locked
        </h2>
        <p className="mt-1 text-sm text-muted">
          Signed in as <span className="font-semibold text-ink">{props.email}</span>.
          All encryption keys were wiped from memory.
        </p>

        {props.error ? (
          <div className="mt-4">
            <ErrorBanner message={props.error} />
          </div>
        ) : null}

        {props.hasQuickPin ? (
          <form onSubmit={submit} className="mt-5 space-y-4">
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
              className={`${primaryButtonClass} w-full py-2.5`}
              disabled={props.busy || pin.length < 4}
            >
              {props.busy ? "Unlocking…" : "Unlock with PIN"}
            </button>
          </form>
        ) : (
          <p className="mt-4 rounded-xl border border-hairline bg-ice p-3.5 text-sm text-muted">
            Quick PIN is not configured on this device. Unlock using your master
            password and secret key.
          </p>
        )}

        <div className="mt-5 flex flex-wrap gap-2">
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
      </div>
    </main>
  );
}
