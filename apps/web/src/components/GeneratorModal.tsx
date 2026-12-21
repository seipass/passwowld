import { useCallback, useEffect, useState } from "react";
import type { GeneratedSecretResult } from "../types";
import { inputClass, primaryButtonClass, secondaryButtonClass } from "../utils";
import { generatePassphrase, generatePassword } from "../wasm";
import { CopyButton, EntropyMeter, ErrorBanner, Modal } from "./ui";

export function GeneratorModal(props: {
  onClose: () => void;
  onUse?: (secret: string) => void;
}) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(false);

  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  const [result, setResult] = useState<GeneratedSecretResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(async () => {
    setError(null);
    try {
      const generated =
        mode === "password"
          ? await generatePassword({
              length,
              uppercase,
              lowercase,
              digits,
              symbols,
              exclude_ambiguous: excludeAmbiguous,
            })
          : await generatePassphrase({
              word_count: wordCount,
              separator,
              capitalize,
              include_number: includeNumber,
            });
      setResult(generated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [
    mode,
    length,
    uppercase,
    lowercase,
    digits,
    symbols,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ]);

  useEffect(() => {
    void regenerate();
  }, [regenerate]);

  return (
    <Modal title="Password generator" onClose={props.onClose}>
      <div className="mb-4 grid grid-cols-2 rounded-lg bg-surface p-0.5">
        {(["password", "passphrase"] as const).map((tab) => (
          <button
            key={tab}
            type="button"
            className={
              mode === tab
                ? "rounded-md bg-canvas px-3 py-1.5 text-[13px] font-medium text-ink shadow-[0_1px_2px_rgba(15,23,42,0.06)] transition-colors duration-150"
                : "rounded-md px-3 py-1.5 text-[13px] font-medium text-muted transition-colors duration-150 hover:text-ink"
            }
            onClick={() => setMode(tab)}
          >
            {tab === "password" ? "Password" : "Passphrase"}
          </button>
        ))}
      </div>

      {error ? (
        <div className="mb-3">
          <ErrorBanner message={error} />
        </div>
      ) : null}

      <div className="rounded-lg bg-page p-4">
        <div className="break-all font-mono text-[15px] font-medium text-ink">
          {result?.secret ?? "…"}
        </div>
        {result ? <EntropyMeter report={result.entropy} /> : null}
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => void regenerate()}
        >
          Regenerate
        </button>
        {result ? (
          <CopyButton value={result.secret} label="generated secret" sensitive />
        ) : null}
        {props.onUse && result ? (
          <button
            type="button"
            className={primaryButtonClass}
            onClick={() => {
              props.onUse?.(result.secret);
              props.onClose();
            }}
          >
            Use password
          </button>
        ) : null}
      </div>

      {mode === "password" ? (
        <div className="mt-4 space-y-3 border-t border-hairline pt-4 text-sm text-ink">
          <div>
            <label
              htmlFor="gen-length"
              className="mb-1.5 flex justify-between font-medium text-ink"
            >
              <span>Length</span>
              <span className="font-mono text-xs font-medium tabular-nums text-muted">
                {length}
              </span>
            </label>
            <input
              id="gen-length"
              type="range"
              min={8}
              max={64}
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
              className="w-full"
            />
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={uppercase}
                onChange={(e) => setUppercase(e.target.checked)}
              />
              Uppercase (A–Z)
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={lowercase}
                onChange={(e) => setLowercase(e.target.checked)}
              />
              Lowercase (a–z)
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={digits}
                onChange={(e) => setDigits(e.target.checked)}
              />
              Digits (0–9)
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={symbols}
                onChange={(e) => setSymbols(e.target.checked)}
              />
              Symbols (!@#…)
            </label>
            <label className="col-span-2 flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={excludeAmbiguous}
                onChange={(e) => setExcludeAmbiguous(e.target.checked)}
              />
              Exclude ambiguous characters (I, l, 1, O, 0, |)
            </label>
          </div>
        </div>
      ) : (
        <div className="mt-4 space-y-3 border-t border-hairline pt-4 text-sm text-ink">
          <div>
            <label
              htmlFor="gen-words"
              className="mb-1.5 flex justify-between font-medium text-ink"
            >
              <span>Words</span>
              <span className="font-mono text-xs font-medium tabular-nums text-muted">
                {wordCount}
              </span>
            </label>
            <input
              id="gen-words"
              type="range"
              min={3}
              max={12}
              value={wordCount}
              onChange={(e) => setWordCount(Number(e.target.value))}
              className="w-full"
            />
          </div>
          <div>
            <label
              htmlFor="gen-sep"
              className="mb-1.5 block font-medium text-ink"
            >
              Separator
            </label>
            <input
              id="gen-sep"
              className={`${inputClass} w-28 font-mono`}
              value={separator}
              onChange={(e) => setSeparator(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={capitalize}
                onChange={(e) => setCapitalize(e.target.checked)}
              />
              Capitalize
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={includeNumber}
                onChange={(e) => setIncludeNumber(e.target.checked)}
              />
              Include number
            </label>
          </div>
        </div>
      )}
    </Modal>
  );
}
