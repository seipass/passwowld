import { useEffect, useState, type ReactNode } from "react";
import type { EntropyReport, TotpCodeResult, TotpConfig } from "../types";
import {
  copyToClipboard,
  formatTotpCode,
  secondaryButtonClass,
  strengthMeta,
} from "../utils";
import { estimateEntropy, generateTotp } from "../wasm";

export function Field(props: {
  id: string;
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <div>
      <label
        htmlFor={props.id}
        className="mb-1.5 block text-sm font-medium text-ink"
      >
        {props.label}
      </label>
      {props.children}
      {props.hint ? (
        <p className="mt-1.5 text-xs text-muted">{props.hint}</p>
      ) : null}
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-danger-border bg-danger-bg px-3.5 py-2.5 text-sm font-medium text-danger"
    >
      {message}
    </div>
  );
}

export function NoticeBanner({ message }: { message: string }) {
  return (
    <div
      role="status"
      className="rounded-xl border border-safe-border bg-safe-bg px-3.5 py-2.5 text-sm font-medium text-safe"
    >
      {message}
    </div>
  );
}

export function CopyButton({
  value,
  label,
  sensitive = false,
  className,
}: {
  value: string;
  label: string;
  sensitive?: boolean;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className={className ?? secondaryButtonClass}
      aria-label={`Copy ${label}`}
      disabled={!value}
      title={sensitive ? "Copies and clears clipboard after 30s" : undefined}
      onClick={() => {
        void copyToClipboard(value, sensitive).then((ok) => {
          setCopied(ok);
          if (ok) setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? (sensitive ? "Copied (30s)" : "Copied") : "Copy"}
    </button>
  );
}

/** Real-time password entropy bar backed by WASM `estimate_entropy`. */
export function EntropyMeter({
  password,
  report: providedReport,
}: {
  password?: string;
  report?: EntropyReport | null;
}) {
  const [report, setReport] = useState<EntropyReport | null>(
    providedReport ?? null,
  );

  useEffect(() => {
    if (providedReport !== undefined) {
      setReport(providedReport);
      return;
    }
    if (!password) {
      setReport(null);
      return;
    }
    let cancelled = false;
    void estimateEntropy(password)
      .then((res) => {
        if (!cancelled) setReport(res);
      })
      .catch(() => {
        if (!cancelled) setReport(null);
      });
    return () => {
      cancelled = true;
    };
  }, [password, providedReport]);

  if (!report) return null;
  const meta = strengthMeta(report.tier);
  return (
    <div className="mt-2 space-y-1">
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-hairline">
        <div
          className={`h-full rounded-full transition-all ${meta.barClass}`}
          style={{ width: `${meta.widthPct}%` }}
        />
      </div>
      <div className="flex items-center justify-between text-xs">
        <span className={`font-semibold ${meta.textClass}`}>{meta.label}</span>
        <span className="font-mono text-muted">
          {Math.round(report.bits)} bits
        </span>
      </div>
    </div>
  );
}

/** Live RFC 6238 TOTP display with countdown ring, powered by WASM `generate_totp`. */
export function TotpWidget({
  config,
  compact = false,
}: {
  config: TotpConfig;
  compact?: boolean;
}) {
  const [totp, setTotp] = useState<TotpCodeResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const tick = () => {
      const nowSec = Math.floor(Date.now() / 1000);
      void generateTotp(config, nowSec)
        .then((res) => {
          if (!cancelled) {
            setTotp(res);
            setError(null);
          }
        })
        .catch((err: unknown) => {
          if (!cancelled) {
            setTotp(null);
            setError(err instanceof Error ? err.message : String(err));
          }
        });
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [config]);

  if (error) {
    return <span className="text-xs text-danger">Invalid TOTP: {error}</span>;
  }
  if (!totp) {
    return <span className="text-xs text-muted">Loading TOTP…</span>;
  }

  const ratio = Math.max(0, Math.min(1, totp.remaining_seconds / totp.period));
  const urgent = totp.remaining_seconds <= 5;
  const radius = 10;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - ratio);

  return (
    <div
      className={
        compact
          ? "inline-flex items-center gap-2"
          : "flex items-center justify-between gap-3 rounded-xl border border-blue-border bg-ice px-3.5 py-2.5"
      }
    >
      <div className="flex items-center gap-3">
        <svg
          width={28}
          height={28}
          viewBox="0 0 26 26"
          aria-hidden="true"
          className="shrink-0 -rotate-90"
        >
          <circle
            cx={13}
            cy={13}
            r={radius}
            fill="none"
            stroke="#e5ecf4"
            strokeWidth={2.75}
          />
          <circle
            cx={13}
            cy={13}
            r={radius}
            fill="none"
            stroke={urgent ? "#dc2626" : "#5068fc"}
            strokeWidth={2.75}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
          />
        </svg>
        <div className="flex items-baseline gap-2">
          <span
            className={`font-mono font-bold tracking-wider ${
              compact ? "text-sm" : "text-xl"
            } ${urgent ? "text-danger" : "text-ink"}`}
          >
            {formatTotpCode(totp.code)}
          </span>
          {!compact ? (
            <span className="rounded-full bg-canvas/80 px-2 py-0.5 text-xs font-medium text-muted">
              {totp.remaining_seconds}s · {config.algorithm}
            </span>
          ) : null}
        </div>
      </div>
      {!compact ? (
        <CopyButton value={totp.code} label="TOTP code" sensitive />
      ) : null}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
  maxWidthClass = "max-w-lg",
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  maxWidthClass?: string;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-ink/25 p-4 pt-12 backdrop-blur-[2px] sm:pt-20"
      onClick={onClose}
    >
      <div
        className={`w-full ${maxWidthClass} rounded-2xl border border-hairline bg-canvas p-6 shadow-[0_18px_44px_rgba(26,27,36,0.12),0_4px_12px_rgba(35,69,230,0.08)]`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between gap-2 border-b border-hairline pb-3">
          <h2 className="text-base font-bold tracking-tight text-ink">
            {title}
          </h2>
          <button
            type="button"
            className={secondaryButtonClass}
            onClick={onClose}
          >
            Close
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
