import { useEffect, useState, type ReactNode } from "react";
import type { EntropyReport, TotpCodeResult, TotpConfig } from "../types";
import {
  TOAST_EVENT,
  copyToClipboard,
  formatTotpCode,
  ghostButtonClass,
  strengthMeta,
  type ToastPayload,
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
        className="mb-1.5 block text-[13px] font-medium text-ink"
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
      className="rounded-lg border border-danger-border bg-danger-bg px-3 py-2 text-[13px] font-medium text-danger"
    >
      {message}
    </div>
  );
}

export function NoticeBanner({ message }: { message: string }) {
  return (
    <div
      role="status"
      className="rounded-lg border border-safe-border bg-safe-bg px-3 py-2 text-[13px] font-medium text-safe"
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
      className={`${className ?? ghostButtonClass} ${copied ? "text-safe" : ""}`}
      aria-label={`Copy ${label}`}
      disabled={!value}
      title={sensitive ? "Copies and clears clipboard after 30s" : `Copy ${label}`}
      onClick={(e) => {
        e.stopPropagation();
        void copyToClipboard(value, sensitive, label).then((ok) => {
          setCopied(ok);
          if (ok) setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

/** Razor-thin real-time password entropy bar backed by WASM `estimate_entropy`. */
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
    <div className="mt-2.5 flex items-center gap-3">
      <div className="h-[3px] flex-1 overflow-hidden rounded-full bg-hairline">
        <div
          className={`h-full rounded-full ${meta.barClass}`}
          style={{
            width: `${meta.widthPct}%`,
            transition: "width 200ms cubic-bezier(0.23, 1, 0.32, 1)",
          }}
        />
      </div>
      <span className="shrink-0 text-[11px] font-medium tabular-nums text-subtle">
        {meta.label}
      </span>
    </div>
  );
}

/** Click-to-copy RFC 6238 TOTP display with quiet 18px countdown ring, powered by WASM `generate_totp`. */
export function TotpWidget({
  config,
  compact = false,
}: {
  config: TotpConfig;
  compact?: boolean;
}) {
  const [totp, setTotp] = useState<TotpCodeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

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
    return <span className="text-xs text-muted">Loading code…</span>;
  }

  const ratio = Math.max(0, Math.min(1, totp.remaining_seconds / totp.period));
  const urgent = totp.remaining_seconds <= 5;
  const radius = 7;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - ratio);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    void copyToClipboard(totp.code, true, "TOTP code").then((ok) => {
      if (ok) {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }
    });
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title="Click to copy TOTP code"
      aria-label={`Copy TOTP code ${totp.code}`}
      className={
        compact
          ? "group inline-flex cursor-pointer items-center gap-2 rounded-md px-1.5 py-0.5 text-left transition-colors hover:bg-badge"
          : "group -mx-2 flex w-[calc(100%+1rem)] cursor-pointer items-center justify-between gap-3 rounded-lg px-2 py-1 text-left transition-colors hover:bg-page"
      }
    >
      <div className="flex items-center gap-2.5">
        <span
          className={`font-mono font-medium tabular-nums tracking-[0.06em] ${
            compact ? "text-sm" : "text-[22px] leading-tight"
          } ${copied ? "text-safe" : urgent ? "text-danger" : "text-ink"}`}
        >
          {formatTotpCode(totp.code)}
        </span>
        <svg
          width={18}
          height={18}
          viewBox="0 0 18 18"
          aria-hidden="true"
          className="shrink-0 -rotate-90"
        >
          <circle
            cx={9}
            cy={9}
            r={radius}
            fill="none"
            stroke="#dce6f7"
            strokeWidth={2}
          />
          <circle
            cx={9}
            cy={9}
            r={radius}
            fill="none"
            stroke={copied ? "#16a34a" : urgent ? "#dc2626" : "#5068fc"}
            strokeWidth={2}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
          />
        </svg>
        {!compact ? (
          <span
            className={`text-xs tabular-nums ${
              urgent ? "text-danger" : "text-subtle"
            }`}
          >
            {totp.remaining_seconds}s
          </span>
        ) : null}
      </div>
      {!compact ? (
        <span
          className={`text-xs font-medium transition-opacity ${
            copied
              ? "text-safe opacity-100"
              : "text-muted opacity-0 group-hover:opacity-100"
          }`}
        >
          {copied ? "Copied" : "Click to copy"}
        </span>
      ) : null}
    </button>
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
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-ink/20 p-4 pt-12 backdrop-blur-[2px] sm:pt-20"
      onClick={onClose}
    >
      <div
        className={`w-full ${maxWidthClass} rounded-xl border border-hairline bg-canvas p-6 shadow-[0_12px_32px_rgba(15,23,42,0.1),0_2px_6px_rgba(15,23,42,0.04)]`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between gap-2 border-b border-hairline pb-3">
          <h2 className="text-[15px] font-semibold tracking-tight text-ink">
            {title}
          </h2>
          <button
            type="button"
            className={ghostButtonClass}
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

export function ToastHost() {
  const [toast, setToast] = useState<ToastPayload | null>(null);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<ToastPayload>).detail;
      if (!detail?.message) return;
      setToast(detail);
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        setToast(null);
        timer = null;
      }, 2200);
    };
    window.addEventListener(TOAST_EVENT, onToast);
    return () => {
      window.removeEventListener(TOAST_EVENT, onToast);
      if (timer !== null) clearTimeout(timer);
    };
  }, []);

  if (!toast) return null;
  const toneClass =
    toast.tone === "error"
      ? "border-danger-border bg-danger-bg text-danger"
      : toast.tone === "success"
        ? "border-safe-border bg-canvas text-ink"
        : "border-hairline bg-canvas text-ink";

  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed bottom-5 right-5 z-[60] flex items-center"
    >
      <div
        className={`flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium shadow-[0_8px_24px_rgba(15,23,42,0.12)] ${toneClass}`}
      >
        {toast.tone === "success" ? (
          <span className="h-2 w-2 rounded-full bg-safe" aria-hidden="true" />
        ) : toast.tone === "error" ? (
          <span className="h-2 w-2 rounded-full bg-danger" aria-hidden="true" />
        ) : null}
        <span>{toast.message}</span>
      </div>
    </div>
  );
}
