/**
 * Shared non-crypto UI helpers for Passwowld Web Vault.
 */
import { ApiError } from "./api";
import type {
  ItemData,
  ItemKind,
  ItemKindType,
  StrengthTier,
} from "./types";

export const CLIPBOARD_CLEAR_MS = 30_000;

export const cardClass =
  "rounded-xl border border-hairline bg-canvas shadow-[0_1px_2px_rgba(15,23,42,0.04)]";

export const sectionKickerClass =
  "text-[11px] font-semibold uppercase tracking-[0.06em] text-kicker";

export const inputClass =
  "w-full rounded-lg border border-hairline bg-canvas px-3 py-2 text-sm text-body " +
  "placeholder:text-subtle transition-colors duration-150 " +
  "focus:border-owl focus:outline-none focus:ring-2 focus:ring-owl/20 " +
  "disabled:bg-page disabled:text-subtle";

export const selectClass =
  "rounded-lg border border-hairline bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink " +
  "transition-colors duration-150 hover:border-subtle/50 " +
  "focus:border-owl focus:outline-none focus:ring-2 focus:ring-owl/20 " +
  "disabled:bg-page disabled:text-subtle";

export const primaryButtonClass =
  "btn-tactile inline-flex items-center justify-center rounded-lg bg-brand px-3.5 py-2 text-sm font-medium text-white " +
  "hover:bg-brand-hover active:bg-brand-active " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-owl/40 focus-visible:ring-offset-2 " +
  "disabled:cursor-not-allowed disabled:bg-subtle/60";

export const secondaryButtonClass =
  "btn-tactile inline-flex items-center justify-center rounded-lg border border-hairline bg-canvas px-3 py-1.5 text-sm font-medium " +
  "text-ink hover:bg-badge " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-owl/25 " +
  "disabled:cursor-not-allowed disabled:border-hairline disabled:text-subtle disabled:hover:bg-canvas";

export const ghostButtonClass =
  "btn-tactile inline-flex items-center justify-center rounded-md px-2 py-1 text-xs font-medium " +
  "text-muted hover:bg-badge hover:text-ink " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-owl/25 " +
  "disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent";

export const dangerButtonClass =
  "btn-tactile inline-flex items-center justify-center rounded-lg border border-danger-border bg-canvas px-3 py-1.5 text-sm font-medium " +
  "text-danger hover:bg-danger-bg " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-danger/25 " +
  "disabled:cursor-not-allowed disabled:border-hairline disabled:text-subtle disabled:hover:bg-canvas";

export const ghostDangerButtonClass =
  "btn-tactile inline-flex items-center justify-center rounded-md px-2 py-1 text-xs font-medium " +
  "text-muted hover:bg-danger-bg hover:text-danger " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-danger/25 " +
  "disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent";

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

export function downloadText(filename: string, text: string, mime: string): void {
  const blob = new Blob([text], { type: mime });
  downloadBlob(filename, blob);
}

export function downloadBytes(
  filename: string,
  bytes: Uint8Array,
  mime: string,
): void {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  downloadBlob(filename, new Blob([copy], { type: mime }));
}

function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export interface ToastPayload {
  message: string;
  tone?: "default" | "success" | "error";
}

export const TOAST_EVENT = "passwowld:toast";

export function showToast(
  message: string,
  tone: "default" | "success" | "error" = "default",
): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(
    new CustomEvent<ToastPayload>(TOAST_EVENT, { detail: { message, tone } }),
  );
}

let clipboardClearTimer: ReturnType<typeof setTimeout> | null = null;

function fallbackExecCommandCopy(value: string): boolean {
  if (typeof document === "undefined") return false;
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "-9999px";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  textarea.style.pointerEvents = "none";

  const activeEl = document.activeElement as HTMLElement | null;
  const selection = document.getSelection();
  const savedRange =
    selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

  document.body.appendChild(textarea);
  textarea.focus({ preventScroll: true });
  textarea.select();
  textarea.setSelectionRange(0, value.length);

  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(textarea);
    if (savedRange && selection) {
      selection.removeAllRanges();
      selection.addRange(savedRange);
    }
    activeEl?.focus?.({ preventScroll: true });
  }
  return ok;
}

/**
 * Copies text to clipboard (with a synchronous execCommand fallback for
 * non-HTTPS LAN / Tailscale origins where `navigator.clipboard` is unavailable)
 * and optionally schedules a 30-second auto-clear for sensitive secrets.
 */
export async function copyToClipboard(
  value: string,
  sensitive = false,
  label?: string,
): Promise<boolean> {
  let ok = false;
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      ok = true;
    } catch {
      ok = fallbackExecCommandCopy(value);
    }
  } else {
    ok = fallbackExecCommandCopy(value);
  }

  if (!ok) {
    showToast("Could not copy to clipboard", "error");
    return false;
  }

  if (label) {
    showToast(
      sensitive ? `Copied ${label} (clears in 30s)` : `Copied ${label}`,
      "success",
    );
  } else {
    showToast(
      sensitive ? "Copied (clears in 30s)" : "Copied to clipboard",
      "success",
    );
  }

  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  if (sensitive && typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    const copied = value;
    clipboardClearTimer = setTimeout(() => {
      clipboardClearTimer = null;
      void (async () => {
        try {
          if (navigator.clipboard?.readText) {
            const current = await navigator.clipboard.readText();
            if (current === copied) {
              await navigator.clipboard.writeText("");
            }
          } else {
            await navigator.clipboard?.writeText("");
          }
        } catch {
          // Best-effort clipboard clear; browser may deny unfocused read/write.
        }
      })();
    }, CLIPBOARD_CLEAR_MS);
  }
  return true;
}

export function itemKindLabel(kind: ItemKindType): string {
  switch (kind) {
    case "login":
      return "Login";
    case "secure_note":
      return "Note";
    case "card":
      return "Card";
    case "identity":
      return "Identity";
    case "ssh_key":
      return "SSH Key";
    case "api_credential":
      return "API Key";
  }
}

export function itemSummary(item: ItemData): string {
  switch (item.kind.type) {
    case "login": {
      const parts = [
        item.kind.username || item.kind.email || "",
        item.kind.urls[0]?.uri ?? "",
      ].filter(Boolean);
      return parts.join(" · ") || "Login";
    }
    case "secure_note":
      return item.kind.body_markdown.slice(0, 60).replace(/\s+/g, " ") || "Secure note";
    case "card": {
      const digits = (item.kind.number ?? "").replace(/\D/g, "");
      const last4 = digits.length >= 4 ? `•••• ${digits.slice(-4)}` : "";
      return [item.kind.brand || item.kind.cardholder_name || "", last4]
        .filter(Boolean)
        .join(" · ") || "Card";
    }
    case "identity":
      return [item.kind.full_name, item.kind.email].filter(Boolean).join(" · ") || "Identity";
    case "ssh_key":
      return item.kind.fingerprint || "SSH Key";
    case "api_credential":
      return [item.kind.service, item.kind.endpoint].filter(Boolean).join(" · ") || "API Credential";
  }
}

export function defaultKindData(type: ItemKindType): ItemKind {
  switch (type) {
    case "login":
      return {
        type: "login",
        username: null,
        email: null,
        password: null,
        urls: [],
        totp: null,
        passkeys: [],
      };
    case "secure_note":
      return {
        type: "secure_note",
        body_markdown: "",
      };
    case "card":
      return {
        type: "card",
        cardholder_name: null,
        number: null,
        exp_month: null,
        exp_year: null,
        cvv: null,
        brand: null,
        pin: null,
      };
    case "identity":
      return {
        type: "identity",
        full_name: null,
        email: null,
        phone: null,
        company: null,
        birth_date: null,
        address_line1: null,
        address_line2: null,
        city: null,
        state: null,
        postal_code: null,
        country: null,
        passport_number: null,
        license_number: null,
      };
    case "ssh_key":
      return {
        type: "ssh_key",
        private_key_pem: "",
        public_key: "",
        fingerprint: null,
        passphrase: null,
      };
    case "api_credential":
      return {
        type: "api_credential",
        service: null,
        key: "",
        secret: null,
        endpoint: null,
      };
  }
}

export function createEmptyItem(vaultId: string, kindType: ItemKindType): ItemData {
  const now = new Date().toISOString();
  return {
    schema_version: 1,
    id: "00000000-0000-0000-0000-000000000000",
    vault_id: vaultId,
    title: "",
    favorite: false,
    tags: [],
    notes: null,
    custom_fields: [],
    kind: defaultKindData(kindType),
    password_history: [],
    attachments: [],
    created_at: now,
    updated_at: now,
  };
}

export function strengthMeta(tier: StrengthTier): {
  label: string;
  barClass: string;
  textClass: string;
  widthPct: number;
} {
  switch (tier) {
    case "weak":
      return {
        label: "Weak",
        barClass: "bg-danger",
        textClass: "text-danger",
        widthPct: 25,
      };
    case "fair":
      return {
        label: "Fair",
        barClass: "bg-warn",
        textClass: "text-warn",
        widthPct: 50,
      };
    case "strong":
      return {
        label: "Strong",
        barClass: "bg-safe",
        textClass: "text-safe",
        widthPct: 75,
      };
    case "very_strong":
      return {
        label: "Very Strong",
        barClass: "bg-safe",
        textClass: "text-safe",
        widthPct: 100,
      };
  }
}

export function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function maskSecret(value: string, visibleTail = 0): string {
  if (!value) return "";
  if (visibleTail > 0 && value.length > visibleTail) {
    return `${"•".repeat(Math.min(12, value.length - visibleTail))}${value.slice(-visibleTail)}`;
  }
  return "•".repeat(Math.min(14, Math.max(6, value.length)));
}
