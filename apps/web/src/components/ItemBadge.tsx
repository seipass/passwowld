import type { ItemKindType } from "../types";

export const ITEM_KIND_OPTIONS: {
  value: ItemKindType;
  label: string;
  shortLabel: string;
  description: string;
}[] = [
  {
    value: "login",
    label: "Login",
    shortLabel: "Logins",
    description: "Username, password, TOTP & passkeys",
  },
  {
    value: "secure_note",
    label: "Secure note",
    shortLabel: "Notes",
    description: "Encrypted markdown note",
  },
  {
    value: "card",
    label: "Card",
    shortLabel: "Cards",
    description: "Credit or debit card details",
  },
  {
    value: "identity",
    label: "Identity",
    shortLabel: "Identities",
    description: "Personal profile & address",
  },
  {
    value: "ssh_key",
    label: "SSH key",
    shortLabel: "SSH",
    description: "PEM private key & fingerprint",
  },
  {
    value: "api_credential",
    label: "API credential",
    shortLabel: "API",
    description: "Service key, secret & endpoint",
  },
];

const LOGIN_PALETTE = [
  "bg-[#EEF2FF] text-[#2345E6] border-[#C7DCFF]",
  "bg-[#E0F2FE] text-[#0369A1] border-[#BAE6FD]",
  "bg-[#ECFDF5] text-[#047857] border-[#A7F3D0]",
  "bg-[#F3E8FF] text-[#6D28D9] border-[#DDD6FE]",
  "bg-[#FEF3C7] text-[#B45309] border-[#FDE68A]",
  "bg-[#FFE4E6] text-[#BE123C] border-[#FECDD3]",
];

const VAULT_PALETTE = [
  "bg-[#EEF2FF] text-[#2345E6]",
  "bg-[#E0F2FE] text-[#0284C7]",
  "bg-[#ECFDF5] text-[#059669]",
  "bg-[#F3E8FF] text-[#7C3AED]",
  "bg-[#FEF3C7] text-[#D97706]",
  "bg-[#FCE7F3] text-[#DB2777]",
];

function hashIndex(seed: string, length: number): number {
  let h = 0;
  for (let i = 0; i < seed.length; i += 1) {
    h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  }
  return h % length;
}

function getInitials(title: string): string {
  const words = title
    .trim()
    .split(/[\s()[\]{}\-_/.:,]+/)
    .filter((w) => w.length > 0);
  if (words.length >= 2) {
    return `${words[0][0] ?? ""}${words[1][0] ?? ""}`.toUpperCase();
  }
  if (words.length === 1) {
    return words[0].slice(0, 2).toUpperCase();
  }
  return title.trim().slice(0, 2).toUpperCase();
}

export function IconBase({
  className = "h-4 w-4",
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={`shrink-0 ${className}`.trim()}
    >
      {children}
    </svg>
  );
}

export function IconAllItems({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </IconBase>
  );
}

export function IconVault({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M4 7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2Z" />
      <circle cx="12" cy="12" r="2.5" />
      <path d="M12 9.5V8M12 16v-1.5M9.5 12H8M16 12h-1.5" />
    </IconBase>
  );
}

export function IconTrash({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M3 6h18" />
      <path d="M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2" />
      <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
      <path d="M10 11v6M14 11v6" />
    </IconBase>
  );
}

export function IconWatchtower({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3Z" />
      <path d="M9.5 12l1.7 1.7L15 10" />
    </IconBase>
  );
}

export function IconGenerator({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
    </IconBase>
  );
}

export function IconImportExport({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M7 10l5-5 5 5" />
      <path d="M12 5v10" />
      <path d="M4 17v1a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1" />
    </IconBase>
  );
}

export function IconSettings({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.42 1.09H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
    </IconBase>
  );
}

export function IconLock({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </IconBase>
  );
}

export function IconLogout({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <path d="M16 17l5-5-5-5" />
      <path d="M21 12H9" />
    </IconBase>
  );
}

export function IconSearch({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <circle cx="11" cy="11" r="7" />
      <path d="M20 20l-3.5-3.5" />
    </IconBase>
  );
}

export function IconPlus({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M12 5v14M5 12h14" />
    </IconBase>
  );
}

export function IconChevronDown({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M6 9l6 6 6-6" />
    </IconBase>
  );
}

export function IconMenu({ className = "h-5 w-5" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M4 7h16M4 12h16M4 17h16" />
    </IconBase>
  );
}

export function IconClose({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M18 6L6 18M6 6l12 12" />
    </IconBase>
  );
}

export function IconSync({ className = "h-3.5 w-3.5" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M21 12a9 9 0 0 1-15.3 6.3L3 16" />
      <path d="M3 12a9 9 0 0 1 15.3-6.3L21 8" />
      <path d="M3 20v-4h4M21 4v4h-4" />
    </IconBase>
  );
}

export function IconEdit({ className = "h-3.5 w-3.5" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z" />
    </IconBase>
  );
}

export function IconShare({ className = "h-3.5 w-3.5" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <circle cx="18" cy="5" r="2.5" />
      <circle cx="6" cy="12" r="2.5" />
      <circle cx="18" cy="19" r="2.5" />
      <path d="M8.2 10.9l7.6-4.8M8.2 13.1l7.6 4.8" />
    </IconBase>
  );
}

export function IconArrowLeft({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M19 12H5M12 19l-7-7 7-7" />
    </IconBase>
  );
}

export function IconHistory({ className = "h-3.5 w-3.5" }: { className?: string }) {
  return (
    <IconBase className={className}>
      <path d="M3 12a9 9 0 1 0 3-6.7L3 8" />
      <path d="M3 3v5h5" />
      <path d="M12 7v5l3 2" />
    </IconBase>
  );
}

export function ItemKindGlyph({
  kind,
  className = "h-4 w-4",
}: {
  kind: ItemKindType;
  className?: string;
}) {
  switch (kind) {
    case "login":
      return (
        <IconBase className={className}>
          <circle cx="12" cy="8.5" r="3.5" />
          <path d="M5.5 19a6.5 6.5 0 0 1 13 0" />
        </IconBase>
      );
    case "secure_note":
      return (
        <IconBase className={className}>
          <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8Z" />
          <path d="M14 3v5h5M9 13h6M9 17h4" />
        </IconBase>
      );
    case "card":
      return (
        <IconBase className={className}>
          <rect x="2.5" y="5" width="19" height="14" rx="2.5" />
          <path d="M2.5 10h19M7 15h4" />
        </IconBase>
      );
    case "identity":
      return (
        <IconBase className={className}>
          <rect x="3" y="4" width="18" height="16" rx="2.5" />
          <circle cx="9" cy="10.5" r="2" />
          <path d="M6.5 16a2.8 2.8 0 0 1 5 0M14 10h4M14 14h4" />
        </IconBase>
      );
    case "ssh_key":
      return (
        <IconBase className={className}>
          <rect x="3" y="4" width="18" height="16" rx="2.5" />
          <path d="M7.5 10l2.5 2-2.5 2M12.5 14h4" />
        </IconBase>
      );
    case "api_credential":
      return (
        <IconBase className={className}>
          <path d="M8 9l-3 3 3 3M16 9l3 3-3 3M13.5 6l-3 12" />
        </IconBase>
      );
  }
}

export function VaultBadge({
  id,
  name,
  size = "sm",
}: {
  id: string;
  name: string;
  size?: "sm" | "md";
}) {
  const color = VAULT_PALETTE[hashIndex(id || name, VAULT_PALETTE.length)];
  const dims = size === "md" ? "h-7 w-7 rounded-lg" : "h-6 w-6 rounded-lg";
  return (
    <span
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center ${dims} ${color}`}
    >
      <IconVault className="h-3.5 w-3.5" />
    </span>
  );
}

export function ItemBadge({
  kind,
  title,
  size = "md",
}: {
  kind: ItemKindType;
  title: string;
  size?: "xs" | "md" | "lg";
}) {
  const dims =
    size === "xs"
      ? "h-5 w-5 rounded-md text-[10px]"
      : size === "lg"
        ? "h-11 w-11 rounded-xl text-sm"
        : "h-9 w-9 rounded-xl text-xs";
  const iconDims =
    size === "xs" ? "h-3 w-3" : size === "lg" ? "h-5 w-5" : "h-4 w-4";

  let colorClass: string;
  switch (kind) {
    case "login":
      colorClass = LOGIN_PALETTE[hashIndex(title || "login", LOGIN_PALETTE.length)];
      break;
    case "secure_note":
      colorClass = "bg-[#ECFDF5] text-[#0F766E] border-[#99F6E4]";
      break;
    case "card":
      colorClass = "bg-[#EEF2FF] text-[#4338CA] border-[#C7D2FE]";
      break;
    case "identity":
      colorClass = "bg-[#F3E8FF] text-[#7E22CE] border-[#E9D5FF]";
      break;
    case "ssh_key":
      colorClass = "bg-[#E2E8F0]/70 text-[#334155] border-[#CBD5E1]";
      break;
    case "api_credential":
      colorClass = "bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]";
      break;
  }

  const initials = kind === "login" ? getInitials(title) : "";

  return (
    <span
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center border font-bold tracking-tight ${dims} ${colorClass}`}
    >
      {kind === "login" && initials ? (
        initials
      ) : (
        <ItemKindGlyph kind={kind} className={iconDims} />
      )}
    </span>
  );
}
