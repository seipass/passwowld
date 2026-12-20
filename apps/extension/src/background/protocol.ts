/**
 * Pure, strictly-typed message router enforcing the Passwowld Content Script
 * security boundary (`AGENTS.md` §2 & `apps/extension/README.md`).
 *
 * Separating this router from `chrome.runtime` allows security boundary tests
 * to exercise the exact production authorization and sanitization code paths.
 */
import {
  CLIPBOARD_AUTO_CLEAR_MS,
  type ContentMessage,
  type ContentResponse,
  type CopyableField,
  type FillCredential,
  type OriginMatchSummary,
  type PaletteSearchSummary,
  type PopupMessage,
  type PopupResponse,
  type SaveCandidateResult,
} from "../shared/messages";
import type {
  GeneratedSecretResult,
  PasswordOptions,
  SyncStatus,
} from "../shared/types";

export interface MessageSenderContext {
  /** Frame URL (present for content scripts running in iframes or top frame). */
  url?: string;
  tab?: {
    id?: number;
    url?: string;
  };
}

export interface VaultBackend {
  isUnlocked(): boolean;
  getStatus(): Promise<SyncStatus>;
  getOriginMatches(origin: string): Promise<OriginMatchSummary[]>;
  getFillCredential(
    itemId: string,
    origin: string,
  ): Promise<FillCredential | null>;
  searchPalette(query: string): Promise<PaletteSearchSummary[]>;
  getCopyField(itemId: string, field: CopyableField): Promise<string | null>;
  checkSaveCandidate(
    origin: string,
    username: string,
    password: string,
  ): Promise<SaveCandidateResult>;
  saveLogin(params: {
    origin: string;
    username: string;
    password: string;
    title?: string;
    existingItemId?: string;
  }): Promise<string>;
  login(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    secretKey: string;
    deviceName: string;
  }): Promise<
    | { status: "authenticated"; syncStatus: SyncStatus }
    | { status: "requires_2fa"; challengeId: string; methods: string[] }
  >;
  login2fa(challengeId: string, code: string): Promise<SyncStatus>;
  unlockWithPin(pin: string): Promise<SyncStatus>;
  setQuickPin(pin: string): Promise<void>;
  lock(): void;
  logout(): Promise<void>;
  syncNow(): Promise<SyncStatus>;
  generatePassword(options: PasswordOptions): Promise<GeneratedSecretResult>;
  touchActivity(): void;
}

/**
 * Extract and validate an `http:` or `https:` origin from a URL string.
 * Returns null for `chrome://`, `about:`, `javascript:`, `data:`, or malformed URLs.
 */
export function extractHttpOrigin(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Resolve the authoritative sender origin from `MessageSenderContext`.
 * For iframe content scripts (`allFrames: true`), `sender.url` identifies the
 * frame's own origin; otherwise falls back to `sender.tab.url`.
 *
 * If the content script passes an explicit `claimedOrigin`, it MUST match the
 * authoritative sender origin exactly or the request is rejected.
 */
function resolveVerifiedOrigin(
  sender: MessageSenderContext,
  claimedOrigin?: string,
): { ok: true; origin: string } | { ok: false; code: "INVALID_ORIGIN" | "ORIGIN_MISMATCH"; error: string } {
  const authoritativeUrl = sender.url ?? sender.tab?.url;
  const senderOrigin = extractHttpOrigin(authoritativeUrl);
  if (!senderOrigin) {
    return {
      ok: false,
      code: "INVALID_ORIGIN",
      error: "Sender does not have a valid HTTP(S) origin.",
    };
  }

  if (claimedOrigin !== undefined) {
    const normalizedClaim = extractHttpOrigin(claimedOrigin);
    if (!normalizedClaim || normalizedClaim !== senderOrigin) {
      return {
        ok: false,
        code: "ORIGIN_MISMATCH",
        error: "Claimed origin does not match the sender frame origin.",
      };
    }
  }

  return { ok: true, origin: senderOrigin };
}

/** Whitelist projection so NO unexpected secret/key field can ever cross to Content Script. */
function sanitizeOriginMatch(entry: OriginMatchSummary): OriginMatchSummary {
  return {
    itemId: String(entry.itemId),
    vaultId: String(entry.vaultId),
    title: String(entry.title),
    username: String(entry.username),
    hasTotp: Boolean(entry.hasTotp),
  };
}

/** Whitelist projection for palette search results (NEVER contains passwords or TOTP secrets). */
function sanitizePaletteHit(hit: PaletteSearchSummary): PaletteSearchSummary {
  return {
    itemId: String(hit.itemId),
    title: String(hit.title),
    username: String(hit.username),
    subtitle: String(hit.subtitle),
    hasTotp: Boolean(hit.hasTotp),
  };
}

/** Whitelist projection for a single origin-verified fill credential. */
function sanitizeFillCredential(cred: FillCredential): FillCredential {
  const sanitized: FillCredential = {
    username: String(cred.username),
    password: String(cred.password),
  };
  if (typeof cred.totpCode === "string" && cred.totpCode.length > 0) {
    sanitized.totpCode = cred.totpCode;
  }
  return sanitized;
}

/**
 * Route a message from a Content Script with strict origin & zero-leak checks.
 */
export async function handleContentMessage(
  backend: VaultBackend,
  message: ContentMessage,
  sender: MessageSenderContext,
): Promise<ContentResponse> {
  if (!message || typeof message !== "object" || !("type" in message)) {
    return {
      ok: false,
      code: "INVALID_REQUEST",
      error: "Malformed content message.",
    };
  }

  try {
    switch (message.type) {
      case "GET_ORIGIN_MATCHES": {
        const verified = resolveVerifiedOrigin(sender, message.origin);
        if (!verified.ok) return verified;

        if (!backend.isUnlocked()) {
          return {
            ok: true,
            locked: true,
            origin: verified.origin,
            matches: [],
          };
        }

        backend.touchActivity();
        const rawMatches = await backend.getOriginMatches(verified.origin);
        return {
          ok: true,
          locked: false,
          origin: verified.origin,
          matches: rawMatches.map(sanitizeOriginMatch),
        };
      }

      case "GET_FILL_CREDENTIAL": {
        const verified = resolveVerifiedOrigin(sender, message.origin);
        if (!verified.ok) return verified;

        if (!message.itemId || typeof message.itemId !== "string") {
          return {
            ok: false,
            code: "INVALID_REQUEST",
            error: "Missing itemId.",
          };
        }

        if (!backend.isUnlocked()) {
          return {
            ok: false,
            code: "VAULT_LOCKED",
            error: "Vault is locked.",
          };
        }

        backend.touchActivity();
        // Defense-in-depth: verify itemId belongs to the sender's origin BEFORE
        // requesting decrypted credential material from the backend.
        const allowedMatches = await backend.getOriginMatches(verified.origin);
        const isAllowed = allowedMatches.some(
          (m) => m.itemId === message.itemId,
        );
        if (!isAllowed) {
          return {
            ok: false,
            code: "ORIGIN_MISMATCH",
            error: "Requested credential does not match the current origin.",
          };
        }

        const credential = await backend.getFillCredential(
          message.itemId,
          verified.origin,
        );
        if (!credential) {
          return {
            ok: false,
            code: "ORIGIN_MISMATCH",
            error: "Requested credential is unavailable for this origin.",
          };
        }

        return {
          ok: true,
          credential: sanitizeFillCredential(credential),
        };
      }

      case "SEARCH_PALETTE": {
        const verified = resolveVerifiedOrigin(sender);
        if (!verified.ok) return verified;

        if (typeof message.query !== "string") {
          return {
            ok: false,
            code: "INVALID_REQUEST",
            error: "Search query must be a string.",
          };
        }

        if (!backend.isUnlocked()) {
          return {
            ok: false,
            code: "VAULT_LOCKED",
            error: "Vault is locked.",
          };
        }

        backend.touchActivity();
        const hits = await backend.searchPalette(message.query);
        return {
          ok: true,
          results: hits.map(sanitizePaletteHit),
        };
      }

      case "COPY_FIELD": {
        const verified = resolveVerifiedOrigin(sender);
        if (!verified.ok) return verified;

        if (
          !message.itemId ||
          typeof message.itemId !== "string" ||
          (message.field !== "username" &&
            message.field !== "password" &&
            message.field !== "totp")
        ) {
          return {
            ok: false,
            code: "INVALID_REQUEST",
            error: "Invalid itemId or copy field.",
          };
        }

        if (!backend.isUnlocked()) {
          return {
            ok: false,
            code: "VAULT_LOCKED",
            error: "Vault is locked.",
          };
        }

        backend.touchActivity();
        const value = await backend.getCopyField(message.itemId, message.field);
        if (value === null) {
          return {
            ok: false,
            code: "FIELD_UNAVAILABLE",
            error: `Field "${message.field}" is not available for this item.`,
          };
        }

        return {
          ok: true,
          field: message.field,
          value,
          clearAfterMs: CLIPBOARD_AUTO_CLEAR_MS,
        };
      }

      case "CHECK_SAVE_CANDIDATE": {
        const verified = resolveVerifiedOrigin(sender, message.origin);
        if (!verified.ok) return verified;

        if (
          typeof message.username !== "string" ||
          typeof message.password !== "string" ||
          message.password.length === 0
        ) {
          return {
            ok: false,
            code: "INVALID_REQUEST",
            error: "Invalid credentials payload.",
          };
        }

        if (!backend.isUnlocked()) {
          return {
            ok: false,
            code: "VAULT_LOCKED",
            error: "Vault is locked.",
          };
        }

        backend.touchActivity();
        const candidate = await backend.checkSaveCandidate(
          verified.origin,
          message.username,
          message.password,
        );
        return {
          ok: true,
          candidate: {
            action: candidate.action,
            ...(candidate.existingItemId
              ? { existingItemId: candidate.existingItemId }
              : {}),
            ...(candidate.existingTitle
              ? { existingTitle: candidate.existingTitle }
              : {}),
          },
        };
      }

      case "SAVE_LOGIN": {
        const verified = resolveVerifiedOrigin(sender, message.origin);
        if (!verified.ok) return verified;

        if (
          typeof message.username !== "string" ||
          typeof message.password !== "string" ||
          message.password.length === 0
        ) {
          return {
            ok: false,
            code: "INVALID_REQUEST",
            error: "Username and non-empty password are required.",
          };
        }

        if (!backend.isUnlocked()) {
          return {
            ok: false,
            code: "VAULT_LOCKED",
            error: "Vault is locked.",
          };
        }

        backend.touchActivity();
        const savedItemId = await backend.saveLogin({
          origin: verified.origin,
          username: message.username,
          password: message.password,
          title: message.title,
          existingItemId: message.existingItemId,
        });
        return { ok: true, savedItemId };
      }

      default:
        return {
          ok: false,
          code: "INVALID_REQUEST",
          error: "Unknown content message type.",
        };
    }
  } catch (err) {
    return {
      ok: false,
      code: "BACKEND_ERROR",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Route a message from the extension Popup UI (trusted extension origin only).
 */
export async function handlePopupMessage(
  backend: VaultBackend,
  message: PopupMessage,
): Promise<PopupResponse> {
  if (!message || typeof message !== "object" || !("type" in message)) {
    return {
      ok: false,
      code: "INVALID_REQUEST",
      error: "Malformed popup message.",
    };
  }

  try {
    switch (message.type) {
      case "POPUP_GET_STATUS":
        return { ok: true, status: await backend.getStatus() };

      case "POPUP_LOGIN": {
        const result = await backend.login({
          serverUrl: message.serverUrl,
          email: message.email,
          masterPassword: message.masterPassword,
          secretKey: message.secretKey,
          deviceName: message.deviceName ?? "Passwowld Browser Extension",
        });
        if (result.status === "requires_2fa") {
          return {
            ok: true,
            loginStatus: "requires_2fa",
            challengeId: result.challengeId,
            methods: result.methods,
          };
        }
        return {
          ok: true,
          loginStatus: "authenticated",
          status: result.syncStatus,
        };
      }

      case "POPUP_LOGIN_2FA": {
        const status = await backend.login2fa(message.challengeId, message.code);
        return {
          ok: true,
          loginStatus: "authenticated",
          status,
        };
      }

      case "POPUP_UNLOCK_PIN": {
        const status = await backend.unlockWithPin(message.pin);
        return { ok: true, status };
      }

      case "POPUP_SET_PIN": {
        if (!backend.isUnlocked()) {
          return { ok: false, code: "VAULT_LOCKED", error: "Vault is locked." };
        }
        await backend.setQuickPin(message.pin);
        return { ok: true, status: await backend.getStatus() };
      }

      case "POPUP_LOCK":
        backend.lock();
        return { ok: true, status: await backend.getStatus() };

      case "POPUP_LOGOUT":
        await backend.logout();
        return { ok: true, status: await backend.getStatus() };

      case "POPUP_SYNC_NOW": {
        if (!backend.isUnlocked()) {
          return { ok: false, code: "VAULT_LOCKED", error: "Vault is locked." };
        }
        const status = await backend.syncNow();
        return { ok: true, status };
      }

      case "POPUP_GET_TAB_MATCHES": {
        const origin = extractHttpOrigin(message.tabUrl);
        if (!origin) {
          return { ok: true, origin: "", matches: [] };
        }
        if (!backend.isUnlocked()) {
          return { ok: false, code: "VAULT_LOCKED", error: "Vault is locked." };
        }
        backend.touchActivity();
        const matches = await backend.getOriginMatches(origin);
        return {
          ok: true,
          origin,
          matches: matches.map(sanitizeOriginMatch),
        };
      }

      case "POPUP_SEARCH": {
        if (!backend.isUnlocked()) {
          return { ok: false, code: "VAULT_LOCKED", error: "Vault is locked." };
        }
        backend.touchActivity();
        const results = await backend.searchPalette(message.query);
        return { ok: true, results: results.map(sanitizePaletteHit) };
      }

      case "POPUP_COPY_FIELD": {
        if (!backend.isUnlocked()) {
          return { ok: false, code: "VAULT_LOCKED", error: "Vault is locked." };
        }
        backend.touchActivity();
        const value = await backend.getCopyField(message.itemId, message.field);
        if (value === null) {
          return {
            ok: false,
            code: "FIELD_UNAVAILABLE",
            error: `Field "${message.field}" is not available for this item.`,
          };
        }
        return {
          ok: true,
          field: message.field,
          value,
          clearAfterMs: CLIPBOARD_AUTO_CLEAR_MS,
        };
      }

      case "POPUP_GENERATE_PASSWORD": {
        const generated = await backend.generatePassword(message.options);
        return { ok: true, generated };
      }

      default:
        return {
          ok: false,
          code: "INVALID_REQUEST",
          error: "Unknown popup message type.",
        };
    }
  } catch (err) {
    return {
      ok: false,
      code: "BACKEND_ERROR",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function isContentMessage(value: unknown): value is ContentMessage {
  if (!value || typeof value !== "object" || !("type" in value)) return false;
  const t = (value as { type: unknown }).type;
  return (
    t === "GET_ORIGIN_MATCHES" ||
    t === "GET_FILL_CREDENTIAL" ||
    t === "SEARCH_PALETTE" ||
    t === "COPY_FIELD" ||
    t === "CHECK_SAVE_CANDIDATE" ||
    t === "SAVE_LOGIN"
  );
}

export function isPopupMessage(value: unknown): value is PopupMessage {
  if (!value || typeof value !== "object" || !("type" in value)) return false;
  const t = (value as { type: unknown }).type;
  return typeof t === "string" && t.startsWith("POPUP_");
}
