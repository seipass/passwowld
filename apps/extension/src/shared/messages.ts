/**
 * Typed message protocol between Content Script / Popup UI and the Background
 * Service Worker.
 *
 * SECURITY BOUNDARY:
 * - Content Script messages are strictly scoped to sanitized summaries or a
 *   single origin-verified credential/field.
 * - Master keys, Account Keys, Vault Keys, Item Keys, and the full vault item
 *   list have NO representation in this protocol and MUST NEVER cross into
 *   content scripts.
 */
import type {
  GeneratedSecretResult,
  PasskeyAlgorithm,
  PasswordOptions,
  SyncStatus,
} from "./types";

export const CLIPBOARD_AUTO_CLEAR_MS = 30_000;

/** Minimal sanitized metadata returned to content scripts for origin matches. */
export interface OriginMatchSummary {
  itemId: string;
  vaultId: string;
  title: string;
  username: string;
  hasTotp: boolean;
}

/** Single credential returned ONLY after origin re-verification in background. */
export interface FillCredential {
  username: string;
  password: string;
  totpCode?: string;
}

/** Minimal sanitized search hit for the Quick Command Palette. NEVER contains secrets. */
export interface PaletteSearchSummary {
  itemId: string;
  title: string;
  username: string;
  subtitle: string;
  hasTotp: boolean;
}

export type CopyableField = "username" | "password" | "totp";

export interface SaveCandidateResult {
  action: "save" | "update" | "unchanged";
  existingItemId?: string;
  existingTitle?: string;
}

/**
 * Sanitized Passkey summary returned to content scripts for RP matching.
 * NEVER contains `private_key_pkcs8` or any key material.
 */
export interface PasskeySummary {
  itemId: string;
  credentialId: string;
  rpId: string;
  rpName: string;
  userName: string;
  title: string;
}

/** Public-only WebAuthn creation response returned to content scripts. */
export interface PasskeyCreatePublicResponse {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  attestationObjectB64Url: string;
  publicKeySpkiB64Url: string;
  coseAlgorithm: number;
}

/** Public-only WebAuthn assertion response returned to content scripts. */
export interface PasskeyGetPublicResponse {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  authenticatorDataB64Url: string;
  signatureB64Url: string;
  userHandleB64Url: string;
}

// ---------------------------------------------------------------------------
// Content Script -> Background messages
// ---------------------------------------------------------------------------

export type ContentMessage =
  | {
      type: "GET_ORIGIN_MATCHES";
      /** Optional hint only; Background ALWAYS validates against sender URL/origin. */
      origin?: string;
    }
  | {
      type: "GET_FILL_CREDENTIAL";
      itemId: string;
      /** Optional hint only; Background ALWAYS re-verifies against sender URL/origin. */
      origin?: string;
    }
  | {
      type: "SEARCH_PALETTE";
      query: string;
    }
  | {
      type: "COPY_FIELD";
      itemId: string;
      field: CopyableField;
    }
  | {
      type: "CHECK_SAVE_CANDIDATE";
      username: string;
      password: string;
      origin?: string;
    }
  | {
      type: "SAVE_LOGIN";
      username: string;
      password: string;
      title?: string;
      existingItemId?: string;
      origin?: string;
    }
  | {
      type: "PASSKEY_LIST_FOR_RP";
      rpId: string;
      allowCredentialIds?: string[];
      origin?: string;
    }
  | {
      type: "PASSKEY_CREATE";
      rpId: string;
      rpName?: string;
      userHandleB64Url: string;
      userName?: string;
      challengeB64Url: string;
      algorithm?: PasskeyAlgorithm;
      userVerified?: boolean;
      origin?: string;
    }
  | {
      type: "PASSKEY_GET";
      itemId: string;
      credentialId: string;
      rpId: string;
      challengeB64Url: string;
      userVerified?: boolean;
      origin?: string;
    };

export type MessageErrorCode =
  | "VAULT_LOCKED"
  | "ORIGIN_MISMATCH"
  | "RP_ID_MISMATCH"
  | "INVALID_ORIGIN"
  | "INVALID_REQUEST"
  | "NOT_FOUND"
  | "FIELD_UNAVAILABLE"
  | "BACKEND_ERROR";

export interface ErrorResponse {
  ok: false;
  code: MessageErrorCode;
  error: string;
}

export type ContentResponse =
  | {
      ok: true;
      locked: boolean;
      origin: string;
      matches: OriginMatchSummary[];
    }
  | {
      ok: true;
      credential: FillCredential;
    }
  | {
      ok: true;
      results: PaletteSearchSummary[];
    }
  | {
      ok: true;
      field: CopyableField;
      value: string;
      clearAfterMs: number;
    }
  | {
      ok: true;
      candidate: SaveCandidateResult;
    }
  | {
      ok: true;
      savedItemId: string;
    }
  | {
      ok: true;
      passkeys: PasskeySummary[];
    }
  | {
      ok: true;
      created: PasskeyCreatePublicResponse;
    }
  | {
      ok: true;
      assertion: PasskeyGetPublicResponse;
    }
  | ErrorResponse;

// ---------------------------------------------------------------------------
// Popup -> Background messages
// ---------------------------------------------------------------------------

export type PopupMessage =
  | { type: "POPUP_GET_STATUS" }
  | {
      type: "POPUP_LOGIN";
      serverUrl: string;
      email: string;
      masterPassword: string;
      secretKey: string;
      deviceName?: string;
    }
  | {
      type: "POPUP_LOGIN_2FA";
      challengeId: string;
      code: string;
    }
  | {
      type: "POPUP_UNLOCK_PIN";
      pin: string;
    }
  | {
      type: "POPUP_SET_PIN";
      pin: string;
    }
  | { type: "POPUP_LOCK" }
  | { type: "POPUP_LOGOUT" }
  | { type: "POPUP_SYNC_NOW" }
  | {
      type: "POPUP_GET_TAB_MATCHES";
      tabUrl: string;
    }
  | {
      type: "POPUP_SEARCH";
      query: string;
    }
  | {
      type: "POPUP_COPY_FIELD";
      itemId: string;
      field: CopyableField;
    }
  | {
      type: "POPUP_GENERATE_PASSWORD";
      options: PasswordOptions;
    };

export type PopupResponse =
  | { ok: true; status: SyncStatus }
  | {
      ok: true;
      loginStatus: "authenticated";
      status: SyncStatus;
    }
  | {
      ok: true;
      loginStatus: "requires_2fa";
      challengeId: string;
      methods: string[];
    }
  | { ok: true; matches: OriginMatchSummary[]; origin: string }
  | { ok: true; results: PaletteSearchSummary[] }
  | {
      ok: true;
      field: CopyableField;
      value: string;
      clearAfterMs: number;
    }
  | { ok: true; generated: GeneratedSecretResult }
  | ErrorResponse;

// ---------------------------------------------------------------------------
// Background -> Content Script events
// ---------------------------------------------------------------------------

export type BackgroundPushEvent =
  | { type: "OPEN_COMMAND_PALETTE" }
  | { type: "VAULT_LOCKED" };
