export interface QrSelectionRect {
  x: number;
  y: number;
  width: number;
  height: number;
  viewportWidth: number;
  viewportHeight: number;
}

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
    }
  | {
      type: "QR_PICKER_REGION_SELECTED";
      rect: QrSelectionRect | null;
    }
  | {
      type: "QR_PICKER_CANCELLED";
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

/** Popup-only vault summary for the slide-over Vault & Account Drawer. */
export interface PopupVaultSummary {
  vaultId: string;
  name: string;
  color?: string | null;
  itemCount: number;
}

export type PopupItemType =
  | "login"
  | "card"
  | "secure_note"
  | "identity"
  | "ssh_key"
  | "api_credential";

/** Popup-only item row summary (never includes plaintext secrets). */
export interface PopupItemSummary {
  itemId: string;
  vaultId: string;
  title: string;
  username: string;
  subtitle: string;
  itemType: PopupItemType;
  favorite: boolean;
  hasTotp: boolean;
  hasPasskey: boolean;
}

/** Popup-only item detail view payload (password fetched on demand via copy/reveal). */
export interface PopupItemDetail {
  itemId: string;
  vaultId: string;
  vaultName: string;
  title: string;
  favorite: boolean;
  itemType: PopupItemType;
  username?: string;
  email?: string;
  hasPassword: boolean;
  urls: string[];
  hasTotp: boolean;
  totpCode?: string;
  totpRemainingSeconds?: number;
  totpPeriod?: number;
  passkeyCount: number;
  notes?: string;
  cardholderName?: string;
  cardLast4?: string;
  cardExpiry?: string;
  cardBrand?: string;
  identityFullName?: string;
  identityEmail?: string;
  sshFingerprint?: string;
  apiService?: string;
  apiEndpoint?: string;
  updatedAt: string;
}

export type PopupExtraCopyField =
  | "email"
  | "notes"
  | "card_number"
  | "card_cvv"
  | "api_key"
  | "api_secret"
  | "ssh_public_key";

export type PopupMessage =
  | { type: "POPUP_GET_STATUS" }
  | {
      type: "POPUP_LOGIN";
      serverUrl: string;
      email: string;
      masterPassword: string;
      secretKey?: string;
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
  | { type: "POPUP_GET_VAULTS" }
  | {
      type: "POPUP_LIST_ITEMS";
      query?: string;
      vaultId?: string | null;
    }
  | {
      type: "POPUP_GET_ITEM_DETAIL";
      itemId: string;
    }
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
      type: "POPUP_COPY_EXTRA_FIELD";
      itemId: string;
      field: PopupExtraCopyField;
    }
  | {
      type: "POPUP_FILL_ACTIVE_TAB";
      itemId: string;
      tabId: number;
      tabUrl: string;
    }
  | {
      type: "POPUP_GENERATE_PASSWORD";
      options: PasswordOptions;
    }
  | {
      type: "POPUP_START_QR_LOGIN";
      tabId: number;
      windowId: number;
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
  | {
      ok: true;
      loginStatus: "requires_legacy_secret_key";
    }
  | { ok: true; vaults: PopupVaultSummary[] }
  | { ok: true; items: PopupItemSummary[] }
  | { ok: true; detail: PopupItemDetail }
  | { ok: true; matches: OriginMatchSummary[]; origin: string }
  | { ok: true; results: PaletteSearchSummary[] }
  | {
      ok: true;
      field: CopyableField | PopupExtraCopyField;
      value: string;
      clearAfterMs: number;
    }
  | { ok: true; filled: boolean }
  | { ok: true; generated: GeneratedSecretResult }
  | { ok: true; started: boolean }
  | ErrorResponse;

// ---------------------------------------------------------------------------
// Background -> Content Script events
// ---------------------------------------------------------------------------

export type BackgroundPushEvent =
  | { type: "OPEN_COMMAND_PALETTE" }
  | { type: "VAULT_LOCKED" }
  | { type: "FILL_FROM_POPUP"; origin: string; credential: FillCredential }
  | { type: "OPEN_QR_PICKER" }
  | { type: "QR_LOGIN_RESULT"; ok: boolean; email?: string; error?: string };
