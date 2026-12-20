/**
 * Wire DTOs mirroring crates/core-sync (SPEC/SYNC_PROTOCOL.md v1) and the
 * decrypted vault/item JSON shapes from crates/core-vault. These are plain
 * data types only — no crypto or sync logic lives on the TS side.
 */

// ---------------------------------------------------------------------------
// Auth DTOs
// ---------------------------------------------------------------------------

export interface Argon2ParamsDto {
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export interface RegisterPrepareResponse {
  registration_id: string;
  account_id: string;
  account_salt_b64: string;
  argon2: Argon2ParamsDto;
}

export interface RegisterStartResponse {
  registration_response_b64: string;
}

export interface RegisterFinishResponse {
  account_id: string;
  vault_id: string;
}

export interface LoginPrepareResponse {
  account_salt_b64: string;
  argon2: Argon2ParamsDto;
}

export interface LoginStartResponse {
  login_id: string;
  credential_response_b64: string;
}

export interface AuthenticatedLoginResponse {
  account_id: string;
  access_token: string;
  refresh_token: string;
  access_token_expires_at: string;
  refresh_token_expires_at: string;
  wrapped_account_key_b64: string;
  account_key_version: number;
  wrapped_identity_priv_b64: string;
  identity_x25519_pub_b64: string;
  identity_ed25519_pub_b64: string;
}

export type LoginFinishResponse =
  | ({ status: "authenticated" } & AuthenticatedLoginResponse)
  | {
      status: "requires_2fa";
      challenge_id: string;
      methods: string[];
    };

export interface RefreshResponse {
  access_token: string;
  refresh_token: string;
  access_token_expires_at: string;
  refresh_token_expires_at: string;
}

// ---------------------------------------------------------------------------
// Account 2FA, Password Change, Sessions
// ---------------------------------------------------------------------------

export interface TwoFactorStatusResponse {
  totp_enabled: boolean;
  recovery_codes_remaining: number;
}

export interface TotpSetupResponse {
  setup_id: string;
  secret_base32: string;
  otpauth_uri: string;
}

export interface TotpConfirmResponse {
  recovery_codes: string[];
}

export interface PasswordChangePrepareResponse {
  password_change_id: string;
  account_id: string;
  current_account_salt_b64: string;
  current_argon2: Argon2ParamsDto;
  new_account_salt_b64: string;
  new_argon2: Argon2ParamsDto;
}

export interface PasswordChangeStartResponse {
  current_credential_response_b64: string;
  new_registration_response_b64: string;
}

export interface PasswordChangeFinishRequest {
  password_change_id: string;
  current_credential_finalization_b64: string;
  new_registration_upload_b64: string;
  wrapped_account_key_b64: string;
  wrapped_identity_priv_b64: string;
  account_key_version: number;
}

export interface PasswordChangeFinishResponse {
  account_key_version: number;
  revoked_sessions: number;
}

export interface SessionInfo {
  id: string;
  device_name: string;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface SessionsListResponse {
  sessions: SessionInfo[];
}

export interface RevokeSessionsResponse {
  revoked_sessions: number;
}

// ---------------------------------------------------------------------------
// Encrypted envelopes + sync + trash + revisions
// ---------------------------------------------------------------------------

export interface EncryptedVaultEnvelope {
  id: string;
  key_version: number;
  wrapped_vault_key_b64: string;
  ciphertext_b64: string;
  revision: number;
  sync_seq: number;
  updated_at: string;
  deleted_at: string | null;
}

export interface EncryptedItemEnvelope {
  id: string;
  vault_id: string;
  key_version: number;
  wrapped_item_key_b64: string;
  ciphertext_b64: string;
  revision: number;
  sync_seq: number;
  updated_at: string;
  deleted_at: string | null;
}

export interface SyncPullResponse {
  server_sync_seq: number;
  has_more: boolean;
  vaults: EncryptedVaultEnvelope[];
  items: EncryptedItemEnvelope[];
}

export interface TrashListResponse {
  items: EncryptedItemEnvelope[];
}

export interface ItemRevisionEnvelope {
  id: string;
  item_id: string;
  vault_id: string;
  revision: number;
  key_version: number;
  wrapped_item_key_b64: string;
  ciphertext_b64: string;
  archived_at: string;
}

export interface ItemRevisionsResponse {
  revisions: ItemRevisionEnvelope[];
}

export interface ApiErrorBody {
  code: string;
  message: string;
  /** Present on 409 revision_conflict for items. */
  current_item?: EncryptedItemEnvelope;
  /** Present on 409 revision_conflict for vaults. */
  current_vault?: EncryptedVaultEnvelope;
}

// ---------------------------------------------------------------------------
// Decrypted payloads (produced/consumed by the WASM module only)
// ---------------------------------------------------------------------------

export interface VaultMetadata {
  schema_version: number;
  id: string;
  name: string;
  icon?: string | null;
  color?: string | null;
  created_at: string;
  updated_at: string;
  [key: string]: unknown;
}

export type UrlMatchMode =
  | "base_domain"
  | "host"
  | "starts_with"
  | "exact"
  | "regex"
  | "never";

export interface LoginUrlEntry {
  uri: string;
  match_mode: UrlMatchMode;
}

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  secret: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
}

export interface TotpCodeResult {
  code: string;
  remaining_seconds: number;
  period: number;
}

export interface ParsedOtpAuth {
  config: TotpConfig;
  issuer: string | null;
  account_name: string | null;
  label: string;
}

export interface PasskeyCredential {
  credential_id: string;
  rp_id: string;
  rp_name?: string | null;
  user_handle: string;
  user_name?: string | null;
  algorithm: "ES256" | "EdDSA";
  private_key_pkcs8: string;
  sign_count: number;
  created_at: string;
}

export type CustomFieldKind = "text" | "hidden" | "url" | "totp";

export interface CustomField {
  id: string;
  label: string;
  value: string;
  kind: CustomFieldKind;
}

export interface LoginItemKind {
  type: "login";
  username?: string | null;
  email?: string | null;
  password?: string | null;
  urls: LoginUrlEntry[];
  totp?: TotpConfig | null;
  passkeys: PasskeyCredential[];
}

export interface SecureNoteItemKind {
  type: "secure_note";
  body_markdown: string;
}

export interface CardItemKind {
  type: "card";
  cardholder_name?: string | null;
  number?: string | null;
  exp_month?: number | null;
  exp_year?: number | null;
  cvv?: string | null;
  brand?: string | null;
  pin?: string | null;
}

export interface IdentityItemKind {
  type: "identity";
  full_name?: string | null;
  email?: string | null;
  phone?: string | null;
  company?: string | null;
  birth_date?: string | null;
  address_line1?: string | null;
  address_line2?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  country?: string | null;
  passport_number?: string | null;
  license_number?: string | null;
}

export interface SshKeyItemKind {
  type: "ssh_key";
  private_key_pem: string;
  public_key: string;
  fingerprint?: string | null;
  passphrase?: string | null;
}

export interface ApiCredentialItemKind {
  type: "api_credential";
  service?: string | null;
  key: string;
  secret?: string | null;
  endpoint?: string | null;
}

export type ItemKind =
  | LoginItemKind
  | SecureNoteItemKind
  | CardItemKind
  | IdentityItemKind
  | SshKeyItemKind
  | ApiCredentialItemKind;

export type ItemKindType = ItemKind["type"];

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export interface AttachmentRef {
  id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256_b64: string;
}

export interface ItemData {
  schema_version: number;
  id: string;
  vault_id: string;
  title: string;
  favorite: boolean;
  tags: string[];
  notes?: string | null;
  custom_fields: CustomField[];
  kind: ItemKind;
  password_history: PasswordHistoryEntry[];
  attachments: AttachmentRef[];
  created_at: string;
  updated_at: string;
}

export interface EmergencyKit {
  server_url: string;
  email: string;
  secret_key: string;
  setup_uri: string;
}

// ---------------------------------------------------------------------------
// Generator, entropy, search, import/export
// ---------------------------------------------------------------------------

export type StrengthTier = "weak" | "fair" | "strong" | "very_strong";

export interface EntropyReport {
  bits: number;
  tier: StrengthTier;
  has_lowercase: boolean;
  has_uppercase: boolean;
  has_digits: boolean;
  has_symbols: boolean;
  length: number;
}

export interface GeneratedSecretResult {
  secret: string;
  entropy: EntropyReport;
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
  custom_symbols?: string | null;
}

export interface PassphraseOptions {
  word_count: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}

export interface SearchHit {
  item_id: string;
  score: number;
  matched_fields: unknown[];
}

export type ImportFormatId =
  | "passwowld_encrypted"
  | "passwowld_json"
  | "browser_csv"
  | "onepassword_1pux"
  | "bitwarden_json"
  | "proton_pass_json";

export type ExportFormatId =
  | "passwowld_encrypted"
  | "passwowld_json"
  | "browser_csv";

export interface ImportResult {
  vaults: VaultMetadata[];
  items: ItemData[];
  warnings: string[];
  skipped: number;
}

// ---------------------------------------------------------------------------
// Quick PIN wrapped envelope (stored in IndexedDB — never plaintext keys)
// ---------------------------------------------------------------------------

export interface QuickPinEnvelope {
  version: number;
  account_id: string;
  account_key_version: number;
  argon2: Argon2ParamsDto;
  salt_b64: string;
  wrapped_account_key_b64: string;
  wrapped_identity_priv_b64: string;
}

// ---------------------------------------------------------------------------
// App-level view models
// ---------------------------------------------------------------------------

export interface VaultEntry {
  envelope: EncryptedVaultEnvelope;
  metadata: VaultMetadata | null;
  decryptError: string | null;
}

export interface ItemEntry {
  envelope: EncryptedItemEnvelope;
  data: ItemData | null;
  decryptError: string | null;
}
