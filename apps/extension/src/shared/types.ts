/**
 * Wire DTOs mirroring crates/core-sync (SPEC/SYNC_PROTOCOL.md v1) and decrypted
 * vault/item payloads from crates/core-vault (SPEC/DATA_SCHEMA.md v1).
 *
 * Plain TypeScript types only — zero crypto or sync logic.
 */

export interface Argon2ParamsDto {
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export interface LoginPrepareResponse {
  account_salt_b64: string;
  argon2: Argon2ParamsDto;
  kdf_version?: number;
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

export interface ApiErrorBody {
  code: string;
  message: string;
  current_item?: EncryptedItemEnvelope;
  current_vault?: EncryptedVaultEnvelope;
}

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

export type PasskeyAlgorithm = "ES256" | "EdDSA";

export interface PasskeyCredential {
  credential_id: string;
  rp_id: string;
  rp_name?: string | null;
  user_handle: string;
  user_name?: string | null;
  algorithm: PasskeyAlgorithm;
  private_key_pkcs8: string;
  sign_count: number;
  created_at: string;
}

export interface PasskeyCreateRequest {
  rp_id: string;
  rp_name?: string | null;
  user_handle_b64url: string;
  user_name?: string | null;
  challenge_b64url: string;
  origin: string;
  algorithm: PasskeyAlgorithm;
  user_verified: boolean;
}

export interface PasskeyCreateResult {
  passkey: PasskeyCredential;
  credential_id_b64url: string;
  client_data_json_b64url: string;
  attestation_object_b64url: string;
  authenticator_data_b64url: string;
  public_key_spki_b64url: string;
  cose_algorithm: number;
}

export interface PasskeyAssertionRequest {
  rp_id: string;
  challenge_b64url: string;
  origin: string;
  user_verified: boolean;
}

export interface PasskeyAssertionResult {
  credential_id_b64url: string;
  client_data_json_b64url: string;
  authenticator_data_b64url: string;
  signature_b64url: string;
  user_handle_b64url: string;
  new_sign_count: number;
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

export type ItemKind =
  | LoginItemKind
  | { type: "secure_note"; body_markdown: string }
  | {
      type: "card";
      cardholder_name?: string | null;
      number?: string | null;
      exp_month?: number | null;
      exp_year?: number | null;
      cvv?: string | null;
      brand?: string | null;
      pin?: string | null;
    }
  | {
      type: "identity";
      full_name?: string | null;
      email?: string | null;
      [key: string]: unknown;
    }
  | {
      type: "ssh_key";
      private_key_pem: string;
      public_key: string;
      fingerprint?: string | null;
      passphrase?: string | null;
    }
  | {
      type: "api_credential";
      service?: string | null;
      key: string;
      secret?: string | null;
      endpoint?: string | null;
    };

export interface ItemData {
  schema_version: number;
  id: string;
  vault_id: string;
  title: string;
  favorite: boolean;
  tags: string[];
  notes?: string | null;
  custom_fields: Array<{
    id: string;
    label: string;
    value: string;
    kind: "text" | "hidden" | "url" | "totp";
  }>;
  kind: ItemKind;
  password_history: Array<{ password: string; changed_at: string }>;
  attachments: Array<{
    id: string;
    filename: string;
    content_type: string;
    size_bytes: number;
    sha256_b64: string;
  }>;
  created_at: string;
  updated_at: string;
}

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

export interface QuickPinEnvelope {
  version: number;
  account_id: string;
  account_key_version: number;
  argon2: Argon2ParamsDto;
  salt_b64: string;
  wrapped_account_key_b64: string;
  wrapped_identity_priv_b64: string;
}

export interface SyncStatus {
  unlocked: boolean;
  loggedIn: boolean;
  hasQuickPin: boolean;
  serverUrl: string | null;
  accountEmail: string | null;
  accountId: string | null;
  lastSyncSeq: number;
  lastSyncedAt: string | null;
  itemCount: number;
  syncing: boolean;
  lastError: string | null;
}
