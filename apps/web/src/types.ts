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

export interface LoginFinishResponse {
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

export interface RefreshResponse {
  access_token: string;
  refresh_token: string;
  access_token_expires_at: string;
  refresh_token_expires_at: string;
}

// ---------------------------------------------------------------------------
// Encrypted envelopes + sync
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

export interface LoginUrlEntry {
  uri: string;
  match_mode: string;
  [key: string]: unknown;
}

export interface LoginItemKind {
  type: "login";
  username?: string | null;
  email?: string | null;
  password?: string | null;
  urls?: LoginUrlEntry[];
  [key: string]: unknown;
}

export interface ItemData {
  schema_version: number;
  id: string;
  vault_id: string;
  title: string;
  favorite?: boolean;
  tags?: string[];
  notes?: string | null;
  kind: { type: string; [key: string]: unknown };
  created_at: string;
  updated_at: string;
  [key: string]: unknown;
}

export interface EmergencyKit {
  server_url: string;
  email: string;
  secret_key: string;
  setup_uri: string;
}
