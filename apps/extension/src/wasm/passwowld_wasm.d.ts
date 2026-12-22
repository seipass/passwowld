/**
 * Hand-written TypeScript declarations for the Rust `bindings-wasm` crate.
 *
 * Mirrors `apps/web/src/wasm/passwowld_wasm.d.ts`.
 * SECURITY: Only the Background Service Worker (`src/background/`) may import
 * from `@passwowld/wasm` or `src/wasm/index.ts`. Content scripts and popup UI
 * communicate exclusively through the typed runtime message protocol.
 */

export default function init(): Promise<unknown>;

export function vault_schema_version(): number;
export function sync_protocol_version(): number;

export function generate_secret_key(): string;
export function validate_secret_key(input: string): boolean;

export function emergency_kit_json(
  server_url: string,
  email: string,
  secret_key: string,
): string;

export function generate_totp(config_json: string, unix_seconds: number): string;
export function parse_otpauth_uri(input: string): string;
export function parse_totp_input(input: string): string;

export function generate_password(options_json: string): string;
export function generate_passphrase(options_json: string): string;
export function estimate_entropy(password: string): string;

export function match_items_for_uri(items_json: string, target_uri: string): string;

export function search_items(
  items_json: string,
  query: string,
  include_secrets: boolean,
): string;

export function import_vault_data(
  format: string,
  bytes: Uint8Array,
  password?: string | null,
): string;

export function export_vault_data(
  format: string,
  vaults_json: string,
  items_json: string,
  password?: string | null,
): Uint8Array;

export function create_passkey(request_json: string): string;

export function sign_passkey_assertion(
  passkey_json: string,
  request_json: string,
): string;

export function verify_passkey_assertion(
  public_key_or_attestation_b64url: string,
  rp_id: string,
  challenge_b64url: string,
  origin: string,
  assertion_json: string,
): void;

export class PasswowldClient {
  constructor();

  begin_registration(
    email: string,
    master_password: string,
    secret_key: string,
    account_id: string,
    account_salt_b64: string,
    argon2_json: string,
  ): string;

  finish_registration(
    registration_response_b64: string,
    initial_vault_name: string,
    now_rfc3339: string,
  ): string;

  begin_login(
    email: string,
    master_password: string,
    secret_key: string,
    account_salt_b64: string,
    argon2_json: string,
  ): string;

  finish_login(credential_response_b64: string): string;

  unlock_with_bundle(
    account_id: string,
    wrapped_account_key_b64: string,
    account_key_version: number,
    wrapped_identity_priv_b64: string,
  ): void;

  password_change_start(
    email: string,
    current_password: string,
    new_password: string,
    secret_key: string,
    prepare_json: string,
  ): string;

  password_change_finish(
    start_response_json: string,
    new_account_key_version: number,
  ): string;

  confirm_password_change(new_account_key_version: number): void;

  create_quick_pin_envelope(pin: string): string;
  unlock_with_quick_pin(pin: string, envelope_json: string): void;

  begin_login_v2(
    email: string,
    master_password: string,
    account_salt_b64: string,
    argon2_json: string,
  ): string;
  export_session_envelope(session_key_b64: string): string;
  restore_session_envelope(session_key_b64: string, envelope_json: string): void;
  lock(): void;
  is_unlocked(): boolean;
  account_key_version(): number;

  create_vault(name: string, now_rfc3339: string): string;

  encrypt_vault_metadata(
    metadata_json: string,
    wrapped_vault_key_b64: string,
    key_version: number,
    revision: number,
  ): string;

  decrypt_vault(envelope_json: string): string;

  create_login_item(
    vault_id: string,
    wrapped_vault_key_b64: string,
    title: string,
    username: string,
    password: string,
    url: string,
    notes: string,
    now_rfc3339: string,
  ): string;

  create_item(
    item_json: string,
    wrapped_vault_key_b64: string,
    now_rfc3339: string,
  ): string;

  update_login_item(
    item_json: string,
    wrapped_vault_key_b64: string,
    expected_revision: number,
    now_rfc3339: string,
  ): string;

  decrypt_item(envelope_json: string, wrapped_vault_key_b64: string): string;

  decrypt_item_revision(
    vault_id: string,
    revision_envelope_json: string,
    wrapped_vault_key_b64?: string | null,
  ): string;
}
