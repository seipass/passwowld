//! WebAssembly bindings for Web Vault and Browser Extension (Background/Offscreen only).
//!
//! Boundary design (Phase 1A/1B): a stateful [`PasswowldClient`] holds all key
//! material inside WASM memory; TypeScript only passes JSON strings / base64
//! envelopes and never sees MasterKey / AccountKey / identity private keys.
//! No cryptographic, TOTP, generator, URL-matching, fuzzy-search, or
//! import/export parsing logic lives on the TypeScript side (`AGENTS.md` §1).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
};
use passwowld_core_crypto::{
    AccountKey, Argon2Params, AttachmentAad, ClientLoginState, ClientRegistrationState,
    IdentityKeypair, ItemAad, ItemKey, MasterKey, OpaquePasswordKey, RECOVERY_ACCOUNT_KEY_PURPOSE,
    SESSION_SNAPSHOT_PURPOSE, SecretKey, SymmetricKey, VaultAad, VaultKey, WrapAad,
    build_emergency_kit, client_login_start, client_register_start, compute_recovery_key_verifier,
    decrypt_attachment as crypto_decrypt_attachment, derive_recovery_wrapping_key,
    derive_root_secrets, derive_root_secrets_v2, encrypt_attachment as crypto_encrypt_attachment,
    open_shared_vault_key, seal_vault_key_for_recipient as crypto_seal_vault_key_for_recipient,
    sha256_digest, unwrap_identity_keypair, unwrap_key, wrap_identity_keypair, wrap_key,
};
use passwowld_core_sync::{
    AttachmentUploadRequest, EncryptedItemEnvelope, EncryptedVaultEnvelope, ItemRevisionEnvelope,
    PROTOCOL_VERSION_V1, RotateVaultKeyMemberWrap, RotateVaultKeyRequest,
};
use passwowld_core_vault::{
    ImportFormat, Item, ItemKind, KdbxExportParams, LoginData, PasskeyAssertionRequest,
    PasskeyAssertionResult, PasskeyCreateRequest, PasskeyCredential, PassphraseOptions,
    PasswordOptions, PwldBackupParams, SCHEMA_VERSION_V1, SearchOptions, TotpConfig, UrlEntry,
    UrlMatchMode, VaultMetadata, analyze_vault_health as vault_analyze_vault_health,
    create_passkey as vault_create_passkey, decrypt_item as vault_decrypt_item,
    decrypt_vault_metadata, encrypt_item, encrypt_vault_metadata,
    estimate_entropy as vault_estimate_entropy, export_browser_csv, export_kdbx_with_params,
    export_passwowld_json, export_pwld, generate_passphrase as vault_generate_passphrase,
    generate_password as vault_generate_password, generate_totp as vault_generate_totp,
    hibp_sha1_prefix_suffix as vault_hibp_sha1_prefix_suffix, import_bytes,
    match_items_for_uri as vault_match_items_for_uri,
    parse_hibp_range_response as vault_parse_hibp_range_response,
    parse_otpauth_uri as vault_parse_otpauth_uri, parse_totp_input as vault_parse_totp_input,
    search_items as vault_search_items, sign_assertion as vault_sign_assertion,
    verify_assertion as vault_verify_assertion,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

const QUICK_PIN_ENVELOPE_VERSION: u32 = 1;
const QUICK_PIN_PURPOSE: &str = "quick_pin_account_key";
const QUICK_PIN_SALT_LEN: usize = 16;
const QUICK_PIN_MIN_LEN: usize = 4;
const QUICK_PIN_MAX_LEN: usize = 32;
const QUICK_PIN_DEFAULT_MEMORY_KIB: u32 = 19_456;
const QUICK_PIN_DEFAULT_ITERATIONS: u32 = 2;
const QUICK_PIN_DEFAULT_PARALLELISM: u32 = 1;
const QUICK_PIN_MIN_MEMORY_KIB: u32 = 1_024;
const QUICK_PIN_MAX_MEMORY_KIB: u32 = 262_144;
const QUICK_PIN_MAX_ITERATIONS: u32 = 20;
const QUICK_PIN_MAX_PARALLELISM: u32 = 8;

/// Returns the supported vault payload schema version.
#[wasm_bindgen]
#[must_use]
pub fn vault_schema_version() -> u32 {
    SCHEMA_VERSION_V1
}

/// Returns the supported sync protocol version.
#[wasm_bindgen]
#[must_use]
pub fn sync_protocol_version() -> u32 {
    PROTOCOL_VERSION_V1
}

/// Generates a new 1Password-style formatted 128-bit Secret Key (`PW1-...`).
#[wasm_bindgen]
#[must_use]
pub fn generate_secret_key() -> String {
    SecretKey::generate().to_formatted_string()
}

/// Validates a formatted Secret Key string and returns `true` if checksum and format are valid.
#[wasm_bindgen]
#[must_use]
pub fn validate_secret_key(input: &str) -> bool {
    SecretKey::parse(input).is_ok()
}

/// Computes the 32-byte Base64 recovery key verifier bound to `account_salt_b64`.
#[wasm_bindgen]
pub fn compute_recovery_verifier(
    recovery_key: &str,
    account_salt_b64: &str,
) -> Result<String, JsError> {
    let parsed = SecretKey::parse(recovery_key)
        .map_err(|e| JsError::new(&format!("invalid_secret_key: {e}")))?;
    let salt = parse_salt(account_salt_b64).map_err(|e| JsError::new(&e))?;
    let verifier = compute_recovery_key_verifier(&parsed, &salt);
    Ok(B64.encode(verifier))
}

/// Builds the Emergency Kit payload JSON (`server_url`, `email`, `secret_key`,
/// `setup_uri`). The Master Password is never an input and never included.
#[wasm_bindgen]
pub fn emergency_kit_json(
    server_url: &str,
    email: &str,
    secret_key: &str,
) -> Result<String, JsError> {
    let parsed = SecretKey::parse(secret_key)
        .map_err(|_| JsError::new("invalid_secret_key: Secret Key format/checksum is invalid"))?;
    let kit = build_emergency_kit(server_url, email, &parsed)
        .map_err(|e| JsError::new(&format!("invalid_emergency_kit_input: {e}")))?;
    let json = serde_json::json!({
        "server_url": kit.server_url,
        "email": kit.email,
        "secret_key": kit.secret_key,
        "setup_uri": kit.setup_uri,
    });
    Ok(json.to_string())
}

// ---------------------------------------------------------------------------
// Module-level Phase 1B engines (delegated directly to core-vault)
// ---------------------------------------------------------------------------

fn generate_totp_impl(config_json: &str, unix_seconds: f64) -> CoreResult<String> {
    if !unix_seconds.is_finite() || unix_seconds < 0.0 || unix_seconds > u64::MAX as f64 {
        return Err(
            "invalid_request: unix_seconds must be a finite non-negative number".to_owned(),
        );
    }
    let config: TotpConfig =
        serde_json::from_str(config_json).map_err(|e| err("invalid_request", e))?;
    let totp =
        vault_generate_totp(&config, unix_seconds as u64).map_err(|e| err("invalid_totp", e))?;
    let json = serde_json::json!({
        "code": totp.code,
        "remaining_seconds": totp.remaining_seconds,
        "period": totp.period,
    });
    Ok(json.to_string())
}

/// Generates an RFC 6238 TOTP code. Returns JSON `{ code, remaining_seconds, period }`.
#[wasm_bindgen]
pub fn generate_totp(config_json: &str, unix_seconds: f64) -> Result<String, JsError> {
    generate_totp_impl(config_json, unix_seconds).map_err(|e| JsError::new(&e))
}

fn parse_otpauth_uri_impl(input: &str) -> CoreResult<String> {
    let parsed = vault_parse_otpauth_uri(input).map_err(|e| err("invalid_otpauth", e))?;
    let json = serde_json::json!({
        "config": parsed.config,
        "issuer": parsed.issuer,
        "account_name": parsed.account_name,
        "label": parsed.label,
    });
    Ok(json.to_string())
}

/// Parses an `otpauth://totp/...` URI. Returns JSON `{ config, issuer, account_name, label }`.
#[wasm_bindgen]
pub fn parse_otpauth_uri(input: &str) -> Result<String, JsError> {
    parse_otpauth_uri_impl(input).map_err(|e| JsError::new(&e))
}

fn parse_totp_input_impl(input: &str) -> CoreResult<String> {
    let config = vault_parse_totp_input(input).map_err(|e| err("invalid_totp", e))?;
    serde_json::to_string(&config).map_err(|e| err("internal_error", e))
}

/// Parses either an `otpauth://` URI or a raw Base32 secret. Returns JSON `TotpConfig`.
#[wasm_bindgen]
pub fn parse_totp_input(input: &str) -> Result<String, JsError> {
    parse_totp_input_impl(input).map_err(|e| JsError::new(&e))
}

#[derive(Debug, Deserialize)]
struct PasswordOptionsInput {
    #[serde(default = "default_pw_len")]
    length: usize,
    #[serde(default = "default_true")]
    uppercase: bool,
    #[serde(default = "default_true")]
    lowercase: bool,
    #[serde(default = "default_true")]
    digits: bool,
    #[serde(default = "default_true")]
    symbols: bool,
    #[serde(default)]
    exclude_ambiguous: bool,
    #[serde(default)]
    custom_symbols: Option<String>,
}

fn default_pw_len() -> usize {
    20
}

fn default_true() -> bool {
    true
}

fn default_word_count() -> usize {
    5
}

fn default_separator() -> String {
    "-".to_owned()
}

#[derive(Debug, Deserialize)]
struct PassphraseOptionsInput {
    #[serde(default = "default_word_count")]
    word_count: usize,
    #[serde(default = "default_separator")]
    separator: String,
    #[serde(default = "default_true")]
    capitalize: bool,
    #[serde(default)]
    include_number: bool,
}

fn generate_password_impl(options_json: &str) -> CoreResult<String> {
    let input: PasswordOptionsInput =
        serde_json::from_str(options_json).map_err(|e| err("invalid_request", e))?;
    let opts = PasswordOptions {
        length: input.length,
        uppercase: input.uppercase,
        lowercase: input.lowercase,
        digits: input.digits,
        symbols: input.symbols,
        exclude_ambiguous: input.exclude_ambiguous,
        custom_symbols: input.custom_symbols,
    };
    let generated = vault_generate_password(&opts).map_err(|e| err("generator_failed", e))?;
    let json = serde_json::json!({
        "secret": generated.value,
        "entropy": generated.entropy,
    });
    Ok(json.to_string())
}

/// Generates a CSPRNG password. Returns JSON `{ secret, entropy }`.
#[wasm_bindgen]
pub fn generate_password(options_json: &str) -> Result<String, JsError> {
    generate_password_impl(options_json).map_err(|e| JsError::new(&e))
}

fn generate_passphrase_impl(options_json: &str) -> CoreResult<String> {
    let input: PassphraseOptionsInput =
        serde_json::from_str(options_json).map_err(|e| err("invalid_request", e))?;
    let opts = PassphraseOptions {
        word_count: input.word_count,
        separator: input.separator,
        capitalize: input.capitalize,
        include_number: input.include_number,
    };
    let generated = vault_generate_passphrase(&opts).map_err(|e| err("generator_failed", e))?;
    let json = serde_json::json!({
        "secret": generated.value,
        "entropy": generated.entropy,
    });
    Ok(json.to_string())
}

/// Generates a diceware passphrase. Returns JSON `{ secret, entropy }`.
#[wasm_bindgen]
pub fn generate_passphrase(options_json: &str) -> Result<String, JsError> {
    generate_passphrase_impl(options_json).map_err(|e| JsError::new(&e))
}

fn estimate_entropy_impl(password: &str) -> CoreResult<String> {
    let report = vault_estimate_entropy(password);
    serde_json::to_string(&report).map_err(|e| err("internal_error", e))
}

/// Estimates password/passphrase entropy. Returns JSON `EntropyReport`.
#[wasm_bindgen]
pub fn estimate_entropy(password: &str) -> Result<String, JsError> {
    estimate_entropy_impl(password).map_err(|e| JsError::new(&e))
}

fn match_items_for_uri_impl(items_json: &str, target_uri: &str) -> CoreResult<String> {
    let items: Vec<Item> =
        serde_json::from_str(items_json).map_err(|e| err("invalid_request", e))?;
    let matched = vault_match_items_for_uri(&items, target_uri);
    serde_json::to_string(&matched).map_err(|e| err("internal_error", e))
}

/// Matches decrypted login items against `target_uri` using the embedded PSL matcher.
#[wasm_bindgen]
pub fn match_items_for_uri(items_json: &str, target_uri: &str) -> Result<String, JsError> {
    match_items_for_uri_impl(items_json, target_uri).map_err(|e| JsError::new(&e))
}

fn search_items_impl(items_json: &str, query: &str, include_secrets: bool) -> CoreResult<String> {
    let items: Vec<Item> =
        serde_json::from_str(items_json).map_err(|e| err("invalid_request", e))?;
    let hits = vault_search_items(
        &items,
        query,
        &SearchOptions {
            include_secrets,
            ..Default::default()
        },
    );
    serde_json::to_string(&hits).map_err(|e| err("internal_error", e))
}

/// Runs ranked fuzzy search over decrypted items. Secrets are excluded unless `include_secrets` is true.
#[wasm_bindgen]
pub fn search_items(
    items_json: &str,
    query: &str,
    include_secrets: bool,
) -> Result<String, JsError> {
    search_items_impl(items_json, query, include_secrets).map_err(|e| JsError::new(&e))
}

fn parse_import_format(format: &str) -> CoreResult<ImportFormat> {
    match format.trim() {
        "passwowld_encrypted" => Ok(ImportFormat::PasswowldEncrypted),
        "passwowld_json" => Ok(ImportFormat::PasswowldJson),
        "browser_csv" => Ok(ImportFormat::BrowserCsv),
        "onepassword_1pux" => Ok(ImportFormat::OnePassword1pux),
        "bitwarden_json" => Ok(ImportFormat::BitwardenJson),
        "proton_pass" | "proton_pass_json" => Ok(ImportFormat::ProtonPassJson),
        "keepass_kdbx" | "kdbx" => Ok(ImportFormat::KeePassKdbx),
        other => Err(err(
            "unsupported_format",
            format!("unsupported import format '{other}'"),
        )),
    }
}

fn import_vault_data_impl(
    format: &str,
    bytes: &[u8],
    password: Option<&str>,
) -> CoreResult<String> {
    let parsed_format = parse_import_format(format)?;
    let result =
        import_bytes(parsed_format, bytes, password).map_err(|e| err("import_failed", e))?;
    serde_json::to_string(&result).map_err(|e| err("internal_error", e))
}

/// Imports vault data from `passwowld_encrypted`, `passwowld_json`, `browser_csv`,
/// `onepassword_1pux`, `bitwarden_json`, `proton_pass` / `proton_pass_json`,
/// or `keepass_kdbx` / `kdbx`. Returns JSON `ImportResult`.
#[wasm_bindgen]
pub fn import_vault_data(
    format: &str,
    bytes: &[u8],
    password: Option<String>,
) -> Result<String, JsError> {
    import_vault_data_impl(format, bytes, password.as_deref()).map_err(|e| JsError::new(&e))
}

fn export_vault_data_impl(
    format: &str,
    vaults_json: &str,
    items_json: &str,
    password: Option<&str>,
    pwld_params: PwldBackupParams,
    kdbx_params: KdbxExportParams,
) -> CoreResult<Vec<u8>> {
    let vaults: Vec<VaultMetadata> =
        serde_json::from_str(vaults_json).map_err(|e| err("invalid_request", e))?;
    let items: Vec<Item> =
        serde_json::from_str(items_json).map_err(|e| err("invalid_request", e))?;
    match format.trim() {
        "passwowld_encrypted" => {
            let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| {
                "invalid_request: password is required for passwowld_encrypted export".to_owned()
            })?;
            export_pwld(&vaults, &items, pw, pwld_params).map_err(|e| err("export_failed", e))
        }
        "keepass_kdbx" | "kdbx" => {
            let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| {
                "invalid_request: password is required for keepass_kdbx export".to_owned()
            })?;
            export_kdbx_with_params(&vaults, &items, pw, kdbx_params)
                .map_err(|e| err("export_failed", e))
        }
        "passwowld_json" => {
            export_passwowld_json(&vaults, &items).map_err(|e| err("export_failed", e))
        }
        "browser_csv" => export_browser_csv(&items).map_err(|e| err("export_failed", e)),
        other => Err(err(
            "unsupported_format",
            format!("unsupported export format '{other}'"),
        )),
    }
}

/// Exports vault data to `passwowld_encrypted` (`.pwld`), `keepass_kdbx` / `kdbx` (`.kdbx`),
/// `passwowld_json` (`.json`), or `browser_csv` (`.csv`). Returns raw bytes suitable for browser file download.
#[wasm_bindgen]
pub fn export_vault_data(
    format: &str,
    vaults_json: &str,
    items_json: &str,
    password: Option<String>,
) -> Result<Vec<u8>, JsError> {
    export_vault_data_impl(
        format,
        vaults_json,
        items_json,
        password.as_deref(),
        PwldBackupParams::default(),
        KdbxExportParams::default(),
    )
    .map_err(|e| JsError::new(&e))
}

// ---------------------------------------------------------------------------
// Module-level Phase 3 engines (Passkey & Watchtower)
// ---------------------------------------------------------------------------

fn create_passkey_impl(request_json: &str) -> CoreResult<String> {
    let req: PasskeyCreateRequest =
        serde_json::from_str(request_json).map_err(|e| err("invalid_request", e))?;
    let result = vault_create_passkey(&req).map_err(|e| err("passkey_failed", e))?;
    serde_json::to_string(&result).map_err(|e| err("internal_error", e))
}

/// Creates a WebAuthn / FIDO2 Passkey credential (`ES256` or `EdDSA`).
/// Returns JSON `PasskeyCreateResult`.
#[wasm_bindgen]
pub fn create_passkey(request_json: &str) -> Result<String, JsError> {
    create_passkey_impl(request_json).map_err(|e| JsError::new(&e))
}

fn sign_passkey_assertion_impl(passkey_json: &str, request_json: &str) -> CoreResult<String> {
    let mut passkey: PasskeyCredential =
        serde_json::from_str(passkey_json).map_err(|e| err("invalid_request", e))?;
    let req: PasskeyAssertionRequest =
        serde_json::from_str(request_json).map_err(|e| err("invalid_request", e))?;
    let assertion =
        vault_sign_assertion(&mut passkey, &req).map_err(|e| err("passkey_failed", e))?;
    let payload = serde_json::json!({
        "passkey": &passkey,
        "assertion": assertion,
    });
    passkey.private_key_pkcs8.zeroize();
    serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
}

/// Signs a WebAuthn assertion using an existing `PasskeyCredential` JSON.
/// Returns JSON `{ passkey, assertion }` with incremented `sign_count`.
#[wasm_bindgen]
pub fn sign_passkey_assertion(passkey_json: &str, request_json: &str) -> Result<String, JsError> {
    sign_passkey_assertion_impl(passkey_json, request_json).map_err(|e| JsError::new(&e))
}

fn verify_passkey_assertion_impl(
    public_key_or_attestation_b64url: &str,
    rp_id: &str,
    challenge_b64url: &str,
    origin: &str,
    assertion_json: &str,
) -> CoreResult<()> {
    let key_or_att = B64URL
        .decode(
            public_key_or_attestation_b64url
                .trim()
                .trim_end_matches('='),
        )
        .map_err(|e| err("invalid_request", e))?;
    let assertion: PasskeyAssertionResult =
        serde_json::from_str(assertion_json).map_err(|e| err("invalid_request", e))?;
    vault_verify_assertion(&key_or_att, rp_id, challenge_b64url, origin, &assertion)
        .map_err(|e| err("passkey_verification_failed", e))
}

/// Verifies a WebAuthn assertion against a raw COSE public key or full `attestationObject`
/// (base64url-encoded).
#[wasm_bindgen]
pub fn verify_passkey_assertion(
    public_key_or_attestation_b64url: &str,
    rp_id: &str,
    challenge_b64url: &str,
    origin: &str,
    assertion_json: &str,
) -> Result<(), JsError> {
    verify_passkey_assertion_impl(
        public_key_or_attestation_b64url,
        rp_id,
        challenge_b64url,
        origin,
        assertion_json,
    )
    .map_err(|e| JsError::new(&e))
}

fn hibp_sha1_prefix_suffix_impl(password: &str) -> CoreResult<String> {
    let (prefix, suffix) = vault_hibp_sha1_prefix_suffix(password);
    let payload = serde_json::json!({
        "prefix": prefix,
        "suffix": suffix,
    });
    serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
}

/// Computes the uppercase hex SHA-1 digest of `password` and splits it into
/// JSON `{ prefix, suffix }` for HIBP k-Anonymity range queries.
#[wasm_bindgen]
pub fn hibp_sha1_prefix_suffix(password: &str) -> Result<String, JsError> {
    hibp_sha1_prefix_suffix_impl(password).map_err(|e| JsError::new(&e))
}

/// Parses an HIBP `/range/{prefix}` response body (`SUFFIX:COUNT`) and returns
/// the breach count for `suffix` (`0` if absent).
#[wasm_bindgen]
#[must_use]
pub fn parse_hibp_range_response(suffix: &str, response_body: &str) -> u64 {
    vault_parse_hibp_range_response(suffix, response_body)
}

fn analyze_vault_health_impl(
    items_json: &str,
    now_rfc3339: &str,
    breached_counts_json: &str,
) -> CoreResult<String> {
    let items: Vec<Item> =
        serde_json::from_str(items_json).map_err(|e| err("invalid_request", e))?;
    let now = parse_now(now_rfc3339)?;
    let breached_counts: HashMap<Uuid, u64> = if breached_counts_json.trim().is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(breached_counts_json).map_err(|e| err("invalid_request", e))?
    };
    let report = vault_analyze_vault_health(&items, now, &breached_counts);
    serde_json::to_string(&report).map_err(|e| err("internal_error", e))
}

/// Analyzes vault items for breached, reused, weak passwords, missing 2FA, and
/// expired/expiring cards. Never includes plaintext passwords in the report.
#[wasm_bindgen]
pub fn analyze_vault_health(
    items_json: &str,
    now_rfc3339: &str,
    breached_counts_json: &str,
) -> Result<String, JsError> {
    analyze_vault_health_impl(items_json, now_rfc3339, breached_counts_json)
        .map_err(|e| JsError::new(&e))
}

// ---------------------------------------------------------------------------
// Internal JSON wire types for PasswowldClient
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Argon2Json {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Debug, Serialize)]
struct InitialVaultJson {
    id: Uuid,
    key_version: u32,
    wrapped_vault_key_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Serialize)]
struct RegisterFinishJson {
    registration_upload_b64: String,
    wrapped_account_key_b64: String,
    account_key_version: u32,
    identity_x25519_pub_b64: String,
    identity_ed25519_pub_b64: String,
    wrapped_identity_priv_b64: String,
    initial_vault: InitialVaultJson,
    kdf_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_account_key_recovery_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_key_verifier_b64: Option<String>,
}

#[derive(Debug, Serialize)]
struct VaultCreateJson {
    id: Uuid,
    key_version: u32,
    wrapped_vault_key_b64: String,
    ciphertext_b64: String,
    expected_revision: u64,
}

#[derive(Debug, Serialize)]
struct ItemUpsertJson {
    id: Uuid,
    key_version: u32,
    wrapped_item_key_b64: String,
    ciphertext_b64: String,
    expected_revision: u64,
}

#[derive(Debug, Deserialize)]
struct PasswordChangePrepareJson {
    account_id: Uuid,
    current_account_salt_b64: String,
    current_argon2: Argon2Json,
    new_account_salt_b64: String,
    new_argon2: Argon2Json,
    #[serde(default)]
    current_kdf_version: Option<u8>,
}

#[derive(Debug, Serialize)]
struct PasswordChangeStartJson {
    current_credential_request_b64: String,
    new_registration_request_b64: String,
}

#[derive(Debug, Deserialize)]
struct PasswordChangeStartResponseJson {
    current_credential_response_b64: String,
    new_registration_response_b64: String,
}

#[derive(Debug, Serialize)]
struct PasswordChangeFinishJson {
    current_credential_finalization_b64: String,
    new_registration_upload_b64: String,
    wrapped_account_key_b64: String,
    wrapped_identity_priv_b64: String,
    account_key_version: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuickPinEnvelopeJson {
    version: u32,
    account_id: Uuid,
    account_key_version: u32,
    argon2: Argon2Json,
    salt_b64: String,
    wrapped_account_key_b64: String,
    wrapped_identity_priv_b64: String,
}

const SESSION_ENVELOPE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct SessionEnvelopeJson {
    version: u32,
    account_id: Uuid,
    account_key_version: u32,
    wrapped_account_key_b64: String,
    wrapped_identity_priv_b64: String,
}

#[derive(Debug, Serialize)]
struct RecoveryKeyBundleJson {
    wrapped_account_key_recovery_b64: String,
    recovery_key_verifier_b64: String,
    account_key_version: u32,
}

#[derive(Debug, Serialize)]
struct RecoveryStartJson {
    recovery_key_verifier_b64: String,
    registration_request_b64: String,
}

#[derive(Debug, Serialize)]
struct RecoveryFinishJson {
    registration_upload_b64: String,
    wrapped_account_key_b64: String,
    wrapped_identity_priv_b64: String,
    wrapped_account_key_recovery_b64: String,
    recovery_key_verifier_b64: String,
    account_key_version: u32,
}

struct PendingRecoveryReset {
    account_id: Uuid,
    account_salt: [u8; 16],
    recovery_key: SecretKey,
    new_master_key: MasterKey,
    new_opaque_key: OpaquePasswordKey,
    registration_state: ClientRegistrationState,
}

struct PendingRegistration {
    state: ClientRegistrationState,
    account_id: Uuid,
    account_salt: [u8; 16],
    kdf_version: u8,
    recovery_key: Option<SecretKey>,
    account_key: AccountKey,
    identity: IdentityKeypair,
}

struct PendingPasswordChange {
    account_id: Uuid,
    current_opaque_key: OpaquePasswordKey,
    current_login_state: ClientLoginState,
    new_master_key: MasterKey,
    new_opaque_key: OpaquePasswordKey,
    new_registration_state: ClientRegistrationState,
}

#[derive(Debug, Deserialize)]
struct RotationRecipientInput {
    account_id: Uuid,
    #[serde(default)]
    identity_x25519_pub_b64: Option<String>,
}

struct PendingVaultRotation {
    vault_id: Uuid,
    new_key_version: u32,
    new_vault_key: VaultKey,
}

/// Plain-Rust client core (unit-testable natively); the wasm wrapper below is
/// a thin `JsError`-mapping shell over this type.
#[derive(Default)]
struct ClientCore {
    master_key: Option<MasterKey>,
    opaque_key: Option<OpaquePasswordKey>,
    account_key: Option<AccountKey>,
    account_key_version: Option<u32>,
    identity: Option<IdentityKeypair>,
    account_id: Option<Uuid>,
    vault_keys: RefCell<HashMap<(Uuid, u32), VaultKey>>,
    pending_registration: Option<PendingRegistration>,
    pending_login: Option<ClientLoginState>,
    pending_password_change: Option<PendingPasswordChange>,
    pending_recovery_reset: Option<PendingRecoveryReset>,
    pending_vault_rotation: RefCell<Option<PendingVaultRotation>>,
}

type CoreResult<T> = Result<T, String>;

fn err(code: &str, detail: impl std::fmt::Display) -> String {
    format!("{code}: {detail}")
}

fn to_argon2_params(dto: Argon2Json) -> Argon2Params {
    Argon2Params {
        memory_kib: dto.memory_kib,
        iterations: dto.iterations,
        parallelism: dto.parallelism,
    }
}

fn parse_argon2(json: &str) -> CoreResult<Argon2Params> {
    let parsed: Argon2Json = serde_json::from_str(json).map_err(|e| err("invalid_request", e))?;
    Ok(to_argon2_params(parsed))
}

fn parse_salt(b64: &str) -> CoreResult<[u8; 16]> {
    let bytes = B64.decode(b64).map_err(|e| err("invalid_request", e))?;
    bytes
        .try_into()
        .map_err(|_| "invalid_request: account_salt must be 16 bytes".to_owned())
}

fn decode_key32(b64: &str, label: &str) -> CoreResult<[u8; 32]> {
    let bytes = B64.decode(b64.trim()).map_err(|e| {
        err(
            "invalid_request",
            format!("invalid base64 for {label}: {e}"),
        )
    })?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid_request: {label} must be 32 bytes"))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

fn parse_now(rfc3339: &str) -> CoreResult<OffsetDateTime> {
    OffsetDateTime::parse(rfc3339, &Rfc3339).map_err(|e| err("invalid_request", e))
}

fn opt_string(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn validate_pin(pin: &str) -> CoreResult<()> {
    let len = pin.chars().count();
    if !(QUICK_PIN_MIN_LEN..=QUICK_PIN_MAX_LEN).contains(&len) {
        return Err(format!(
            "invalid_pin: PIN must be between {QUICK_PIN_MIN_LEN} and {QUICK_PIN_MAX_LEN} characters"
        ));
    }
    Ok(())
}

fn derive_quick_pin_key(
    pin: &str,
    salt: &[u8; QUICK_PIN_SALT_LEN],
    params: Argon2Json,
) -> CoreResult<SymmetricKey> {
    if params.memory_kib < QUICK_PIN_MIN_MEMORY_KIB
        || params.memory_kib > QUICK_PIN_MAX_MEMORY_KIB
        || params.iterations == 0
        || params.iterations > QUICK_PIN_MAX_ITERATIONS
        || params.parallelism == 0
        || params.parallelism > QUICK_PIN_MAX_PARALLELISM
    {
        return Err("invalid_request: Quick PIN Argon2 parameters out of safe bounds".to_owned());
    }
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| err("kdf_failed", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut normalized = Zeroizing::new(pin.nfkc().collect::<String>());
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    let res = argon2.hash_password_into(normalized.as_bytes(), salt, key_bytes.as_mut());
    normalized.zeroize();
    res.map_err(|e| err("kdf_failed", e))?;
    Ok(SymmetricKey::from_bytes(*key_bytes))
}

impl ClientCore {
    fn derive(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<()> {
        let parsed_secret = SecretKey::parse(secret_key)
            .map_err(|_| "invalid_secret_key: Secret Key format/checksum is invalid".to_owned())?;
        let salt = parse_salt(account_salt_b64)?;
        let params = parse_argon2(argon2_json)?;
        let derived = derive_root_secrets(email, master_password, &parsed_secret, &salt, params)
            .map_err(|e| err("kdf_failed", e))?;
        self.master_key = Some(derived.master_key.clone());
        self.opaque_key = Some(derived.opaque_password_key.clone());
        Ok(())
    }

    fn derive_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<()> {
        let salt = parse_salt(account_salt_b64)?;
        let params = parse_argon2(argon2_json)?;
        let derived = derive_root_secrets_v2(email, master_password, &salt, params)
            .map_err(|e| err("kdf_failed", e))?;
        self.master_key = Some(derived.master_key.clone());
        self.opaque_key = Some(derived.opaque_password_key.clone());
        Ok(())
    }

    fn begin_registration(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<String> {
        let account_id = Uuid::parse_str(account_id).map_err(|e| err("invalid_request", e))?;
        let account_salt = parse_salt(account_salt_b64)?;
        self.derive(
            email,
            master_password,
            secret_key,
            account_salt_b64,
            argon2_json,
        )?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: derive step missing".to_owned())?;
        let (state, request) =
            client_register_start(opaque_key).map_err(|e| err("opaque_failed", e))?;
        self.pending_registration = Some(PendingRegistration {
            state,
            account_id,
            account_salt,
            kdf_version: 1,
            recovery_key: None,
            account_key: AccountKey::generate(),
            identity: IdentityKeypair::generate(),
        });
        Ok(B64.encode(request))
    }

    fn begin_registration_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
        recovery_key_opt: &str,
    ) -> CoreResult<String> {
        let account_id = Uuid::parse_str(account_id).map_err(|e| err("invalid_request", e))?;
        let account_salt = parse_salt(account_salt_b64)?;
        let recovery_key = if recovery_key_opt.trim().is_empty() {
            None
        } else {
            Some(SecretKey::parse(recovery_key_opt).map_err(|e| err("invalid_secret_key", e))?)
        };
        self.derive_v2(email, master_password, account_salt_b64, argon2_json)?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: derive step missing".to_owned())?;
        let (state, request) =
            client_register_start(opaque_key).map_err(|e| err("opaque_failed", e))?;
        self.pending_registration = Some(PendingRegistration {
            state,
            account_id,
            account_salt,
            kdf_version: 2,
            recovery_key,
            account_key: AccountKey::generate(),
            identity: IdentityKeypair::generate(),
        });
        Ok(B64.encode(request))
    }

    fn finish_registration(
        &mut self,
        registration_response_b64: &str,
        initial_vault_name: &str,
        now_rfc3339: &str,
    ) -> CoreResult<String> {
        let now = parse_now(now_rfc3339)?;
        let pending = self
            .pending_registration
            .take()
            .ok_or_else(|| "invalid_state: no pending registration".to_owned())?;
        let master_key = self
            .master_key
            .as_ref()
            .ok_or_else(|| "locked: master key missing".to_owned())?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: opaque key missing".to_owned())?;
        let response = B64
            .decode(registration_response_b64)
            .map_err(|e| err("invalid_request", e))?;
        let upload = pending
            .state
            .finish(opaque_key, &response)
            .map_err(|e| err("opaque_failed", e))?;

        let account_key_version = 1u32;
        let wrapped_account_key = wrap_key(
            master_key.as_symmetric(),
            pending.account_key.as_symmetric(),
            &WrapAad {
                purpose: "account_key",
                entity_id: pending.account_id,
                key_version: account_key_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let wrapped_identity_priv = wrap_identity_keypair(
            &pending.account_key,
            &pending.identity,
            pending.account_id,
            account_key_version,
        )
        .map_err(|e| err("encryption_failed", e))?;

        let initial_vault = self.build_vault(&pending.account_key, initial_vault_name, now)?;

        let (wrapped_account_key_recovery_b64, recovery_key_verifier_b64) =
            if let Some(ref rk) = pending.recovery_key {
                let wrap_k =
                    derive_recovery_wrapping_key(rk, pending.account_id, &pending.account_salt)
                        .map_err(|e| err("kdf_failed", e))?;
                let wrapped_rec = wrap_key(
                    wrap_k.as_symmetric(),
                    pending.account_key.as_symmetric(),
                    &WrapAad {
                        purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                        entity_id: pending.account_id,
                        key_version: account_key_version,
                    },
                )
                .map_err(|e| err("encryption_failed", e))?;
                let verifier = compute_recovery_key_verifier(rk, &pending.account_salt);
                (Some(B64.encode(wrapped_rec)), Some(B64.encode(verifier)))
            } else {
                (None, None)
            };

        let payload = RegisterFinishJson {
            registration_upload_b64: B64.encode(upload),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            account_key_version,
            identity_x25519_pub_b64: B64.encode(pending.identity.x25519_public_key()),
            identity_ed25519_pub_b64: B64.encode(pending.identity.ed25519_public_key()),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
            initial_vault,
            kdf_version: pending.kdf_version,
            wrapped_account_key_recovery_b64,
            recovery_key_verifier_b64,
        };

        self.account_key = Some(pending.account_key);
        self.account_key_version = Some(account_key_version);
        self.identity = Some(pending.identity);
        self.account_id = Some(pending.account_id);
        self.master_key = None;
        self.opaque_key = None;

        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn build_vault(
        &self,
        account_key: &AccountKey,
        name: &str,
        now: OffsetDateTime,
    ) -> CoreResult<InitialVaultJson> {
        let vault_id = Uuid::now_v7();
        let vault_key = VaultKey::generate();
        let metadata = VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: vault_id,
            name: name.to_owned(),
            icon: None,
            color: None,
            created_at: now,
            updated_at: now,
        };
        let ciphertext = encrypt_vault_metadata(&metadata, &vault_key, 1, 1)
            .map_err(|e| err("encryption_failed", e))?;
        let wrapped_vault_key = wrap_key(
            account_key.as_symmetric(),
            vault_key.as_symmetric(),
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_id,
                key_version: 1,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        self.vault_keys
            .borrow_mut()
            .insert((vault_id, 1), vault_key);
        Ok(InitialVaultJson {
            id: vault_id,
            key_version: 1,
            wrapped_vault_key_b64: B64.encode(wrapped_vault_key),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    fn begin_login(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<String> {
        self.derive(
            email,
            master_password,
            secret_key,
            account_salt_b64,
            argon2_json,
        )?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: derive step missing".to_owned())?;
        let (state, request) =
            client_login_start(opaque_key).map_err(|e| err("opaque_failed", e))?;
        self.pending_login = Some(state);
        Ok(B64.encode(request))
    }

    fn begin_login_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<String> {
        self.derive_v2(email, master_password, account_salt_b64, argon2_json)?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: derive step missing".to_owned())?;
        let (state, request) =
            client_login_start(opaque_key).map_err(|e| err("opaque_failed", e))?;
        self.pending_login = Some(state);
        Ok(B64.encode(request))
    }

    fn finish_login(&mut self, credential_response_b64: &str) -> CoreResult<String> {
        let state = self
            .pending_login
            .take()
            .ok_or_else(|| "invalid_state: no pending login".to_owned())?;
        let opaque_key = self
            .opaque_key
            .as_ref()
            .ok_or_else(|| "locked: opaque key missing".to_owned())?;
        let response = B64
            .decode(credential_response_b64)
            .map_err(|e| err("invalid_request", e))?;
        let (finalization, _session_key) = state.finish(opaque_key, &response).map_err(|_| {
            "invalid_credentials: Master Password or Secret Key is incorrect".to_owned()
        })?;
        Ok(B64.encode(finalization))
    }

    fn unlock_with_bundle(
        &mut self,
        account_id: &str,
        wrapped_account_key_b64: &str,
        account_key_version: u32,
        wrapped_identity_priv_b64: &str,
    ) -> CoreResult<()> {
        let account_id = Uuid::parse_str(account_id).map_err(|e| err("invalid_request", e))?;
        let master_key = self
            .master_key
            .as_ref()
            .ok_or_else(|| "locked: master key missing".to_owned())?;
        let wrapped_ak = B64
            .decode(wrapped_account_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_ak = unwrap_key(
            master_key.as_symmetric(),
            &wrapped_ak,
            &WrapAad {
                purpose: "account_key",
                entity_id: account_id,
                key_version: account_key_version,
            },
        )
        .map_err(|_| "invalid_credentials: could not unwrap account key".to_owned())?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes())
            .map_err(|e| err("invalid_credentials", e))?;
        let wrapped_identity = B64
            .decode(wrapped_identity_priv_b64)
            .map_err(|e| err("invalid_request", e))?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            account_id,
            account_key_version,
        )
        .map_err(|_| "invalid_credentials: could not unwrap identity keypair".to_owned())?;
        self.account_key = Some(account_key);
        self.account_key_version = Some(account_key_version);
        self.identity = Some(identity);
        self.account_id = Some(account_id);
        self.vault_keys.borrow_mut().clear();
        *self.pending_vault_rotation.borrow_mut() = None;
        self.master_key = None;
        self.opaque_key = None;
        Ok(())
    }

    fn password_change_start(
        &mut self,
        email: &str,
        current_password: &str,
        new_password: &str,
        secret_key: &str,
        prepare_json: &str,
    ) -> CoreResult<String> {
        if self.account_key.is_none() {
            return Err("locked: vault must be unlocked to change master password".to_owned());
        }
        let prepare: PasswordChangePrepareJson =
            serde_json::from_str(prepare_json).map_err(|e| err("invalid_request", e))?;
        let parsed_secret = SecretKey::parse(secret_key)
            .map_err(|_| "invalid_secret_key: Secret Key format/checksum is invalid".to_owned())?;
        let current_salt = parse_salt(&prepare.current_account_salt_b64)?;
        let new_salt = parse_salt(&prepare.new_account_salt_b64)?;

        let current_derived = derive_root_secrets(
            email,
            current_password,
            &parsed_secret,
            &current_salt,
            to_argon2_params(prepare.current_argon2),
        )
        .map_err(|e| err("kdf_failed", e))?;
        let new_derived = derive_root_secrets(
            email,
            new_password,
            &parsed_secret,
            &new_salt,
            to_argon2_params(prepare.new_argon2),
        )
        .map_err(|e| err("kdf_failed", e))?;

        let (current_login_state, current_request) =
            client_login_start(&current_derived.opaque_password_key)
                .map_err(|e| err("opaque_failed", e))?;
        let (new_registration_state, new_request) =
            client_register_start(&new_derived.opaque_password_key)
                .map_err(|e| err("opaque_failed", e))?;

        self.pending_password_change = Some(PendingPasswordChange {
            account_id: prepare.account_id,
            current_opaque_key: current_derived.opaque_password_key.clone(),
            current_login_state,
            new_master_key: new_derived.master_key.clone(),
            new_opaque_key: new_derived.opaque_password_key.clone(),
            new_registration_state,
        });

        let payload = PasswordChangeStartJson {
            current_credential_request_b64: B64.encode(current_request),
            new_registration_request_b64: B64.encode(new_request),
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn password_change_finish(
        &mut self,
        start_response_json: &str,
        new_account_key_version: u32,
    ) -> CoreResult<String> {
        let pending = self
            .pending_password_change
            .take()
            .ok_or_else(|| "invalid_state: no pending password change".to_owned())?;
        let account_key = self
            .account_key
            .as_ref()
            .ok_or_else(|| "locked: vault is locked".to_owned())?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| "locked: identity keypair missing".to_owned())?;
        let start: PasswordChangeStartResponseJson =
            serde_json::from_str(start_response_json).map_err(|e| err("invalid_request", e))?;
        let current_response = B64
            .decode(&start.current_credential_response_b64)
            .map_err(|e| err("invalid_request", e))?;
        let new_response = B64
            .decode(&start.new_registration_response_b64)
            .map_err(|e| err("invalid_request", e))?;

        let (current_finalization, _session_key) = pending
            .current_login_state
            .finish(&pending.current_opaque_key, &current_response)
            .map_err(|_| {
                "invalid_credentials: current Master Password or Secret Key is incorrect".to_owned()
            })?;
        let new_upload = pending
            .new_registration_state
            .finish(&pending.new_opaque_key, &new_response)
            .map_err(|e| err("opaque_failed", e))?;

        let wrapped_account_key = wrap_key(
            pending.new_master_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: "account_key",
                entity_id: pending.account_id,
                key_version: new_account_key_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;

        let wrapped_identity_priv = wrap_identity_keypair(
            account_key,
            identity,
            pending.account_id,
            new_account_key_version,
        )
        .map_err(|e| err("encryption_failed", e))?;

        let payload = PasswordChangeFinishJson {
            current_credential_finalization_b64: B64.encode(current_finalization),
            new_registration_upload_b64: B64.encode(new_upload),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
            account_key_version: new_account_key_version,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn confirm_password_change(&mut self, new_account_key_version: u32) -> CoreResult<()> {
        if self.account_key.is_none() {
            return Err("locked: vault is locked".to_owned());
        }
        if new_account_key_version == 0 {
            return Err("invalid_request: account_key_version must be >= 1".to_owned());
        }
        self.account_key_version = Some(new_account_key_version);
        Ok(())
    }

    fn create_quick_pin_envelope(&self, pin: &str) -> CoreResult<String> {
        self.create_quick_pin_envelope_with_params(
            pin,
            Argon2Json {
                memory_kib: QUICK_PIN_DEFAULT_MEMORY_KIB,
                iterations: QUICK_PIN_DEFAULT_ITERATIONS,
                parallelism: QUICK_PIN_DEFAULT_PARALLELISM,
            },
        )
    }

    fn create_quick_pin_envelope_with_params(
        &self,
        pin: &str,
        argon2: Argon2Json,
    ) -> CoreResult<String> {
        validate_pin(pin)?;
        let account_key = self.account_key()?;
        let account_id = self
            .account_id
            .ok_or_else(|| "locked: account id missing".to_owned())?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| "locked: identity keypair missing".to_owned())?;
        let account_key_version = self.account_key_version.unwrap_or(1);

        let mut salt = [0u8; QUICK_PIN_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let pin_key = derive_quick_pin_key(pin, &salt, argon2)?;

        let wrapped_account_key = wrap_key(
            &pin_key,
            account_key.as_symmetric(),
            &WrapAad {
                purpose: QUICK_PIN_PURPOSE,
                entity_id: account_id,
                key_version: QUICK_PIN_ENVELOPE_VERSION,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let wrapped_identity_priv =
            wrap_identity_keypair(account_key, identity, account_id, account_key_version)
                .map_err(|e| err("encryption_failed", e))?;

        let envelope = QuickPinEnvelopeJson {
            version: QUICK_PIN_ENVELOPE_VERSION,
            account_id,
            account_key_version,
            argon2,
            salt_b64: B64.encode(salt),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
        };
        serde_json::to_string(&envelope).map_err(|e| err("internal_error", e))
    }

    fn unlock_with_quick_pin(&mut self, pin: &str, envelope_json: &str) -> CoreResult<()> {
        validate_pin(pin)?;
        let envelope: QuickPinEnvelopeJson =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        if envelope.version != QUICK_PIN_ENVELOPE_VERSION {
            return Err("invalid_request: unsupported Quick PIN envelope version".to_owned());
        }
        let salt = parse_salt(&envelope.salt_b64)?;
        let pin_key = derive_quick_pin_key(pin, &salt, envelope.argon2)?;
        let wrapped_ak = B64
            .decode(&envelope.wrapped_account_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_ak = unwrap_key(
            &pin_key,
            &wrapped_ak,
            &WrapAad {
                purpose: QUICK_PIN_PURPOSE,
                entity_id: envelope.account_id,
                key_version: QUICK_PIN_ENVELOPE_VERSION,
            },
        )
        .map_err(|_| "invalid_pin: incorrect PIN or corrupted Quick PIN envelope".to_owned())?;
        let account_key =
            AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(|e| err("invalid_pin", e))?;
        let wrapped_identity = B64
            .decode(&envelope.wrapped_identity_priv_b64)
            .map_err(|e| err("invalid_request", e))?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            envelope.account_id,
            envelope.account_key_version,
        )
        .map_err(|_| "invalid_pin: could not unwrap identity keypair".to_owned())?;

        self.account_key = Some(account_key);
        self.account_key_version = Some(envelope.account_key_version);
        self.identity = Some(identity);
        self.account_id = Some(envelope.account_id);
        self.vault_keys.borrow_mut().clear();
        *self.pending_vault_rotation.borrow_mut() = None;
        self.master_key = None;
        self.opaque_key = None;
        Ok(())
    }

    fn password_change_start_v2(
        &mut self,
        email: &str,
        current_password: &str,
        new_password: &str,
        prepare_json: &str,
        legacy_secret_key_opt: &str,
    ) -> CoreResult<String> {
        if self.account_key.is_none() || self.identity.is_none() {
            return Err("locked: unlock the vault before changing your master password".to_owned());
        }
        let prepare: PasswordChangePrepareJson =
            serde_json::from_str(prepare_json).map_err(|e| err("invalid_request", e))?;
        let current_salt = parse_salt(&prepare.current_account_salt_b64)?;
        let new_salt = parse_salt(&prepare.new_account_salt_b64)?;

        let current_kdf = prepare.current_kdf_version.unwrap_or(2);
        let current_derived = if current_kdf == 1 {
            let parsed_secret = SecretKey::parse(legacy_secret_key_opt)
                .map_err(|e| err("invalid_secret_key", e))?;
            derive_root_secrets(
                email,
                current_password,
                &parsed_secret,
                &current_salt,
                to_argon2_params(prepare.current_argon2),
            )
            .map_err(|e| err("kdf_failed", e))?
        } else {
            derive_root_secrets_v2(
                email,
                current_password,
                &current_salt,
                to_argon2_params(prepare.current_argon2),
            )
            .map_err(|e| err("kdf_failed", e))?
        };
        let new_derived = derive_root_secrets_v2(
            email,
            new_password,
            &new_salt,
            to_argon2_params(prepare.new_argon2),
        )
        .map_err(|e| err("kdf_failed", e))?;

        let (current_login_state, current_request) =
            client_login_start(&current_derived.opaque_password_key)
                .map_err(|e| err("opaque_failed", e))?;
        let (new_registration_state, new_request) =
            client_register_start(&new_derived.opaque_password_key)
                .map_err(|e| err("opaque_failed", e))?;

        self.pending_password_change = Some(PendingPasswordChange {
            account_id: prepare.account_id,
            current_opaque_key: current_derived.opaque_password_key.clone(),
            current_login_state,
            new_master_key: new_derived.master_key.clone(),
            new_opaque_key: new_derived.opaque_password_key.clone(),
            new_registration_state,
        });

        let payload = PasswordChangeStartJson {
            current_credential_request_b64: B64.encode(current_request),
            new_registration_request_b64: B64.encode(new_request),
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn create_recovery_key_bundle(
        &self,
        recovery_key: &str,
        account_salt_b64: &str,
    ) -> CoreResult<String> {
        let account_key = self.account_key()?;
        let account_id = self
            .account_id
            .ok_or_else(|| "locked: account id missing".to_owned())?;
        let account_key_version = self.account_key_version.unwrap_or(1);
        let parsed = SecretKey::parse(recovery_key).map_err(|e| err("invalid_secret_key", e))?;
        let salt = parse_salt(account_salt_b64)?;

        let wrap_k = derive_recovery_wrapping_key(&parsed, account_id, &salt)
            .map_err(|e| err("kdf_failed", e))?;
        let wrapped = wrap_key(
            wrap_k.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: account_id,
                key_version: account_key_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let verifier = compute_recovery_key_verifier(&parsed, &salt);

        let payload = RecoveryKeyBundleJson {
            wrapped_account_key_recovery_b64: B64.encode(wrapped),
            recovery_key_verifier_b64: B64.encode(verifier),
            account_key_version,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn begin_recovery_reset(
        &mut self,
        email: &str,
        new_master_password: &str,
        recovery_key: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> CoreResult<String> {
        let account_id = Uuid::parse_str(account_id).map_err(|e| err("invalid_request", e))?;
        let account_salt = parse_salt(account_salt_b64)?;
        let parsed_rk = SecretKey::parse(recovery_key).map_err(|e| err("invalid_secret_key", e))?;
        let params = parse_argon2(argon2_json)?;
        let new_derived = derive_root_secrets_v2(email, new_master_password, &account_salt, params)
            .map_err(|e| err("kdf_failed", e))?;
        let (registration_state, registration_request) =
            client_register_start(&new_derived.opaque_password_key)
                .map_err(|e| err("opaque_failed", e))?;
        let verifier = compute_recovery_key_verifier(&parsed_rk, &account_salt);

        self.pending_recovery_reset = Some(PendingRecoveryReset {
            account_id,
            account_salt,
            recovery_key: parsed_rk,
            new_master_key: new_derived.master_key.clone(),
            new_opaque_key: new_derived.opaque_password_key.clone(),
            registration_state,
        });

        let payload = RecoveryStartJson {
            recovery_key_verifier_b64: B64.encode(verifier),
            registration_request_b64: B64.encode(registration_request),
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn finish_recovery_reset(
        &mut self,
        registration_response_b64: &str,
        wrapped_account_key_recovery_b64: &str,
        wrapped_identity_priv_b64: &str,
        current_account_key_version: u32,
    ) -> CoreResult<String> {
        let pending = self
            .pending_recovery_reset
            .take()
            .ok_or_else(|| "invalid_state: no pending recovery reset".to_owned())?;
        let response = B64
            .decode(registration_response_b64)
            .map_err(|e| err("invalid_request", e))?;
        let wrapped_rec = B64
            .decode(wrapped_account_key_recovery_b64)
            .map_err(|e| err("invalid_request", e))?;

        let rec_wrap_key = derive_recovery_wrapping_key(
            &pending.recovery_key,
            pending.account_id,
            &pending.account_salt,
        )
        .map_err(|e| err("kdf_failed", e))?;
        let raw_ak = unwrap_key(
            rec_wrap_key.as_symmetric(),
            &wrapped_rec,
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: pending.account_id,
                key_version: current_account_key_version,
            },
        )
        .map_err(|_| "invalid_credentials: Recovery Key could not unwrap Account Key".to_owned())?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes())
            .map_err(|e| err("invalid_credentials", e))?;
        let wrapped_identity = B64
            .decode(wrapped_identity_priv_b64)
            .map_err(|e| err("invalid_request", e))?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            pending.account_id,
            current_account_key_version,
        )
        .map_err(|_| "invalid_credentials: could not unwrap identity keypair".to_owned())?;

        let new_version = current_account_key_version.saturating_add(1);
        let new_wrapped_identity =
            wrap_identity_keypair(&account_key, &identity, pending.account_id, new_version)
                .map_err(|e| err("encryption_failed", e))?;
        let registration_upload = pending
            .registration_state
            .finish(&pending.new_opaque_key, &response)
            .map_err(|e| err("opaque_failed", e))?;

        let new_wrapped_ak = wrap_key(
            pending.new_master_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: "account_key",
                entity_id: pending.account_id,
                key_version: new_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;

        let new_wrapped_rec = wrap_key(
            rec_wrap_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: pending.account_id,
                key_version: new_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let verifier = compute_recovery_key_verifier(&pending.recovery_key, &pending.account_salt);

        let payload = RecoveryFinishJson {
            registration_upload_b64: B64.encode(registration_upload),
            wrapped_account_key_b64: B64.encode(new_wrapped_ak),
            wrapped_identity_priv_b64: B64.encode(new_wrapped_identity),
            wrapped_account_key_recovery_b64: B64.encode(new_wrapped_rec),
            recovery_key_verifier_b64: B64.encode(verifier),
            account_key_version: new_version,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn export_session_envelope(&self, session_key_b64: &str) -> CoreResult<String> {
        let key_bytes = decode_key32(session_key_b64, "session_key_b64")?;
        let session_key = SymmetricKey::from_bytes(key_bytes);
        let account_key = self.account_key()?;
        let account_id = self
            .account_id
            .ok_or_else(|| "locked: account id missing".to_owned())?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| "locked: identity keypair missing".to_owned())?;
        let account_key_version = self.account_key_version.unwrap_or(1);

        let wrapped_account_key = wrap_key(
            &session_key,
            account_key.as_symmetric(),
            &WrapAad {
                purpose: SESSION_SNAPSHOT_PURPOSE,
                entity_id: account_id,
                key_version: SESSION_ENVELOPE_VERSION,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let wrapped_identity_priv =
            wrap_identity_keypair(account_key, identity, account_id, account_key_version)
                .map_err(|e| err("encryption_failed", e))?;

        let envelope = SessionEnvelopeJson {
            version: SESSION_ENVELOPE_VERSION,
            account_id,
            account_key_version,
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
        };
        serde_json::to_string(&envelope).map_err(|e| err("internal_error", e))
    }

    fn restore_session_envelope(
        &mut self,
        session_key_b64: &str,
        envelope_json: &str,
    ) -> CoreResult<()> {
        let key_bytes = decode_key32(session_key_b64, "session_key_b64")?;
        let session_key = SymmetricKey::from_bytes(key_bytes);
        let envelope: SessionEnvelopeJson =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        if envelope.version != SESSION_ENVELOPE_VERSION {
            return Err("invalid_request: unsupported session envelope version".to_owned());
        }
        let wrapped_ak = B64
            .decode(&envelope.wrapped_account_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_ak = unwrap_key(
            &session_key,
            &wrapped_ak,
            &WrapAad {
                purpose: SESSION_SNAPSHOT_PURPOSE,
                entity_id: envelope.account_id,
                key_version: SESSION_ENVELOPE_VERSION,
            },
        )
        .map_err(|_| "invalid_session: could not unwrap session envelope".to_owned())?;
        let account_key =
            AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(|e| err("invalid_session", e))?;
        let wrapped_identity = B64
            .decode(&envelope.wrapped_identity_priv_b64)
            .map_err(|e| err("invalid_request", e))?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            envelope.account_id,
            envelope.account_key_version,
        )
        .map_err(|_| "invalid_session: could not unwrap identity keypair".to_owned())?;

        self.account_key = Some(account_key);
        self.account_key_version = Some(envelope.account_key_version);
        self.identity = Some(identity);
        self.account_id = Some(envelope.account_id);
        self.vault_keys.borrow_mut().clear();
        *self.pending_vault_rotation.borrow_mut() = None;
        self.master_key = None;
        self.opaque_key = None;
        Ok(())
    }

    fn lock(&mut self) {
        self.master_key = None;
        self.opaque_key = None;
        self.account_key = None;
        self.account_key_version = None;
        self.identity = None;
        self.account_id = None;
        self.vault_keys.get_mut().clear();
        self.pending_registration = None;
        self.pending_login = None;
        self.pending_password_change = None;
        self.pending_recovery_reset = None;
        *self.pending_vault_rotation.get_mut() = None;
    }

    fn is_unlocked(&self) -> bool {
        self.account_key.is_some()
    }

    fn account_key(&self) -> CoreResult<&AccountKey> {
        self.account_key
            .as_ref()
            .ok_or_else(|| "locked: vault is locked".to_owned())
    }

    fn identity(&self) -> CoreResult<&IdentityKeypair> {
        self.identity
            .as_ref()
            .ok_or_else(|| "locked: identity keypair missing".to_owned())
    }

    fn unwrap_vault_key_with_account_key(
        &self,
        vault_id: Uuid,
        wrapped_vault_key_b64: &str,
        key_version: u32,
    ) -> CoreResult<VaultKey> {
        let wrapped = B64
            .decode(wrapped_vault_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw = unwrap_key(
            self.account_key()?.as_symmetric(),
            &wrapped,
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_id,
                key_version,
            },
        )
        .map_err(|_| "decryption_failed: could not unwrap vault key".to_owned())?;
        let vault_key =
            VaultKey::try_from_slice(raw.as_bytes()).map_err(|e| err("decryption_failed", e))?;
        self.vault_keys
            .borrow_mut()
            .insert((vault_id, key_version), vault_key.clone());
        Ok(vault_key)
    }

    fn cached_vault_key_exact(&self, vault_id: Uuid, key_version: u32) -> CoreResult<VaultKey> {
        let _ = self.account_key()?;
        self.vault_keys
            .borrow()
            .get(&(vault_id, key_version))
            .cloned()
            .ok_or_else(|| {
                "decryption_failed: vault key not cached for requested key_version; decrypt parent vault first".to_owned()
            })
    }

    fn cached_vault_key(&self, vault_id: Uuid) -> CoreResult<VaultKey> {
        self.latest_cached_vault_key(vault_id)
            .map(|(_, vk)| vk)
            .ok_or_else(|| {
                "decryption_failed: vault key not cached; decrypt parent vault first".to_owned()
            })
    }

    fn latest_cached_vault_key(&self, vault_id: Uuid) -> Option<(u32, VaultKey)> {
        self.account_key.as_ref()?;
        self.vault_keys
            .borrow()
            .iter()
            .filter(|((vid, _), _)| *vid == vault_id)
            .max_by_key(|((_, ver), _)| *ver)
            .map(|((_, ver), vk)| (*ver, vk.clone()))
    }

    fn resolve_vault_key_for_write(
        &self,
        vault_id: Uuid,
        wrapped_vault_key_b64: &str,
        fallback_key_version: u32,
    ) -> CoreResult<(u32, VaultKey)> {
        let _ = self.account_key()?;
        if let Some(found) = self.latest_cached_vault_key(vault_id) {
            return Ok(found);
        }
        let vk = self.unwrap_vault_key_with_account_key(
            vault_id,
            wrapped_vault_key_b64,
            fallback_key_version,
        )?;
        Ok((fallback_key_version, vk))
    }

    fn resolve_vault_key_for_read(
        &self,
        vault_id: Uuid,
        wrapped_vault_key_b64: &str,
        key_version: u32,
    ) -> CoreResult<VaultKey> {
        let _ = self.account_key()?;
        if let Some(vk) = self.vault_keys.borrow().get(&(vault_id, key_version)) {
            return Ok(vk.clone());
        }
        if let Some((_, vk)) = self.latest_cached_vault_key(vault_id) {
            return Ok(vk);
        }
        self.unwrap_vault_key_with_account_key(vault_id, wrapped_vault_key_b64, key_version)
    }

    fn unwrap_item_key(
        &self,
        vault_id: Uuid,
        item_id: Uuid,
        wrapped_item_key_b64: &str,
        key_version: u32,
    ) -> CoreResult<ItemKey> {
        let vault_key = match self.cached_vault_key_exact(vault_id, key_version) {
            Ok(vk) => vk,
            Err(_) => self.cached_vault_key(vault_id)?,
        };
        let wrapped_item_key = B64
            .decode(wrapped_item_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_item_key = unwrap_key(
            vault_key.as_symmetric(),
            &wrapped_item_key,
            &WrapAad {
                purpose: "item_key",
                entity_id: item_id,
                key_version,
            },
        )
        .map_err(|_| "decryption_failed: could not unwrap item key".to_owned())?;
        ItemKey::try_from_slice(raw_item_key.as_bytes()).map_err(|e| err("decryption_failed", e))
    }

    fn create_vault(&self, name: &str, now_rfc3339: &str) -> CoreResult<String> {
        let now = parse_now(now_rfc3339)?;
        let vault = self.build_vault(self.account_key()?, name, now)?;
        let payload = VaultCreateJson {
            id: vault.id,
            key_version: vault.key_version,
            wrapped_vault_key_b64: vault.wrapped_vault_key_b64,
            ciphertext_b64: vault.ciphertext_b64,
            expected_revision: 0,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn encrypt_vault_metadata(
        &self,
        metadata_json: &str,
        wrapped_vault_key_b64: &str,
        key_version: u32,
        revision: u64,
    ) -> CoreResult<String> {
        let metadata: VaultMetadata =
            serde_json::from_str(metadata_json).map_err(|e| err("invalid_request", e))?;
        let vault_key =
            self.resolve_vault_key_for_read(metadata.id, wrapped_vault_key_b64, key_version)?;
        let ciphertext = encrypt_vault_metadata(&metadata, &vault_key, key_version, revision)
            .map_err(|e| err("encryption_failed", e))?;
        Ok(B64.encode(ciphertext))
    }

    fn decrypt_vault(&self, envelope_json: &str) -> CoreResult<String> {
        let envelope: EncryptedVaultEnvelope =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        let vault_key = match envelope.wrap_kind.as_str() {
            "x25519_share" => {
                let identity = self.identity()?;
                let sender_ed_b64 = envelope
                    .granted_by_ed25519_pub_b64
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        "invalid_request: missing granted_by_ed25519_pub_b64 for x25519_share vault"
                            .to_owned()
                    })?;
                let sender_ed_pub = decode_key32(sender_ed_b64, "granted_by_ed25519_pub_b64")?;
                let wrapped = B64
                    .decode(&envelope.wrapped_vault_key_b64)
                    .map_err(|e| err("invalid_request", e))?;
                let vk = open_shared_vault_key(
                    identity,
                    &sender_ed_pub,
                    &wrapped,
                    envelope.id,
                    envelope.key_version,
                )
                .map_err(|_| "decryption_failed: could not open shared vault key".to_owned())?;
                self.vault_keys
                    .borrow_mut()
                    .insert((envelope.id, envelope.key_version), vk.clone());
                vk
            }
            "account_key" | "" => self.unwrap_vault_key_with_account_key(
                envelope.id,
                &envelope.wrapped_vault_key_b64,
                envelope.key_version,
            )?,
            other => {
                return Err(err(
                    "invalid_request",
                    format!("unsupported vault wrap_kind '{other}'"),
                ));
            }
        };
        let ciphertext = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| err("invalid_request", e))?;
        let metadata = decrypt_vault_metadata(
            &ciphertext,
            &vault_key,
            VaultAad {
                vault_id: envelope.id,
                key_version: envelope.key_version,
                revision: envelope.revision,
            },
        )
        .map_err(|_| "decryption_failed: could not decrypt vault metadata".to_owned())?;
        serde_json::to_string(&metadata).map_err(|e| err("internal_error", e))
    }

    fn seal_vault_key_for_recipient(
        &self,
        vault_id: &str,
        recipient_x25519_pub_b64: &str,
        key_version: u32,
    ) -> CoreResult<String> {
        let identity = self.identity()?;
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let recipient_pub = decode_key32(recipient_x25519_pub_b64, "recipient_x25519_pub_b64")?;
        let vault_key = self.cached_vault_key_exact(vault_uuid, key_version)?;
        let envelope = crypto_seal_vault_key_for_recipient(
            identity,
            &recipient_pub,
            &vault_key,
            vault_uuid,
            key_version,
        )
        .map_err(|e| err("encryption_failed", e))?;
        Ok(B64.encode(envelope))
    }

    fn prepare_vault_key_rotation(
        &self,
        vault_id: &str,
        vault_metadata_json: &str,
        new_key_version: u32,
        expected_revision: u64,
        recipients_json: &str,
    ) -> CoreResult<String> {
        let account_key = self.account_key()?;
        let identity = self.identity()?;
        let self_account_id = self
            .account_id
            .ok_or_else(|| "locked: account id missing".to_owned())?;
        if new_key_version == 0 {
            return Err("invalid_request: new_key_version must be >= 1".to_owned());
        }
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let metadata: VaultMetadata =
            serde_json::from_str(vault_metadata_json).map_err(|e| err("invalid_request", e))?;
        if metadata.id != vault_uuid {
            return Err("invalid_request: vault_metadata id mismatch".to_owned());
        }
        let recipients: Vec<RotationRecipientInput> =
            serde_json::from_str(recipients_json).map_err(|e| err("invalid_request", e))?;

        let new_vault_key = VaultKey::generate();
        let new_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| "invalid_request: revision overflow".to_owned())?;
        let ciphertext =
            encrypt_vault_metadata(&metadata, &new_vault_key, new_key_version, new_revision)
                .map_err(|e| err("encryption_failed", e))?;

        let mut member_wraps = Vec::with_capacity(recipients.len() + 1);
        let self_wrapped = wrap_key(
            account_key.as_symmetric(),
            new_vault_key.as_symmetric(),
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_uuid,
                key_version: new_key_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        member_wraps.push(RotateVaultKeyMemberWrap {
            account_id: self_account_id,
            wrapped_vault_key_b64: B64.encode(self_wrapped),
            wrap_kind: "account_key".to_owned(),
        });

        let mut seen = BTreeSet::new();
        seen.insert(self_account_id);
        for recipient in recipients {
            if recipient.account_id == self_account_id {
                continue;
            }
            if !seen.insert(recipient.account_id) {
                return Err("invalid_request: duplicate recipient account_id".to_owned());
            }
            let x_pub_b64 = recipient
                .identity_x25519_pub_b64
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    "invalid_request: recipient identity_x25519_pub_b64 is required".to_owned()
                })?;
            let recipient_pub = decode_key32(x_pub_b64, "identity_x25519_pub_b64")?;
            let sealed = crypto_seal_vault_key_for_recipient(
                identity,
                &recipient_pub,
                &new_vault_key,
                vault_uuid,
                new_key_version,
            )
            .map_err(|e| err("encryption_failed", e))?;
            member_wraps.push(RotateVaultKeyMemberWrap {
                account_id: recipient.account_id,
                wrapped_vault_key_b64: B64.encode(sealed),
                wrap_kind: "x25519_share".to_owned(),
            });
        }

        *self.pending_vault_rotation.borrow_mut() = Some(PendingVaultRotation {
            vault_id: vault_uuid,
            new_key_version,
            new_vault_key,
        });

        let req = RotateVaultKeyRequest {
            new_key_version,
            expected_revision,
            ciphertext_b64: B64.encode(ciphertext),
            member_wraps,
        };
        serde_json::to_string(&req).map_err(|e| err("internal_error", e))
    }

    fn confirm_vault_key_rotation(&self, vault_id: &str, new_key_version: u32) -> CoreResult<()> {
        let _ = self.account_key()?;
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let pending = self
            .pending_vault_rotation
            .borrow_mut()
            .take()
            .ok_or_else(|| "invalid_state: no pending vault key rotation".to_owned())?;
        if pending.vault_id != vault_uuid || pending.new_key_version != new_key_version {
            return Err("invalid_state: pending vault key rotation mismatch".to_owned());
        }
        self.vault_keys.borrow_mut().insert(
            (pending.vault_id, pending.new_key_version),
            pending.new_vault_key,
        );
        Ok(())
    }

    fn encrypt_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        wrapped_item_key_b64: &str,
        attachment_id: &str,
        key_version: u32,
        plaintext: &[u8],
    ) -> CoreResult<String> {
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let item_uuid = Uuid::parse_str(item_id).map_err(|e| err("invalid_request", e))?;
        let attachment_uuid =
            Uuid::parse_str(attachment_id).map_err(|e| err("invalid_request", e))?;
        let item_key =
            self.unwrap_item_key(vault_uuid, item_uuid, wrapped_item_key_b64, key_version)?;
        let aad = AttachmentAad {
            vault_id: vault_uuid,
            item_id: item_uuid,
            attachment_id: attachment_uuid,
            key_version,
        };
        let ciphertext = crypto_encrypt_attachment(&item_key, &aad, plaintext)
            .map_err(|e| err("encryption_failed", e))?;
        let digest = sha256_digest(&ciphertext);
        let payload = AttachmentUploadRequest {
            id: attachment_uuid,
            key_version,
            ciphertext_b64: B64.encode(&ciphertext),
            size_bytes: plaintext.len() as u64,
            sha256_b64: B64.encode(digest),
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    #[allow(clippy::too_many_arguments)]
    fn decrypt_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        wrapped_item_key_b64: &str,
        attachment_id: &str,
        key_version: u32,
        ciphertext_b64: &str,
        expected_sha256_b64: &str,
    ) -> CoreResult<Vec<u8>> {
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let item_uuid = Uuid::parse_str(item_id).map_err(|e| err("invalid_request", e))?;
        let attachment_uuid =
            Uuid::parse_str(attachment_id).map_err(|e| err("invalid_request", e))?;
        let item_key =
            self.unwrap_item_key(vault_uuid, item_uuid, wrapped_item_key_b64, key_version)?;
        let ciphertext = B64
            .decode(ciphertext_b64.trim())
            .map_err(|e| err("invalid_request", e))?;
        let expected_digest = decode_key32(expected_sha256_b64, "expected_sha256_b64")?;
        let actual_digest = sha256_digest(&ciphertext);
        if !constant_time_eq_32(&actual_digest, &expected_digest) {
            return Err("decryption_failed: attachment SHA-256 digest mismatch".to_owned());
        }
        let aad = AttachmentAad {
            vault_id: vault_uuid,
            item_id: item_uuid,
            attachment_id: attachment_uuid,
            key_version,
        };
        let plaintext = crypto_decrypt_attachment(&item_key, &aad, &ciphertext)
            .map_err(|_| "decryption_failed: could not decrypt attachment".to_owned())?;
        Ok(plaintext.to_vec())
    }

    #[allow(clippy::too_many_arguments)]
    fn create_login_item(
        &self,
        vault_id: &str,
        wrapped_vault_key_b64: &str,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        now_rfc3339: &str,
    ) -> CoreResult<String> {
        let vault_id = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let now = parse_now(now_rfc3339)?;
        let (key_version, vault_key) =
            self.resolve_vault_key_for_write(vault_id, wrapped_vault_key_b64, 1)?;
        let item = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id,
            title: title.to_owned(),
            favorite: false,
            tags: Vec::new(),
            notes: opt_string(notes),
            custom_fields: Vec::new(),
            kind: ItemKind::Login(LoginData {
                username: opt_string(username),
                email: None,
                password: opt_string(password),
                urls: if url.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![UrlEntry {
                        uri: url.to_owned(),
                        match_mode: UrlMatchMode::BaseDomain,
                    }]
                },
                totp: None,
                passkeys: Vec::new(),
            }),
            password_history: Vec::new(),
            attachments: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        self.encrypt_item_payload(&item, &vault_key, key_version, 0)
    }

    /// Creates any of the 6 item kinds from an `Item` JSON payload (assigns a fresh
    /// UUIDv7 if `id` is nil, normalizes `schema_version` and timestamps).
    fn create_item(
        &self,
        item_json: &str,
        wrapped_vault_key_b64: &str,
        now_rfc3339: &str,
    ) -> CoreResult<String> {
        let mut item: Item =
            serde_json::from_str(item_json).map_err(|e| err("invalid_request", e))?;
        let now = parse_now(now_rfc3339)?;
        if item.id.is_nil() {
            item.id = Uuid::now_v7();
        }
        item.schema_version = SCHEMA_VERSION_V1;
        item.created_at = now;
        item.updated_at = now;
        let (key_version, vault_key) =
            self.resolve_vault_key_for_write(item.vault_id, wrapped_vault_key_b64, 1)?;
        self.encrypt_item_payload(&item, &vault_key, key_version, 0)
    }

    fn update_login_item(
        &self,
        item_json: &str,
        wrapped_vault_key_b64: &str,
        expected_revision: u64,
        now_rfc3339: &str,
    ) -> CoreResult<String> {
        let mut item: Item =
            serde_json::from_str(item_json).map_err(|e| err("invalid_request", e))?;
        item.updated_at = parse_now(now_rfc3339)?;
        item.schema_version = SCHEMA_VERSION_V1;
        let (key_version, vault_key) =
            self.resolve_vault_key_for_write(item.vault_id, wrapped_vault_key_b64, 1)?;
        self.encrypt_item_payload(&item, &vault_key, key_version, expected_revision)
    }

    fn encrypt_item_payload(
        &self,
        item: &Item,
        vault_key: &VaultKey,
        key_version: u32,
        expected_revision: u64,
    ) -> CoreResult<String> {
        // Fresh item key on every write; ciphertext AAD binds the NEW revision.
        let item_key = ItemKey::generate();
        let new_revision = expected_revision + 1;
        let ciphertext = encrypt_item(item, &item_key, key_version, new_revision)
            .map_err(|e| err("encryption_failed", e))?;
        let wrapped_item_key = wrap_key(
            vault_key.as_symmetric(),
            item_key.as_symmetric(),
            &WrapAad {
                purpose: "item_key",
                entity_id: item.id,
                key_version,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let payload = ItemUpsertJson {
            id: item.id,
            key_version,
            wrapped_item_key_b64: B64.encode(wrapped_item_key),
            ciphertext_b64: B64.encode(ciphertext),
            expected_revision,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn decrypt_item_with_aad(
        &self,
        vault_key: &VaultKey,
        aad: ItemAad,
        wrapped_item_key_b64: &str,
        ciphertext_b64: &str,
    ) -> CoreResult<String> {
        let wrapped_item_key = B64
            .decode(wrapped_item_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_item_key = unwrap_key(
            vault_key.as_symmetric(),
            &wrapped_item_key,
            &WrapAad {
                purpose: "item_key",
                entity_id: aad.item_id,
                key_version: aad.key_version,
            },
        )
        .map_err(|_| "decryption_failed: could not unwrap item key".to_owned())?;
        let item_key = ItemKey::try_from_slice(raw_item_key.as_bytes())
            .map_err(|e| err("decryption_failed", e))?;
        let ciphertext = B64
            .decode(ciphertext_b64)
            .map_err(|e| err("invalid_request", e))?;
        let item = vault_decrypt_item(&ciphertext, &item_key, aad)
            .map_err(|_| "decryption_failed: could not decrypt item".to_owned())?;
        serde_json::to_string(&item).map_err(|e| err("internal_error", e))
    }

    fn decrypt_item(&self, envelope_json: &str, wrapped_vault_key_b64: &str) -> CoreResult<String> {
        let envelope: EncryptedItemEnvelope =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        let vault_key = self.resolve_vault_key_for_read(
            envelope.vault_id,
            wrapped_vault_key_b64,
            envelope.key_version,
        )?;
        self.decrypt_item_with_aad(
            &vault_key,
            ItemAad {
                vault_id: envelope.vault_id,
                item_id: envelope.id,
                key_version: envelope.key_version,
                revision: envelope.revision,
            },
            &envelope.wrapped_item_key_b64,
            &envelope.ciphertext_b64,
        )
    }

    fn decrypt_item_revision(
        &self,
        vault_id: &str,
        revision_envelope_json: &str,
        wrapped_vault_key_b64: Option<&str>,
    ) -> CoreResult<String> {
        let vault_uuid = Uuid::parse_str(vault_id).map_err(|e| err("invalid_request", e))?;
        let envelope: ItemRevisionEnvelope =
            serde_json::from_str(revision_envelope_json).map_err(|e| err("invalid_request", e))?;
        if envelope.vault_id != vault_uuid {
            return Err("invalid_request: revision envelope vault_id mismatch".to_owned());
        }
        let vault_key = match wrapped_vault_key_b64.filter(|s| !s.is_empty()) {
            Some(wk) => self.resolve_vault_key_for_read(vault_uuid, wk, envelope.key_version)?,
            None => match self.cached_vault_key_exact(vault_uuid, envelope.key_version) {
                Ok(vk) => vk,
                Err(_) => self.cached_vault_key(vault_uuid)?,
            },
        };
        self.decrypt_item_with_aad(
            &vault_key,
            ItemAad {
                vault_id: envelope.vault_id,
                item_id: envelope.item_id,
                key_version: envelope.key_version,
                revision: envelope.revision,
            },
            &envelope.wrapped_item_key_b64,
            &envelope.ciphertext_b64,
        )
    }
}

/// Stateful WASM client. Key material never leaves WASM memory.
#[wasm_bindgen]
#[derive(Default)]
pub struct PasswowldClient {
    core: ClientCore,
}

#[wasm_bindgen]
impl PasswowldClient {
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn begin_registration(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .begin_registration(
                email,
                master_password,
                secret_key,
                account_id,
                account_salt_b64,
                argon2_json,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn finish_registration(
        &mut self,
        registration_response_b64: &str,
        initial_vault_name: &str,
        now_rfc3339: &str,
    ) -> Result<String, JsError> {
        self.core
            .finish_registration(registration_response_b64, initial_vault_name, now_rfc3339)
            .map_err(|e| JsError::new(&e))
    }

    pub fn begin_login(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .begin_login(
                email,
                master_password,
                secret_key,
                account_salt_b64,
                argon2_json,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn finish_login(&mut self, credential_response_b64: &str) -> Result<String, JsError> {
        self.core
            .finish_login(credential_response_b64)
            .map_err(|e| JsError::new(&e))
    }

    pub fn unlock_with_bundle(
        &mut self,
        account_id: &str,
        wrapped_account_key_b64: &str,
        account_key_version: u32,
        wrapped_identity_priv_b64: &str,
    ) -> Result<(), JsError> {
        self.core
            .unlock_with_bundle(
                account_id,
                wrapped_account_key_b64,
                account_key_version,
                wrapped_identity_priv_b64,
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Starts zero-knowledge Master Password change. Returns JSON
    /// `{ current_credential_request_b64, new_registration_request_b64 }`.
    pub fn password_change_start(
        &mut self,
        email: &str,
        current_password: &str,
        new_password: &str,
        secret_key: &str,
        prepare_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .password_change_start(
                email,
                current_password,
                new_password,
                secret_key,
                prepare_json,
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Finishes zero-knowledge Master Password change and re-wraps the existing
    /// `AccountKey` under the new `MasterKey` and the `IdentityKeypair` under
    /// the new `account_key_version`. Returns JSON
    /// `{ current_credential_finalization_b64, new_registration_upload_b64, wrapped_account_key_b64, wrapped_identity_priv_b64, account_key_version }`.
    /// Call `confirm_password_change` only after the server commits the change.
    pub fn password_change_finish(
        &mut self,
        start_response_json: &str,
        new_account_key_version: u32,
    ) -> Result<String, JsError> {
        self.core
            .password_change_finish(start_response_json, new_account_key_version)
            .map_err(|e| JsError::new(&e))
    }

    /// Advances the in-WASM `account_key_version` after the server confirms
    /// `POST /v1/auth/password/finish`.
    pub fn confirm_password_change(&mut self, new_account_key_version: u32) -> Result<(), JsError> {
        self.core
            .confirm_password_change(new_account_key_version)
            .map_err(|e| JsError::new(&e))
    }

    /// Creates a Quick PIN-wrapped key envelope (only while unlocked). Returns JSON envelope.
    pub fn create_quick_pin_envelope(&self, pin: &str) -> Result<String, JsError> {
        self.core
            .create_quick_pin_envelope(pin)
            .map_err(|e| JsError::new(&e))
    }

    /// Unlocks the in-WASM key store from a Quick PIN-wrapped envelope.
    pub fn unlock_with_quick_pin(&mut self, pin: &str, envelope_json: &str) -> Result<(), JsError> {
        self.core
            .unlock_with_quick_pin(pin, envelope_json)
            .map_err(|e| JsError::new(&e))
    }

    pub fn begin_registration_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
        recovery_key_opt: &str,
    ) -> Result<String, JsError> {
        self.core
            .begin_registration_v2(
                email,
                master_password,
                account_id,
                account_salt_b64,
                argon2_json,
                recovery_key_opt,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn begin_login_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .begin_login_v2(email, master_password, account_salt_b64, argon2_json)
            .map_err(|e| JsError::new(&e))
    }

    pub fn password_change_start_v2(
        &mut self,
        email: &str,
        current_password: &str,
        new_password: &str,
        prepare_json: &str,
        legacy_secret_key_opt: &str,
    ) -> Result<String, JsError> {
        self.core
            .password_change_start_v2(
                email,
                current_password,
                new_password,
                prepare_json,
                legacy_secret_key_opt,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn create_recovery_key_bundle(
        &self,
        recovery_key: &str,
        account_salt_b64: &str,
    ) -> Result<String, JsError> {
        self.core
            .create_recovery_key_bundle(recovery_key, account_salt_b64)
            .map_err(|e| JsError::new(&e))
    }

    pub fn begin_recovery_reset(
        &mut self,
        email: &str,
        new_master_password: &str,
        recovery_key: &str,
        account_id: &str,
        account_salt_b64: &str,
        argon2_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .begin_recovery_reset(
                email,
                new_master_password,
                recovery_key,
                account_id,
                account_salt_b64,
                argon2_json,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn finish_recovery_reset(
        &mut self,
        registration_response_b64: &str,
        wrapped_account_key_recovery_b64: &str,
        wrapped_identity_priv_b64: &str,
        current_account_key_version: u32,
    ) -> Result<String, JsError> {
        self.core
            .finish_recovery_reset(
                registration_response_b64,
                wrapped_account_key_recovery_b64,
                wrapped_identity_priv_b64,
                current_account_key_version,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn export_session_envelope(&self, session_key_b64: &str) -> Result<String, JsError> {
        self.core
            .export_session_envelope(session_key_b64)
            .map_err(|e| JsError::new(&e))
    }

    pub fn restore_session_envelope(
        &mut self,
        session_key_b64: &str,
        envelope_json: &str,
    ) -> Result<(), JsError> {
        self.core
            .restore_session_envelope(session_key_b64, envelope_json)
            .map_err(|e| JsError::new(&e))
    }

    pub fn lock(&mut self) {
        self.core.lock();
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.core.is_unlocked()
    }

    /// Returns the active `account_key_version` when unlocked, or `0` when locked.
    #[must_use]
    pub fn account_key_version(&self) -> u32 {
        self.core.account_key_version.unwrap_or(0)
    }

    pub fn create_vault(&self, name: &str, now_rfc3339: &str) -> Result<String, JsError> {
        self.core
            .create_vault(name, now_rfc3339)
            .map_err(|e| JsError::new(&e))
    }

    pub fn encrypt_vault_metadata(
        &self,
        metadata_json: &str,
        wrapped_vault_key_b64: &str,
        key_version: u32,
        revision: u64,
    ) -> Result<String, JsError> {
        self.core
            .encrypt_vault_metadata(metadata_json, wrapped_vault_key_b64, key_version, revision)
            .map_err(|e| JsError::new(&e))
    }

    pub fn decrypt_vault(&self, envelope_json: &str) -> Result<String, JsError> {
        self.core
            .decrypt_vault(envelope_json)
            .map_err(|e| JsError::new(&e))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_login_item(
        &self,
        vault_id: &str,
        wrapped_vault_key_b64: &str,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        now_rfc3339: &str,
    ) -> Result<String, JsError> {
        self.core
            .create_login_item(
                vault_id,
                wrapped_vault_key_b64,
                title,
                username,
                password,
                url,
                notes,
                now_rfc3339,
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Creates any item kind (`login`, `secure_note`, `card`, `identity`, `ssh_key`,
    /// `api_credential`) from an `Item` JSON payload. Returns JSON `ItemUpsertRequest`.
    pub fn create_item(
        &self,
        item_json: &str,
        wrapped_vault_key_b64: &str,
        now_rfc3339: &str,
    ) -> Result<String, JsError> {
        self.core
            .create_item(item_json, wrapped_vault_key_b64, now_rfc3339)
            .map_err(|e| JsError::new(&e))
    }

    pub fn update_login_item(
        &self,
        item_json: &str,
        wrapped_vault_key_b64: &str,
        expected_revision: u64,
        now_rfc3339: &str,
    ) -> Result<String, JsError> {
        self.core
            .update_login_item(
                item_json,
                wrapped_vault_key_b64,
                expected_revision,
                now_rfc3339,
            )
            .map_err(|e| JsError::new(&e))
    }

    pub fn decrypt_item(
        &self,
        envelope_json: &str,
        wrapped_vault_key_b64: &str,
    ) -> Result<String, JsError> {
        self.core
            .decrypt_item(envelope_json, wrapped_vault_key_b64)
            .map_err(|e| JsError::new(&e))
    }

    /// Decrypts an archived `ItemRevisionEnvelope` JSON using either the cached vault key
    /// (populated by `decrypt_vault` / `decrypt_item`) or an optional `wrapped_vault_key_b64`.
    pub fn decrypt_item_revision(
        &self,
        vault_id: &str,
        revision_envelope_json: &str,
        wrapped_vault_key_b64: Option<String>,
    ) -> Result<String, JsError> {
        self.core
            .decrypt_item_revision(
                vault_id,
                revision_envelope_json,
                wrapped_vault_key_b64.as_deref(),
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Seals the cached vault key for `recipient_x25519_pub_b64` using an ephemeral
    /// X25519 ECDH key exchange signed by this account's Ed25519 identity key.
    /// Returns the base64-encoded `x25519_share` envelope.
    pub fn seal_vault_key_for_recipient(
        &self,
        vault_id: &str,
        recipient_x25519_pub_b64: &str,
        key_version: u32,
    ) -> Result<String, JsError> {
        self.core
            .seal_vault_key_for_recipient(vault_id, recipient_x25519_pub_b64, key_version)
            .map_err(|e| JsError::new(&e))
    }

    /// Prepares a `RotateVaultKeyRequest` JSON with a fresh `VaultKey`, re-encrypted
    /// `VaultMetadata`, self wrap under `AccountKey`, and `x25519_share` wraps for
    /// all other members. Call `confirm_vault_key_rotation` after server commit.
    pub fn prepare_vault_key_rotation(
        &self,
        vault_id: &str,
        vault_metadata_json: &str,
        new_key_version: u32,
        expected_revision: u64,
        recipients_json: &str,
    ) -> Result<String, JsError> {
        self.core
            .prepare_vault_key_rotation(
                vault_id,
                vault_metadata_json,
                new_key_version,
                expected_revision,
                recipients_json,
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Caches the newly rotated `VaultKey` after server confirmation of
    /// `POST /v1/vaults/{vault_id}/rotate-key`.
    pub fn confirm_vault_key_rotation(
        &self,
        vault_id: &str,
        new_key_version: u32,
    ) -> Result<(), JsError> {
        self.core
            .confirm_vault_key_rotation(vault_id, new_key_version)
            .map_err(|e| JsError::new(&e))
    }

    /// Encrypts an attachment payload using the item's `ItemKey` and canonical
    /// `AttachmentAad`. Returns JSON `AttachmentUploadRequest`.
    pub fn encrypt_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        wrapped_item_key_b64: &str,
        attachment_id: &str,
        key_version: u32,
        plaintext: &[u8],
    ) -> Result<String, JsError> {
        self.core
            .encrypt_attachment(
                vault_id,
                item_id,
                wrapped_item_key_b64,
                attachment_id,
                key_version,
                plaintext,
            )
            .map_err(|e| JsError::new(&e))
    }

    /// Verifies the ciphertext SHA-256 digest and decrypts an encrypted attachment
    /// payload using the item's `ItemKey` and canonical `AttachmentAad`.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        wrapped_item_key_b64: &str,
        attachment_id: &str,
        key_version: u32,
        ciphertext_b64: &str,
        expected_sha256_b64: &str,
    ) -> Result<Vec<u8>, JsError> {
        self.core
            .decrypt_attachment(
                vault_id,
                item_id,
                wrapped_item_key_b64,
                attachment_id,
                key_version,
                ciphertext_b64,
                expected_sha256_b64,
            )
            .map_err(|e| JsError::new(&e))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use passwowld_core_crypto::{
        OpaqueServerSetup, server_login_start, server_register_finish, server_register_start,
    };

    use super::*;

    const FAST_ARGON2: &str = r#"{"memory_kib":1024,"iterations":1,"parallelism":1}"#;
    const NOW: &str = "2026-12-19T00:00:00Z";
    const NOW2: &str = "2026-12-20T00:00:00Z";

    fn setup_unlocked_client() -> (
        OpaqueServerSetup,
        ClientCore,
        String,
        SecretKey,
        Uuid,
        String,
        Vec<u8>,
        serde_json::Value,
    ) {
        let setup = OpaqueServerSetup::generate();
        let email = "alice@example.com".to_owned();
        let secret_key = SecretKey::from_bytes([0x42; 16]);
        let account_id = Uuid::now_v7();
        let salt_b64 = B64.encode([0x11u8; 16]);

        let mut client = ClientCore::default();
        let request_b64 = client
            .begin_registration(
                &email,
                "correct-horse-battery-staple",
                &secret_key.to_formatted_string(),
                &account_id.to_string(),
                &salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let response =
            server_register_start(&setup, &email, &B64.decode(&request_b64).unwrap()).unwrap();
        let finish_json = client
            .finish_registration(&B64.encode(response), "Personal", NOW)
            .unwrap();
        let finish: serde_json::Value = serde_json::from_str(&finish_json).unwrap();
        let upload = B64
            .decode(finish["registration_upload_b64"].as_str().unwrap())
            .unwrap();
        let password_file = server_register_finish(&upload).unwrap();
        (
            setup,
            client,
            email,
            secret_key,
            account_id,
            salt_b64,
            password_file,
            finish,
        )
    }

    #[test]
    fn wasm_bindings_smoke() {
        assert_eq!(vault_schema_version(), 1);
        assert_eq!(sync_protocol_version(), 1);
        let sk = generate_secret_key();
        assert!(validate_secret_key(&sk));
        assert!(!validate_secret_key("PW1-INVALID"));
    }

    #[test]
    fn register_login_unlock_and_item_roundtrip() {
        let (setup, mut client, email, secret_key, account_id, salt_b64, password_file, finish) =
            setup_unlocked_client();
        assert!(client.is_unlocked());

        let vault_json = client.create_vault("Work", NOW).unwrap();
        let vault_req: serde_json::Value = serde_json::from_str(&vault_json).unwrap();
        let envelope = serde_json::json!({
            "id": vault_req["id"],
            "key_version": 1,
            "wrapped_vault_key_b64": vault_req["wrapped_vault_key_b64"],
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": NOW,
            "deleted_at": null,
        });
        let metadata: serde_json::Value =
            serde_json::from_str(&client.decrypt_vault(&envelope.to_string()).unwrap()).unwrap();
        assert_eq!(metadata["name"], "Work");

        let item_json = client
            .create_login_item(
                vault_req["id"].as_str().unwrap(),
                vault_req["wrapped_vault_key_b64"].as_str().unwrap(),
                "GitHub",
                "octocat",
                "hunter2-example",
                "https://github.com/login",
                "",
                NOW,
            )
            .unwrap();
        let item_req: serde_json::Value = serde_json::from_str(&item_json).unwrap();
        let item_envelope = serde_json::json!({
            "id": item_req["id"],
            "vault_id": vault_req["id"],
            "key_version": 1,
            "wrapped_item_key_b64": item_req["wrapped_item_key_b64"],
            "ciphertext_b64": item_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 2,
            "updated_at": NOW,
            "deleted_at": null,
        });
        let item: serde_json::Value = serde_json::from_str(
            &client
                .decrypt_item(
                    &item_envelope.to_string(),
                    vault_req["wrapped_vault_key_b64"].as_str().unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(item["title"], "GitHub");
        assert_eq!(item["kind"]["password"], "hunter2-example");

        client.lock();
        assert!(!client.is_unlocked());
        assert!(client.decrypt_vault(&envelope.to_string()).is_err());

        let mut client2 = ClientCore::default();
        let cred_req_b64 = client2
            .begin_login(
                &email,
                "correct-horse-battery-staple",
                &secret_key.to_formatted_string(),
                &salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let (server_state, cred_response) = server_login_start(
            &setup,
            Some(&password_file),
            &email,
            &B64.decode(&cred_req_b64).unwrap(),
        )
        .unwrap();
        let finalization_b64 = client2.finish_login(&B64.encode(cred_response)).unwrap();
        server_state
            .finish(&B64.decode(&finalization_b64).unwrap())
            .unwrap();
        client2
            .unlock_with_bundle(
                &account_id.to_string(),
                finish["wrapped_account_key_b64"].as_str().unwrap(),
                1,
                finish["wrapped_identity_priv_b64"].as_str().unwrap(),
            )
            .unwrap();
        assert!(client2.is_unlocked());
        let metadata2: serde_json::Value =
            serde_json::from_str(&client2.decrypt_vault(&envelope.to_string()).unwrap()).unwrap();
        assert_eq!(metadata2["name"], "Work");
    }

    #[test]
    fn totp_and_otpauth_roundtrip() {
        let uri = "otpauth://totp/Passwowld:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Passwowld&algorithm=SHA1&digits=6&period=30";
        let parsed: serde_json::Value =
            serde_json::from_str(&parse_otpauth_uri_impl(uri).unwrap()).unwrap();
        assert_eq!(parsed["issuer"], "Passwowld");
        assert_eq!(parsed["account_name"], "alice@example.com");

        // RFC 6238 SHA1 test vector at T=59 (8 digits)
        let cfg = serde_json::json!({
            "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "algorithm": "SHA1",
            "digits": 8,
            "period": 30
        });
        let code: serde_json::Value =
            serde_json::from_str(&generate_totp_impl(&cfg.to_string(), 59.0).unwrap()).unwrap();
        assert_eq!(code["code"], "94287082");
        assert_eq!(code["remaining_seconds"], 1);
        assert_eq!(code["period"], 30);

        let raw_cfg: serde_json::Value =
            serde_json::from_str(&parse_totp_input_impl("JBSW-Y3DP EHPK 3PXP").unwrap()).unwrap();
        assert_eq!(raw_cfg["secret"], "JBSWY3DPEHPK3PXP");
        assert!(generate_totp_impl(&cfg.to_string(), -1.0).is_err());
    }

    #[test]
    fn generator_and_entropy_work() {
        let pw: serde_json::Value = serde_json::from_str(
            &generate_password_impl(
                r#"{"length":24,"uppercase":true,"lowercase":true,"digits":true,"symbols":true,"exclude_ambiguous":true}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(pw["secret"].as_str().unwrap().len(), 24);
        assert!(pw["entropy"]["bits"].as_f64().unwrap() > 80.0);

        let pp: serde_json::Value = serde_json::from_str(
            &generate_passphrase_impl(
                r#"{"word_count":5,"separator":"-","capitalize":true,"include_number":true}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let secret = pp["secret"].as_str().unwrap();
        assert!(secret.split('-').count() >= 5);

        let weak: serde_json::Value =
            serde_json::from_str(&estimate_entropy_impl("abc").unwrap()).unwrap();
        assert_eq!(weak["tier"], "weak");
    }

    #[test]
    fn search_and_url_matching_work() {
        let vault_id = Uuid::now_v7();
        let items = serde_json::json!([
            {
                "schema_version": 1,
                "id": Uuid::now_v7(),
                "vault_id": vault_id,
                "title": "GitHub",
                "favorite": false,
                "tags": ["dev"],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "octocat",
                    "email": null,
                    "password": "super-secret-value-xyz",
                    "urls": [{ "uri": "https://login.example.co.jp", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            }
        ]);
        let items_str = items.to_string();

        let matched: serde_json::Value = serde_json::from_str(
            &match_items_for_uri_impl(&items_str, "https://app.example.co.jp/home").unwrap(),
        )
        .unwrap();
        assert_eq!(matched.as_array().unwrap().len(), 1);

        let non_match: serde_json::Value = serde_json::from_str(
            &match_items_for_uri_impl(&items_str, "https://other.co.jp").unwrap(),
        )
        .unwrap();
        assert_eq!(non_match.as_array().unwrap().len(), 0);

        // Secrets excluded by default.
        let secret_miss: serde_json::Value =
            serde_json::from_str(&search_items_impl(&items_str, "super-secret", false).unwrap())
                .unwrap();
        assert!(secret_miss.as_array().unwrap().is_empty());

        let secret_hit: serde_json::Value =
            serde_json::from_str(&search_items_impl(&items_str, "super-secret", true).unwrap())
                .unwrap();
        assert_eq!(secret_hit.as_array().unwrap().len(), 1);

        let fuzzy_hit: serde_json::Value =
            serde_json::from_str(&search_items_impl(&items_str, "gthb", false).unwrap()).unwrap();
        assert_eq!(fuzzy_hit.as_array().unwrap().len(), 1);
    }

    #[test]
    fn import_export_roundtrip() {
        let vault_id = Uuid::now_v7();
        let vaults = serde_json::json!([
            {
                "schema_version": 1,
                "id": vault_id,
                "name": "Personal",
                "icon": null,
                "color": null,
                "created_at": NOW,
                "updated_at": NOW
            }
        ])
        .to_string();
        let items = serde_json::json!([
            {
                "schema_version": 1,
                "id": Uuid::now_v7(),
                "vault_id": vault_id,
                "title": "Example",
                "favorite": true,
                "tags": ["work"],
                "notes": "note",
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "alice",
                    "email": null,
                    "password": "pw!",
                    "urls": [{ "uri": "https://example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            }
        ])
        .to_string();

        let fast_kdbx = KdbxExportParams {
            memory_kib: 4_096,
            iterations: 2,
            parallelism: 1,
        };

        // Passwowld JSON
        let json_bytes = export_vault_data_impl(
            "passwowld_json",
            &vaults,
            &items,
            None,
            PwldBackupParams::default(),
            fast_kdbx,
        )
        .unwrap();
        let imported: serde_json::Value = serde_json::from_str(
            &import_vault_data_impl("passwowld_json", &json_bytes, None).unwrap(),
        )
        .unwrap();
        assert_eq!(imported["items"].as_array().unwrap().len(), 1);

        // Passwowld encrypted (.pwld) with fast params for unit test speed
        let fast = PwldBackupParams {
            memory_kib: 4_096,
            iterations: 1,
            parallelism: 1,
        };
        let pwld_bytes = export_vault_data_impl(
            "passwowld_encrypted",
            &vaults,
            &items,
            Some("backup-pw"),
            fast,
            fast_kdbx,
        )
        .unwrap();
        assert!(import_vault_data_impl("passwowld_encrypted", &pwld_bytes, Some("wrong")).is_err());
        let imported_pwld: serde_json::Value = serde_json::from_str(
            &import_vault_data_impl("passwowld_encrypted", &pwld_bytes, Some("backup-pw")).unwrap(),
        )
        .unwrap();
        assert_eq!(imported_pwld["items"][0]["title"], "Example");

        // Browser CSV
        let csv_bytes =
            export_vault_data_impl("browser_csv", &vaults, &items, None, fast, fast_kdbx).unwrap();
        let imported_csv: serde_json::Value =
            serde_json::from_str(&import_vault_data_impl("browser_csv", &csv_bytes, None).unwrap())
                .unwrap();
        assert_eq!(imported_csv["items"][0]["kind"]["username"], "alice");
    }

    #[test]
    fn password_change_rewraps_account_key_for_new_password() {
        let (setup, mut client, email, secret_key, account_id, salt_b64, password_file, _) =
            setup_unlocked_client();
        let vault_json = client.create_vault("Secrets", NOW).unwrap();
        let vault_req: serde_json::Value = serde_json::from_str(&vault_json).unwrap();
        let vault_env = serde_json::json!({
            "id": vault_req["id"],
            "key_version": 1,
            "wrapped_vault_key_b64": vault_req["wrapped_vault_key_b64"],
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": NOW,
            "deleted_at": null,
        });

        let new_salt_b64 = B64.encode([0x22u8; 16]);
        let prepare_json = serde_json::json!({
            "account_id": account_id,
            "current_account_salt_b64": salt_b64,
            "current_argon2": { "memory_kib": 1024, "iterations": 1, "parallelism": 1 },
            "new_account_salt_b64": new_salt_b64,
            "new_argon2": { "memory_kib": 1024, "iterations": 1, "parallelism": 1 },
        });
        let start_req: serde_json::Value = serde_json::from_str(
            &client
                .password_change_start(
                    &email,
                    "correct-horse-battery-staple",
                    "new-master-password-2026",
                    &secret_key.to_formatted_string(),
                    &prepare_json.to_string(),
                )
                .unwrap(),
        )
        .unwrap();

        let (server_login, cur_res) = server_login_start(
            &setup,
            Some(&password_file),
            &email,
            &B64.decode(
                start_req["current_credential_request_b64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let new_res = server_register_start(
            &setup,
            &email,
            &B64.decode(start_req["new_registration_request_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

        let start_res = serde_json::json!({
            "current_credential_response_b64": B64.encode(cur_res),
            "new_registration_response_b64": B64.encode(new_res),
        });
        let finish: serde_json::Value = serde_json::from_str(
            &client
                .password_change_finish(&start_res.to_string(), 2)
                .unwrap(),
        )
        .unwrap();
        // Version must NOT advance locally until server commit is confirmed.
        assert_eq!(client.account_key_version, Some(1));
        assert!(client.confirm_password_change(0).is_err());
        client.confirm_password_change(2).unwrap();
        assert_eq!(client.account_key_version, Some(2));
        server_login
            .finish(
                &B64.decode(
                    finish["current_credential_finalization_b64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let new_pw_file = server_register_finish(
            &B64.decode(finish["new_registration_upload_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

        // Derive with new password and verify the rewrapped AccountKey decrypts the old Vault.
        let mut client_new = ClientCore::default();
        let login_req = client_new
            .begin_login(
                &email,
                "new-master-password-2026",
                &secret_key.to_formatted_string(),
                &new_salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let (sl, login_res) = server_login_start(
            &setup,
            Some(&new_pw_file),
            &email,
            &B64.decode(&login_req).unwrap(),
        )
        .unwrap();
        let fin_b64 = client_new.finish_login(&B64.encode(login_res)).unwrap();
        sl.finish(&B64.decode(&fin_b64).unwrap()).unwrap();

        client_new
            .unlock_with_bundle(
                &account_id.to_string(),
                finish["wrapped_account_key_b64"].as_str().unwrap(),
                2,
                finish["wrapped_identity_priv_b64"].as_str().unwrap(),
            )
            .unwrap();
        assert!(client_new.is_unlocked());
        let meta: serde_json::Value =
            serde_json::from_str(&client_new.decrypt_vault(&vault_env.to_string()).unwrap())
                .unwrap();
        assert_eq!(meta["name"], "Secrets");
    }

    #[test]
    fn quick_pin_roundtrip_and_wrong_pin_rejected() {
        let (_, mut client, _, _, _, _, _, _) = setup_unlocked_client();
        let vault_json = client.create_vault("PIN Vault", NOW).unwrap();
        let vault_req: serde_json::Value = serde_json::from_str(&vault_json).unwrap();
        let vault_env = serde_json::json!({
            "id": vault_req["id"],
            "key_version": 1,
            "wrapped_vault_key_b64": vault_req["wrapped_vault_key_b64"],
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": NOW,
            "deleted_at": null,
        });

        let env_json = client
            .create_quick_pin_envelope_with_params(
                "2468",
                Argon2Json {
                    memory_kib: 1024,
                    iterations: 1,
                    parallelism: 1,
                },
            )
            .unwrap();
        client.lock();
        assert!(!client.is_unlocked());

        // Wrong PIN fails and leaves client locked.
        assert!(client.unlock_with_quick_pin("9999", &env_json).is_err());
        assert!(!client.is_unlocked());

        // Too-short PIN fails.
        assert!(client.unlock_with_quick_pin("12", &env_json).is_err());

        // Right PIN unlocks and decrypts vault.
        client.unlock_with_quick_pin("2468", &env_json).unwrap();
        assert!(client.is_unlocked());
        let meta: serde_json::Value =
            serde_json::from_str(&client.decrypt_vault(&vault_env.to_string()).unwrap()).unwrap();
        assert_eq!(meta["name"], "PIN Vault");
    }

    #[test]
    fn decrypt_item_revision_and_create_non_login_item() {
        let (_, client, _, _, _, _, _, _) = setup_unlocked_client();
        let vault_json = client.create_vault("Personal", NOW).unwrap();
        let vault_req: serde_json::Value = serde_json::from_str(&vault_json).unwrap();
        let vault_id = vault_req["id"].as_str().unwrap();
        let wvk = vault_req["wrapped_vault_key_b64"].as_str().unwrap();

        // Create a secure_note via generic create_item
        let note_input = serde_json::json!({
            "schema_version": 1,
            "id": Uuid::nil(),
            "vault_id": vault_id,
            "title": "Recovery Note v1",
            "favorite": true,
            "tags": ["important"],
            "notes": null,
            "custom_fields": [],
            "kind": { "type": "secure_note", "body_markdown": "first body" },
            "password_history": [],
            "attachments": [],
            "created_at": NOW,
            "updated_at": NOW
        });
        let rev1_req: serde_json::Value = serde_json::from_str(
            &client
                .create_item(&note_input.to_string(), wvk, NOW)
                .unwrap(),
        )
        .unwrap();
        let rev1_env = serde_json::json!({
            "id": rev1_req["id"],
            "vault_id": vault_id,
            "key_version": 1,
            "wrapped_item_key_b64": rev1_req["wrapped_item_key_b64"],
            "ciphertext_b64": rev1_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": NOW,
            "deleted_at": null,
        });
        let mut decrypted_v1: serde_json::Value =
            serde_json::from_str(&client.decrypt_item(&rev1_env.to_string(), wvk).unwrap())
                .unwrap();
        assert_eq!(decrypted_v1["title"], "Recovery Note v1");

        // Save revision 2
        decrypted_v1["title"] = serde_json::json!("Recovery Note v2");
        let _rev2_req = client
            .update_login_item(&decrypted_v1.to_string(), wvk, 1, NOW2)
            .unwrap();

        // Decrypt archived revision 1 using cached vault key (None for wrapped_vault_key_b64).
        let archive_env = serde_json::json!({
            "id": Uuid::now_v7(),
            "item_id": rev1_req["id"],
            "vault_id": vault_id,
            "revision": 1,
            "key_version": 1,
            "wrapped_item_key_b64": rev1_req["wrapped_item_key_b64"],
            "ciphertext_b64": rev1_req["ciphertext_b64"],
            "archived_at": NOW2,
        });
        let restored: serde_json::Value = serde_json::from_str(
            &client
                .decrypt_item_revision(vault_id, &archive_env.to_string(), None)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(restored["title"], "Recovery Note v1");
        assert_eq!(restored["kind"]["body_markdown"], "first body");

        // Mismatched vault_id rejected
        assert!(
            client
                .decrypt_item_revision(&Uuid::now_v7().to_string(), &archive_env.to_string(), None)
                .is_err()
        );
    }

    fn setup_named_client(email: &str, secret_byte: u8) -> (ClientCore, Uuid, serde_json::Value) {
        let setup = OpaqueServerSetup::generate();
        let secret_key = SecretKey::from_bytes([secret_byte; 16]);
        let account_id = Uuid::now_v7();
        let salt_b64 = B64.encode([secret_byte; 16]);
        let mut client = ClientCore::default();
        let req_b64 = client
            .begin_registration(
                email,
                "correct-horse-battery-staple",
                &secret_key.to_formatted_string(),
                &account_id.to_string(),
                &salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let res = server_register_start(&setup, email, &B64.decode(&req_b64).unwrap()).unwrap();
        let fin_json = client
            .finish_registration(&B64.encode(res), "Personal", NOW)
            .unwrap();
        let fin: serde_json::Value = serde_json::from_str(&fin_json).unwrap();
        (client, account_id, fin)
    }

    #[test]
    fn passkey_es256_and_eddsa_roundtrip_and_tamper_rejected() {
        for alg in ["ES256", "EdDSA"] {
            let create_req = serde_json::json!({
                "rp_id": "example.com",
                "rp_name": "Example",
                "user_handle_b64url": B64URL.encode(b"user-42"),
                "user_name": "alice@example.com",
                "challenge_b64url": B64URL.encode(b"create-challenge-12345678"),
                "origin": "https://login.example.com",
                "algorithm": alg,
                "user_verified": true,
            });
            let created: serde_json::Value =
                serde_json::from_str(&create_passkey_impl(&create_req.to_string()).unwrap())
                    .unwrap();
            let attestation = created["attestation_object_b64url"].as_str().unwrap();

            let assert_challenge = B64URL.encode(b"assert-challenge-87654321");
            let assert_req = serde_json::json!({
                "rp_id": "example.com",
                "challenge_b64url": assert_challenge,
                "origin": "https://login.example.com",
                "user_verified": true,
            });
            let signed: serde_json::Value = serde_json::from_str(
                &sign_passkey_assertion_impl(
                    &created["passkey"].to_string(),
                    &assert_req.to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(signed["passkey"]["sign_count"], 1);
            assert_eq!(signed["assertion"]["new_sign_count"], 1);

            verify_passkey_assertion_impl(
                attestation,
                "example.com",
                &assert_challenge,
                "https://login.example.com",
                &signed["assertion"].to_string(),
            )
            .unwrap();

            // Wrong origin / challenge must fail.
            assert!(
                verify_passkey_assertion_impl(
                    attestation,
                    "example.com",
                    &assert_challenge,
                    "https://evil.example.com",
                    &signed["assertion"].to_string(),
                )
                .is_err()
            );
            assert!(
                verify_passkey_assertion_impl(
                    attestation,
                    "example.com",
                    &B64URL.encode(b"other-challenge"),
                    "https://login.example.com",
                    &signed["assertion"].to_string(),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn watchtower_health_and_hibp_roundtrip() {
        let split: serde_json::Value =
            serde_json::from_str(&hibp_sha1_prefix_suffix_impl("password").unwrap()).unwrap();
        assert_eq!(split["prefix"], "5BAA6");
        let suffix = split["suffix"].as_str().unwrap();
        let body = format!("00000000000000000000000000000000000:1\r\n{suffix}:3861493\r\n");
        assert_eq!(parse_hibp_range_response(suffix, &body), 3_861_493);
        assert_eq!(
            parse_hibp_range_response("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", &body),
            0
        );

        let vault_id = Uuid::now_v7();
        let breached_id = Uuid::now_v7();
        let reused_a = Uuid::now_v7();
        let reused_b = Uuid::now_v7();
        let card_id = Uuid::now_v7();
        let items = serde_json::json!([
            {
                "schema_version": 1,
                "id": breached_id,
                "vault_id": vault_id,
                "title": "Breached",
                "favorite": false,
                "tags": [],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "a",
                    "email": null,
                    "password": "short",
                    "urls": [{ "uri": "https://a.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            },
            {
                "schema_version": 1,
                "id": reused_a,
                "vault_id": vault_id,
                "title": "Site1",
                "favorite": false,
                "tags": [],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "a",
                    "email": null,
                    "password": "VeryLong!Shared#Password2026",
                    "urls": [{ "uri": "https://s1.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            },
            {
                "schema_version": 1,
                "id": reused_b,
                "vault_id": vault_id,
                "title": "Site2",
                "favorite": false,
                "tags": [],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "b",
                    "email": null,
                    "password": "VeryLong!Shared#Password2026",
                    "urls": [{ "uri": "https://s2.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            },
            {
                "schema_version": 1,
                "id": card_id,
                "vault_id": vault_id,
                "title": "Old Card",
                "favorite": false,
                "tags": [],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "card",
                    "cardholder_name": "Alice",
                    "number": "4111111111111111",
                    "exp_month": 1,
                    "exp_year": 2025,
                    "cvv": "123",
                    "brand": "Visa",
                    "pin": null
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            }
        ]);
        let counts = serde_json::json!({ breached_id.to_string(): 42 });
        let report_json =
            analyze_vault_health_impl(&items.to_string(), NOW2, &counts.to_string()).unwrap();
        assert!(!report_json.contains("VeryLong!Shared#Password2026"));
        let report: serde_json::Value = serde_json::from_str(&report_json).unwrap();
        assert_eq!(report["summary"]["breached_count"], 1);
        assert_eq!(report["summary"]["weak_count"], 1);
        assert_eq!(report["summary"]["reused_group_count"], 1);
        assert_eq!(report["summary"]["reused_count"], 2);
        assert_eq!(report["summary"]["expired_card_count"], 1);
        assert!(report["overall_score"].as_u64().unwrap() < 100);
    }

    #[test]
    fn keepass_kdbx_export_import_roundtrip() {
        let vault_id = Uuid::now_v7();
        let vaults = serde_json::json!([
            {
                "schema_version": 1,
                "id": vault_id,
                "name": "KeePass Vault",
                "icon": null,
                "color": null,
                "created_at": NOW,
                "updated_at": NOW
            }
        ])
        .to_string();
        let items = serde_json::json!([
            {
                "schema_version": 1,
                "id": Uuid::now_v7(),
                "vault_id": vault_id,
                "title": "KDBX Login",
                "favorite": false,
                "tags": ["import"],
                "notes": "kept",
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "kpuser",
                    "email": null,
                    "password": "kdbx-password-123!",
                    "urls": [{ "uri": "https://keepass.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": NOW,
                "updated_at": NOW
            }
        ])
        .to_string();
        let fast_kdbx = KdbxExportParams {
            memory_kib: 4_096,
            iterations: 2,
            parallelism: 1,
        };
        let kdbx_bytes = export_vault_data_impl(
            "keepass_kdbx",
            &vaults,
            &items,
            Some("master-pw"),
            PwldBackupParams::default(),
            fast_kdbx,
        )
        .unwrap();
        assert!(import_vault_data_impl("kdbx", &kdbx_bytes, Some("wrong")).is_err());
        let imported: serde_json::Value = serde_json::from_str(
            &import_vault_data_impl("keepass_kdbx", &kdbx_bytes, Some("master-pw")).unwrap(),
        )
        .unwrap();
        assert_eq!(imported["items"][0]["title"], "KDBX Login");
        assert_eq!(imported["items"][0]["kind"]["username"], "kpuser");
        assert_eq!(
            imported["items"][0]["kind"]["password"],
            "kdbx-password-123!"
        );
    }

    #[test]
    fn x25519_vault_sharing_and_key_rotation_between_clients() {
        let (alice, alice_id, alice_fin) = setup_named_client("alice@example.com", 0x31);
        let (mut bob, bob_id, bob_fin) = setup_named_client("bob@example.com", 0x32);
        let (_charlie, _charlie_id, charlie_fin) = setup_named_client("charlie@example.com", 0x33);

        let alice_ed_pub = alice_fin["identity_ed25519_pub_b64"].as_str().unwrap();
        let bob_x_pub = bob_fin["identity_x25519_pub_b64"].as_str().unwrap();
        let charlie_ed_pub = charlie_fin["identity_ed25519_pub_b64"].as_str().unwrap();

        // Alice creates a vault and an item in it.
        let vault_req: serde_json::Value =
            serde_json::from_str(&alice.create_vault("Shared Team", NOW).unwrap()).unwrap();
        let vault_id = vault_req["id"].as_str().unwrap();
        let alice_vault_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": vault_req["wrapped_vault_key_b64"],
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": NOW,
            "deleted_at": null,
            "wrap_kind": "account_key",
            "granted_by_ed25519_pub_b64": null,
        });
        let alice_meta = alice.decrypt_vault(&alice_vault_env.to_string()).unwrap();

        let item_req: serde_json::Value = serde_json::from_str(
            &alice
                .create_login_item(
                    vault_id,
                    vault_req["wrapped_vault_key_b64"].as_str().unwrap(),
                    "Team DB",
                    "admin",
                    "shared-secret-pw",
                    "https://db.internal",
                    "",
                    NOW,
                )
                .unwrap(),
        )
        .unwrap();
        let item_env = serde_json::json!({
            "id": item_req["id"],
            "vault_id": vault_id,
            "key_version": 1,
            "wrapped_item_key_b64": item_req["wrapped_item_key_b64"],
            "ciphertext_b64": item_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 2,
            "updated_at": NOW,
            "deleted_at": null,
        });

        // Alice seals the v1 vault key for Bob.
        let sealed_for_bob = alice
            .seal_vault_key_for_recipient(vault_id, bob_x_pub, 1)
            .unwrap();
        let bob_vault_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": sealed_for_bob,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 3,
            "updated_at": NOW,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": alice_ed_pub,
        });

        // Wrong sender Ed25519 public key rejected.
        let bad_sender_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": sealed_for_bob,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 3,
            "updated_at": NOW,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": charlie_ed_pub,
        });
        assert!(bob.decrypt_vault(&bad_sender_env.to_string()).is_err());

        // Bob decrypts shared vault and item.
        let bob_meta: serde_json::Value =
            serde_json::from_str(&bob.decrypt_vault(&bob_vault_env.to_string()).unwrap()).unwrap();
        assert_eq!(bob_meta["name"], "Shared Team");
        let bob_item: serde_json::Value = serde_json::from_str(
            &bob.decrypt_item(&item_env.to_string(), &sealed_for_bob)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bob_item["kind"]["password"], "shared-secret-pw");

        // Alice rotates the vault key to version 2 (sharing with Bob).
        let recipients = serde_json::json!([
            { "account_id": bob_id, "identity_x25519_pub_b64": bob_x_pub }
        ]);
        let rotate_req: serde_json::Value = serde_json::from_str(
            &alice
                .prepare_vault_key_rotation(vault_id, &alice_meta, 2, 1, &recipients.to_string())
                .unwrap(),
        )
        .unwrap();
        alice.confirm_vault_key_rotation(vault_id, 2).unwrap();

        let wraps = rotate_req["member_wraps"].as_array().unwrap();
        assert_eq!(wraps.len(), 2);
        let alice_wrap = wraps
            .iter()
            .find(|w| w["account_id"].as_str().unwrap() == alice_id.to_string())
            .unwrap();
        let bob_wrap = wraps
            .iter()
            .find(|w| w["account_id"].as_str().unwrap() == bob_id.to_string())
            .unwrap();
        assert_eq!(alice_wrap["wrap_kind"], "account_key");
        assert_eq!(bob_wrap["wrap_kind"], "x25519_share");

        // Bob decrypts the rotated v2 vault envelope.
        let bob_v2_env = serde_json::json!({
            "id": vault_id,
            "key_version": 2,
            "wrapped_vault_key_b64": bob_wrap["wrapped_vault_key_b64"],
            "ciphertext_b64": rotate_req["ciphertext_b64"],
            "revision": 2,
            "sync_seq": 4,
            "updated_at": NOW2,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": alice_ed_pub,
        });
        let bob_meta_v2: serde_json::Value =
            serde_json::from_str(&bob.decrypt_vault(&bob_v2_env.to_string()).unwrap()).unwrap();
        assert_eq!(bob_meta_v2["name"], "Shared Team");

        // Locking Bob clears cached vault keys.
        bob.lock();
        assert!(
            bob.decrypt_item(&item_env.to_string(), &sealed_for_bob)
                .is_err()
        );
    }

    #[test]
    fn attachment_encrypt_decrypt_roundtrip_and_tamper_rejected() {
        let (_, client, _, _, _, _, _, _) = setup_unlocked_client();
        let vault_req: serde_json::Value =
            serde_json::from_str(&client.create_vault("Docs", NOW).unwrap()).unwrap();
        let vault_id = vault_req["id"].as_str().unwrap();
        let wvk = vault_req["wrapped_vault_key_b64"].as_str().unwrap();
        let item_req: serde_json::Value = serde_json::from_str(
            &client
                .create_login_item(vault_id, wvk, "Cloud", "alice", "pw", "", "", NOW)
                .unwrap(),
        )
        .unwrap();
        let item_id = item_req["id"].as_str().unwrap();
        let wik = item_req["wrapped_item_key_b64"].as_str().unwrap();
        let att_id = Uuid::now_v7().to_string();
        let plaintext = b"top-secret-recovery-codes.pdf-bytes";

        let upload: serde_json::Value = serde_json::from_str(
            &client
                .encrypt_attachment(vault_id, item_id, wik, &att_id, 1, plaintext)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(upload["size_bytes"], plaintext.len() as u64);
        assert_eq!(upload["key_version"], 1);
        let ct_b64 = upload["ciphertext_b64"].as_str().unwrap();
        let sha_b64 = upload["sha256_b64"].as_str().unwrap();

        let decrypted = client
            .decrypt_attachment(vault_id, item_id, wik, &att_id, 1, ct_b64, sha_b64)
            .unwrap();
        assert_eq!(decrypted, plaintext);

        // Wrong SHA-256 digest rejected.
        assert!(
            client
                .decrypt_attachment(
                    vault_id,
                    item_id,
                    wik,
                    &att_id,
                    1,
                    ct_b64,
                    &B64.encode([0xAAu8; 32]),
                )
                .is_err()
        );

        // Wrong attachment_id (AAD mismatch) rejected.
        assert!(
            client
                .decrypt_attachment(
                    vault_id,
                    item_id,
                    wik,
                    &Uuid::now_v7().to_string(),
                    1,
                    ct_b64,
                    sha_b64,
                )
                .is_err()
        );
    }

    #[test]
    fn v2_password_only_auth_recovery_key_and_session_envelope_roundtrip() {
        use passwowld_core_crypto::{
            OpaqueServerSetup, server_login_start, server_register_finish, server_register_start,
        };
        use rand_core::{OsRng, RngCore};

        let setup = OpaqueServerSetup::generate();
        let email = "v2user@example.com";
        let password = "my-strong-master-password";
        let new_password = "my-recovered-master-password";
        let recovery_key = SecretKey::generate().to_formatted_string();
        let account_id = Uuid::now_v7();
        let salt_b64 = B64.encode([0x77u8; 16]);
        let argon2_json = r#"{"memory_kib":1024,"iterations":1,"parallelism":1}"#;

        // 1. Register v2 (no Secret Key required for login; Recovery Key wraps AccountKey)
        let mut reg = ClientCore::default();
        let reg_req_b64 = reg
            .begin_registration_v2(
                email,
                password,
                &account_id.to_string(),
                &salt_b64,
                argon2_json,
                &recovery_key,
            )
            .expect("begin_registration_v2");
        let reg_resp =
            server_register_start(&setup, email, &B64.decode(&reg_req_b64).unwrap()).unwrap();
        let finish_json = reg
            .finish_registration(&B64.encode(&reg_resp), "Personal", "2026-12-22T00:00:00Z")
            .expect("finish_registration");
        let finish_val: serde_json::Value = serde_json::from_str(&finish_json).unwrap();
        assert_eq!(finish_val["kdf_version"], 2);
        let wrapped_ak = finish_val["wrapped_account_key_b64"].as_str().unwrap();
        let wrapped_id = finish_val["wrapped_identity_priv_b64"].as_str().unwrap();
        let wrapped_rec = finish_val["wrapped_account_key_recovery_b64"]
            .as_str()
            .unwrap();
        let pw_file = server_register_finish(
            &B64.decode(finish_val["registration_upload_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

        // 2. Login v2 with ONLY Email + Master Password (no Secret Key!)
        let mut login = ClientCore::default();
        let cred_req_b64 = login
            .begin_login_v2(email, password, &salt_b64, argon2_json)
            .expect("begin_login_v2");
        let (srv_state, cred_resp) = server_login_start(
            &setup,
            Some(&pw_file),
            email,
            &B64.decode(&cred_req_b64).unwrap(),
        )
        .unwrap();
        let cred_fin_b64 = login
            .finish_login(&B64.encode(&cred_resp))
            .expect("finish_login");
        srv_state
            .finish(&B64.decode(&cred_fin_b64).unwrap())
            .expect("server login finish");
        login
            .unlock_with_bundle(&account_id.to_string(), wrapped_ak, 1, wrapped_id)
            .expect("unlock_with_bundle");
        assert!(login.is_unlocked());

        // 3. Session envelope export & restore across reload
        let mut session_key = [0u8; 32];
        OsRng.fill_bytes(&mut session_key);
        let sk_b64 = B64.encode(session_key);
        let env_json = login
            .export_session_envelope(&sk_b64)
            .expect("export session");

        let mut restored = ClientCore::default();
        assert!(!restored.is_unlocked());
        let wrong_key_b64 = B64.encode([0x11u8; 32]);
        assert!(
            restored
                .restore_session_envelope(&wrong_key_b64, &env_json)
                .is_err()
        );
        restored
            .restore_session_envelope(&sk_b64, &env_json)
            .expect("restore session");
        assert!(restored.is_unlocked());

        // 4. Password recovery using PW1 Recovery Key -> new password works & unlocks AccountKey
        let mut rec_client = ClientCore::default();
        let rec_start_json = rec_client
            .begin_recovery_reset(
                email,
                new_password,
                &recovery_key,
                &account_id.to_string(),
                &salt_b64,
                argon2_json,
            )
            .expect("begin_recovery_reset");
        let rec_start: serde_json::Value = serde_json::from_str(&rec_start_json).unwrap();
        let rec_reg_resp = server_register_start(
            &setup,
            email,
            &B64.decode(rec_start["registration_request_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let rec_fin_json = rec_client
            .finish_recovery_reset(&B64.encode(&rec_reg_resp), wrapped_rec, wrapped_id, 1)
            .expect("finish_recovery_reset");
        let rec_fin: serde_json::Value = serde_json::from_str(&rec_fin_json).unwrap();
        assert_eq!(rec_fin["account_key_version"], 2);
        let new_pw_file = server_register_finish(
            &B64.decode(rec_fin["registration_upload_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

        let mut post_rec = ClientCore::default();
        let cred_req2 = post_rec
            .begin_login_v2(email, new_password, &salt_b64, argon2_json)
            .unwrap();
        let (srv2, resp2) = server_login_start(
            &setup,
            Some(&new_pw_file),
            email,
            &B64.decode(&cred_req2).unwrap(),
        )
        .unwrap();
        let fin2 = post_rec.finish_login(&B64.encode(&resp2)).unwrap();
        srv2.finish(&B64.decode(&fin2).unwrap()).unwrap();
        post_rec
            .unlock_with_bundle(
                &account_id.to_string(),
                rec_fin["wrapped_account_key_b64"].as_str().unwrap(),
                2,
                rec_fin["wrapped_identity_priv_b64"].as_str().unwrap(),
            )
            .expect("unlock after recovery");
        assert!(post_rec.is_unlocked());
    }
}
