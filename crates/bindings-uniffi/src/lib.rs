//! UniFFI bindings for Android (Kotlin + Jetpack Compose).
//!
//! Parity layer with `bindings-wasm`: all cryptographic operations, 2SKD key
//! derivation, OPAQUE flows, TOTP generation, password/passphrase generation,
//! PSL URL matching (`androidapp://` + browser URLs), fuzzy search, sync state
//! machine transitions, and import/export parsing execute exclusively in Rust.
//! No key material leaves [`PasswowldNativeClient`].

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
};
use passwowld_core_crypto::{
    AccountKey, Argon2Params, AttachmentAad, ClientLoginState, ClientRegistrationState,
    IdentityKeypair, ItemAad, ItemKey, MasterKey, OpaquePasswordKey, RECOVERY_ACCOUNT_KEY_PURPOSE,
    SESSION_SNAPSHOT_PURPOSE, SecretKey, SymmetricKey, VaultAad, VaultKey, WrapAad,
    build_emergency_kit as core_build_emergency_kit, client_login_start, client_register_start,
    compute_recovery_key_verifier, decrypt_attachment as core_decrypt_attachment,
    derive_recovery_wrapping_key, derive_root_secrets, derive_root_secrets_v2,
    encrypt_attachment as core_encrypt_attachment,
    open_shared_vault_key as core_open_shared_vault_key,
    seal_vault_key_for_recipient as core_seal_vault_key_for_recipient, sha256_digest,
    unwrap_identity_keypair, unwrap_key, wrap_identity_keypair, wrap_key,
};
use passwowld_core_sync::{
    ApplyReport, Argon2ParamsDto, EncryptedItemEnvelope, EncryptedVaultEnvelope,
    InitialVaultRequest, ItemRevisionEnvelope, ItemUpsertRequest, LoginFinishRequest,
    LoginPrepareResponse, LoginStartRequest, LoginStartResponse, PROTOCOL_VERSION_V1,
    PasswordChangeFinishRequest, PasswordChangePrepareResponse, PasswordChangeStartRequest,
    PasswordChangeStartResponse, RegisterFinishRequest, RegisterPrepareResponse,
    RegisterStartRequest, RegisterStartResponse, SyncPullResponse, SyncState, VaultCreateRequest,
};
use passwowld_core_vault::{
    ImportFormat, Item, PasskeyAssertionRequest, PasskeyAssertionResult, PasskeyCreateRequest,
    PasskeyCredential, PassphraseOptions, PasswordOptions, PwldBackupParams, SCHEMA_VERSION_V1,
    SearchOptions, TotpConfig, VaultMetadata, analyze_vault_health as vault_analyze_vault_health,
    create_passkey as vault_create_passkey, decrypt_item as vault_decrypt_item,
    decrypt_vault_metadata, encrypt_item, encrypt_vault_metadata,
    estimate_entropy as vault_estimate_entropy, export_browser_csv, export_kdbx,
    export_passwowld_json, export_pwld, generate_passphrase as vault_generate_passphrase,
    generate_password as vault_generate_password, generate_totp as vault_generate_totp,
    hibp_sha1_prefix_suffix as vault_hibp_sha1_prefix_suffix, import_bytes,
    match_items_for_uri as vault_match_items_for_uri,
    parse_hibp_range_response as vault_parse_hibp_range_response,
    parse_totp_input as vault_parse_totp_input, search_items as vault_search_items,
    sign_assertion as vault_sign_assertion, verify_assertion as vault_verify_assertion,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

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

/// Error type exported to Kotlin via UniFFI.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PasswowldUniffiError {
    #[error("invalid request: {detail}")]
    InvalidRequest { detail: String },

    #[error("invalid secret key: {detail}")]
    InvalidSecretKey { detail: String },

    #[error("invalid credentials: {detail}")]
    InvalidCredentials { detail: String },

    #[error("invalid PIN: {detail}")]
    InvalidPin { detail: String },

    #[error("locked: {detail}")]
    Locked { detail: String },

    #[error("invalid state: {detail}")]
    InvalidState { detail: String },

    #[error("crypto error: {detail}")]
    CryptoError { detail: String },

    #[error("unsupported format: {detail}")]
    UnsupportedFormat { detail: String },

    #[error("import/export error: {detail}")]
    ImportExportError { detail: String },

    #[error("internal error: {detail}")]
    InternalError { detail: String },
}

fn invalid_request(detail: impl fmt::Display) -> PasswowldUniffiError {
    PasswowldUniffiError::InvalidRequest {
        detail: detail.to_string(),
    }
}

fn crypto_err(detail: impl fmt::Display) -> PasswowldUniffiError {
    PasswowldUniffiError::CryptoError {
        detail: detail.to_string(),
    }
}

fn internal_err(detail: impl fmt::Display) -> PasswowldUniffiError {
    PasswowldUniffiError::InternalError {
        detail: detail.to_string(),
    }
}

fn to_argon2_params(dto: Argon2ParamsDto) -> Argon2Params {
    Argon2Params {
        memory_kib: dto.memory_kib,
        iterations: dto.iterations,
        parallelism: dto.parallelism,
    }
}

fn parse_salt(b64: &str) -> Result<[u8; 16], PasswowldUniffiError> {
    let bytes = B64.decode(b64).map_err(invalid_request)?;
    bytes
        .try_into()
        .map_err(|_| invalid_request("salt must be exactly 16 bytes"))
}

fn parse_bytes32(b64: &str, label: &str) -> Result<[u8; 32], PasswowldUniffiError> {
    let bytes = B64.decode(b64.trim()).map_err(invalid_request)?;
    bytes
        .try_into()
        .map_err(|_| invalid_request(format!("{label} must be exactly 32 bytes")))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_pin(pin: &str) -> Result<(), PasswowldUniffiError> {
    let len = pin.chars().count();
    if !(QUICK_PIN_MIN_LEN..=QUICK_PIN_MAX_LEN).contains(&len) {
        return Err(PasswowldUniffiError::InvalidPin {
            detail: format!(
                "PIN must be between {QUICK_PIN_MIN_LEN} and {QUICK_PIN_MAX_LEN} characters"
            ),
        });
    }
    Ok(())
}

fn derive_quick_pin_key(
    pin: &str,
    salt: &[u8; QUICK_PIN_SALT_LEN],
    params: Argon2ParamsDto,
) -> Result<SymmetricKey, PasswowldUniffiError> {
    if params.memory_kib < QUICK_PIN_MIN_MEMORY_KIB
        || params.memory_kib > QUICK_PIN_MAX_MEMORY_KIB
        || params.iterations == 0
        || params.iterations > QUICK_PIN_MAX_ITERATIONS
        || params.parallelism == 0
        || params.parallelism > QUICK_PIN_MAX_PARALLELISM
    {
        return Err(invalid_request(
            "Quick PIN Argon2 parameters out of safe bounds",
        ));
    }
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(crypto_err)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut normalized = Zeroizing::new(pin.nfkc().collect::<String>());
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    let res = argon2.hash_password_into(normalized.as_bytes(), salt, key_bytes.as_mut());
    normalized.zeroize();
    res.map_err(crypto_err)?;
    Ok(SymmetricKey::from_bytes(*key_bytes))
}

// ---------------------------------------------------------------------------
// Internal JSON wire helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UnlockBundleInput {
    account_id: Uuid,
    wrapped_account_key_b64: String,
    account_key_version: u32,
    wrapped_identity_priv_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuickPinEnvelopeJson {
    version: u32,
    account_id: Uuid,
    account_key_version: u32,
    argon2: Argon2ParamsDto,
    salt_b64: String,
    wrapped_account_key_b64: String,
    wrapped_identity_priv_b64: String,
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

#[derive(Debug, Serialize)]
struct ApplySyncPageOutput {
    state: SyncState,
    report: ApplyReport,
}

// ---------------------------------------------------------------------------
// Secret-holding state inside PasswowldNativeClient
// ---------------------------------------------------------------------------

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
    registration_id: Uuid,
    state: ClientRegistrationState,
    account_id: Uuid,
    account_salt: [u8; 16],
    kdf_version: u8,
    recovery_key: Option<SecretKey>,
    account_key: AccountKey,
    identity: IdentityKeypair,
}

struct PendingPasswordChange {
    password_change_id: Uuid,
    account_id: Uuid,
    current_opaque_key: OpaquePasswordKey,
    current_login_state: ClientLoginState,
    new_master_key: MasterKey,
    new_opaque_key: OpaquePasswordKey,
    new_registration_state: ClientRegistrationState,
}

#[derive(Default)]
struct ClientInner {
    master_key: Option<MasterKey>,
    opaque_key: Option<OpaquePasswordKey>,
    account_key: Option<AccountKey>,
    account_key_version: Option<u32>,
    identity: Option<IdentityKeypair>,
    account_id: Option<Uuid>,
    vault_keys: HashMap<Uuid, (u32, VaultKey)>,
    pending_registration: Option<PendingRegistration>,
    pending_login: Option<ClientLoginState>,
    pending_password_change: Option<PendingPasswordChange>,
    pending_recovery_reset: Option<PendingRecoveryReset>,
}

impl fmt::Debug for ClientInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientInner")
            .field("unlocked", &self.account_key.is_some())
            .field("account_id", &self.account_id)
            .field("account_key_version", &self.account_key_version)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl ClientInner {
    fn clear(&mut self) {
        self.master_key = None;
        self.opaque_key = None;
        self.account_key = None;
        self.account_key_version = None;
        self.identity = None;
        self.account_id = None;
        self.vault_keys.clear();
        self.pending_registration = None;
        self.pending_login = None;
        self.pending_password_change = None;
    }

    fn derive(
        &mut self,
        email: &str,
        master_password: &str,
        secret_key: &str,
        account_salt_b64: &str,
        argon2: Argon2ParamsDto,
    ) -> Result<(), PasswowldUniffiError> {
        let parsed_secret =
            SecretKey::parse(secret_key).map_err(|_| PasswowldUniffiError::InvalidSecretKey {
                detail: "Secret Key format or checksum is invalid".to_owned(),
            })?;
        let salt = parse_salt(account_salt_b64)?;
        let derived = derive_root_secrets(
            email,
            master_password,
            &parsed_secret,
            &salt,
            to_argon2_params(argon2),
        )
        .map_err(crypto_err)?;
        self.master_key = Some(derived.master_key.clone());
        self.opaque_key = Some(derived.opaque_password_key.clone());
        Ok(())
    }

    fn derive_v2(
        &mut self,
        email: &str,
        master_password: &str,
        account_salt_b64: &str,
        argon2: Argon2ParamsDto,
    ) -> Result<(), PasswowldUniffiError> {
        let salt = parse_salt(account_salt_b64)?;
        let derived = derive_root_secrets_v2(
            email,
            master_password,
            &salt,
            Argon2Params {
                memory_kib: argon2.memory_kib,
                iterations: argon2.iterations,
                parallelism: argon2.parallelism,
            },
        )
        .map_err(crypto_err)?;
        self.master_key = Some(derived.master_key.clone());
        self.opaque_key = Some(derived.opaque_password_key.clone());
        Ok(())
    }

    fn account_key(&self) -> Result<&AccountKey, PasswowldUniffiError> {
        self.account_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "vault is locked".to_owned(),
            })
    }

    fn build_vault(
        &mut self,
        account_key: &AccountKey,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<InitialVaultRequest, PasswowldUniffiError> {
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
        let ciphertext = encrypt_vault_metadata(&metadata, &vault_key, 1, 1).map_err(crypto_err)?;
        let wrapped_vault_key = wrap_key(
            account_key.as_symmetric(),
            vault_key.as_symmetric(),
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_id,
                key_version: 1,
            },
        )
        .map_err(crypto_err)?;
        self.vault_keys.insert(vault_id, (1, vault_key));
        Ok(InitialVaultRequest {
            id: vault_id,
            key_version: 1,
            wrapped_vault_key_b64: B64.encode(wrapped_vault_key),
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    fn unwrap_vault_key(
        &mut self,
        vault_id: Uuid,
        wrapped_vault_key_b64: &str,
        key_version: u32,
    ) -> Result<VaultKey, PasswowldUniffiError> {
        let account_key_sym = self.account_key()?.as_symmetric().clone();
        let wrapped = B64.decode(wrapped_vault_key_b64).map_err(invalid_request)?;
        let raw = unwrap_key(
            &account_key_sym,
            &wrapped,
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_id,
                key_version,
            },
        )
        .map_err(|_| crypto_err("could not unwrap vault key"))?;
        let vault_key = VaultKey::try_from_slice(raw.as_bytes()).map_err(crypto_err)?;
        self.vault_keys
            .insert(vault_id, (key_version, vault_key.clone()));
        Ok(vault_key)
    }

    fn unwrap_shared_vault_key(
        &mut self,
        vault_id: Uuid,
        wrapped_vault_key_b64: &str,
        key_version: u32,
        sender_ed25519_pub_b64: &str,
    ) -> Result<VaultKey, PasswowldUniffiError> {
        let _ = self.account_key()?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "identity keypair missing".to_owned(),
            })?;
        let sender_pub = parse_bytes32(sender_ed25519_pub_b64, "granted_by_ed25519_pub_b64")?;
        let wrapped = B64.decode(wrapped_vault_key_b64).map_err(invalid_request)?;
        let vault_key =
            core_open_shared_vault_key(identity, &sender_pub, &wrapped, vault_id, key_version)
                .map_err(|_| crypto_err("could not open shared vault key"))?;
        self.vault_keys
            .insert(vault_id, (key_version, vault_key.clone()));
        Ok(vault_key)
    }

    fn unwrap_item_key_from_cache(
        &self,
        vault_id: Uuid,
        item_id: Uuid,
        wrapped_item_key_b64: &str,
        key_version: u32,
    ) -> Result<ItemKey, PasswowldUniffiError> {
        let vault_key = self.cached_vault_key(vault_id)?;
        let wrapped = B64.decode(wrapped_item_key_b64).map_err(invalid_request)?;
        let raw_item_key = unwrap_key(
            vault_key.as_symmetric(),
            &wrapped,
            &WrapAad {
                purpose: "item_key",
                entity_id: item_id,
                key_version,
            },
        )
        .map_err(|_| crypto_err("could not unwrap item key"))?;
        ItemKey::try_from_slice(raw_item_key.as_bytes()).map_err(crypto_err)
    }

    fn cached_vault_key(&self, vault_id: Uuid) -> Result<VaultKey, PasswowldUniffiError> {
        let _ = self.account_key()?;
        self.vault_keys
            .get(&vault_id)
            .map(|(_, vk)| vk.clone())
            .ok_or_else(|| {
                crypto_err("vault key not cached; decrypt parent vault or pass wrapped_vault_key")
            })
    }

    fn encrypt_item_payload(
        &self,
        item: &Item,
        vault_key: &VaultKey,
        expected_revision: u64,
    ) -> Result<String, PasswowldUniffiError> {
        let item_key = ItemKey::generate();
        let new_revision = expected_revision + 1;
        let ciphertext = encrypt_item(item, &item_key, 1, new_revision).map_err(crypto_err)?;
        let wrapped_item_key = wrap_key(
            vault_key.as_symmetric(),
            item_key.as_symmetric(),
            &WrapAad {
                purpose: "item_key",
                entity_id: item.id,
                key_version: 1,
            },
        )
        .map_err(crypto_err)?;
        let payload = ItemUpsertRequest {
            id: item.id,
            key_version: 1,
            wrapped_item_key_b64: B64.encode(wrapped_item_key),
            ciphertext_b64: B64.encode(ciphertext),
            expected_revision,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    fn decrypt_item_with_aad(
        &self,
        vault_key: &VaultKey,
        aad: ItemAad,
        wrapped_item_key_b64: &str,
        ciphertext_b64: &str,
    ) -> Result<String, PasswowldUniffiError> {
        let wrapped_item_key = B64.decode(wrapped_item_key_b64).map_err(invalid_request)?;
        let raw_item_key = unwrap_key(
            vault_key.as_symmetric(),
            &wrapped_item_key,
            &WrapAad {
                purpose: "item_key",
                entity_id: aad.item_id,
                key_version: aad.key_version,
            },
        )
        .map_err(|_| crypto_err("could not unwrap item key"))?;
        let item_key = ItemKey::try_from_slice(raw_item_key.as_bytes()).map_err(crypto_err)?;
        let ciphertext = B64.decode(ciphertext_b64).map_err(invalid_request)?;
        let item = vault_decrypt_item(&ciphertext, &item_key, aad)
            .map_err(|_| crypto_err("could not decrypt item"))?;
        serde_json::to_string(&item).map_err(internal_err)
    }

    fn create_quick_pin_envelope_with_params(
        &self,
        pin: &str,
        argon2: Argon2ParamsDto,
    ) -> Result<String, PasswowldUniffiError> {
        validate_pin(pin)?;
        let account_key = self.account_key()?;
        let account_id = self
            .account_id
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "account id missing".to_owned(),
            })?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "identity keypair missing".to_owned(),
            })?;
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
        .map_err(crypto_err)?;
        let wrapped_identity_priv =
            wrap_identity_keypair(account_key, identity, account_id, account_key_version)
                .map_err(crypto_err)?;

        let envelope = QuickPinEnvelopeJson {
            version: QUICK_PIN_ENVELOPE_VERSION,
            account_id,
            account_key_version,
            argon2,
            salt_b64: B64.encode(salt),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
        };
        serde_json::to_string(&envelope).map_err(internal_err)
    }
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        self.clear();
    }
}

// ---------------------------------------------------------------------------
// Stateful thread-safe UniFFI object
// ---------------------------------------------------------------------------

/// Thread-safe native client holding all Passwowld key material strictly inside Rust memory.
#[derive(Debug, Default, uniffi::Object)]
pub struct PasswowldNativeClient {
    inner: Mutex<ClientInner>,
}

impl PasswowldNativeClient {
    fn lock_inner(&self) -> Result<MutexGuard<'_, ClientInner>, PasswowldUniffiError> {
        self.inner
            .lock()
            .map_err(|_| internal_err("client mutex poisoned"))
    }
}

#[uniffi::export]
impl PasswowldNativeClient {
    /// Creates a new locked native client instance.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts OPAQUE registration using `POST /v1/auth/register/prepare` response JSON.
    /// Returns `RegisterStartRequest` JSON.
    pub fn register_start(
        &self,
        email: String,
        master_password: String,
        secret_key: String,
        prepare_json: String,
    ) -> Result<String, PasswowldUniffiError> {
        let prepare: RegisterPrepareResponse =
            serde_json::from_str(&prepare_json).map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        let account_salt = parse_salt(&prepare.account_salt_b64)?;
        let recovery_key = if prepare.kdf_version == 2 {
            inner.derive_v2(
                &email,
                &master_password,
                &prepare.account_salt_b64,
                prepare.argon2,
            )?;
            if secret_key.trim().is_empty() {
                None
            } else {
                Some(SecretKey::parse(&secret_key).map_err(|e| {
                    PasswowldUniffiError::InvalidSecretKey {
                        detail: e.to_string(),
                    }
                })?)
            }
        } else {
            inner.derive(
                &email,
                &master_password,
                &secret_key,
                &prepare.account_salt_b64,
                prepare.argon2,
            )?;
            None
        };
        let opaque_key = inner
            .opaque_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "opaque key missing after derive".to_owned(),
            })?;
        let (state, request) = client_register_start(opaque_key).map_err(crypto_err)?;
        inner.pending_registration = Some(PendingRegistration {
            registration_id: prepare.registration_id,
            state,
            account_id: prepare.account_id,
            account_salt,
            kdf_version: prepare.kdf_version,
            recovery_key,
            account_key: AccountKey::generate(),
            identity: IdentityKeypair::generate(),
        });
        let payload = RegisterStartRequest {
            registration_id: prepare.registration_id,
            registration_request_b64: B64.encode(request),
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Finishes OPAQUE registration using `POST /v1/auth/register/start` response JSON.
    /// Returns `RegisterFinishRequest` JSON and transitions the client to unlocked.
    pub fn register_finish(
        &self,
        start_response_json: String,
        initial_vault_name: String,
    ) -> Result<String, PasswowldUniffiError> {
        let start_res: RegisterStartResponse =
            serde_json::from_str(&start_response_json).map_err(invalid_request)?;
        let response = B64
            .decode(&start_res.registration_response_b64)
            .map_err(invalid_request)?;
        let now = OffsetDateTime::now_utc();

        let mut inner = self.lock_inner()?;
        let pending = inner.pending_registration.take().ok_or_else(|| {
            PasswowldUniffiError::InvalidState {
                detail: "no pending registration".to_owned(),
            }
        })?;
        let master_key = inner
            .master_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "master key missing".to_owned(),
            })?;
        let opaque_key = inner
            .opaque_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "opaque key missing".to_owned(),
            })?;

        let upload = pending
            .state
            .finish(opaque_key, &response)
            .map_err(crypto_err)?;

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
        .map_err(crypto_err)?;
        let wrapped_identity_priv = wrap_identity_keypair(
            &pending.account_key,
            &pending.identity,
            pending.account_id,
            account_key_version,
        )
        .map_err(crypto_err)?;

        let initial_vault = inner.build_vault(&pending.account_key, &initial_vault_name, now)?;

        let (wrapped_account_key_recovery_b64, recovery_key_verifier_b64) =
            if let Some(ref rk) = pending.recovery_key {
                let wrap_k =
                    derive_recovery_wrapping_key(rk, pending.account_id, &pending.account_salt)
                        .map_err(crypto_err)?;
                let wrapped_rec = wrap_key(
                    wrap_k.as_symmetric(),
                    pending.account_key.as_symmetric(),
                    &WrapAad {
                        purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                        entity_id: pending.account_id,
                        key_version: account_key_version,
                    },
                )
                .map_err(crypto_err)?;
                let verifier = compute_recovery_key_verifier(rk, &pending.account_salt);
                (Some(B64.encode(wrapped_rec)), Some(B64.encode(verifier)))
            } else {
                (None, None)
            };

        let payload = RegisterFinishRequest {
            registration_id: pending.registration_id,
            registration_upload_b64: B64.encode(upload),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            account_key_version,
            identity_x25519_pub_b64: B64.encode(pending.identity.x25519_public_key()),
            identity_ed25519_pub_b64: B64.encode(pending.identity.ed25519_public_key()),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
            initial_vault,
            kdf_version: Some(pending.kdf_version),
            wrapped_account_key_recovery_b64,
            recovery_key_verifier_b64,
        };

        inner.account_key = Some(pending.account_key);
        inner.account_key_version = Some(account_key_version);
        inner.identity = Some(pending.identity);
        inner.account_id = Some(pending.account_id);
        inner.master_key = None;
        inner.opaque_key = None;

        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Starts OPAQUE login using `POST /v1/auth/login/prepare` response JSON.
    /// Returns `LoginStartRequest` JSON.
    pub fn login_start(
        &self,
        email: String,
        master_password: String,
        secret_key: String,
        prepare_json: String,
    ) -> Result<String, PasswowldUniffiError> {
        let prepare: LoginPrepareResponse =
            serde_json::from_str(&prepare_json).map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        if prepare.kdf_version == 2 {
            inner.derive_v2(
                &email,
                &master_password,
                &prepare.account_salt_b64,
                prepare.argon2,
            )?;
        } else {
            inner.derive(
                &email,
                &master_password,
                &secret_key,
                &prepare.account_salt_b64,
                prepare.argon2,
            )?;
        }
        let opaque_key = inner
            .opaque_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "opaque key missing after derive".to_owned(),
            })?;
        let (state, request) = client_login_start(opaque_key).map_err(crypto_err)?;
        inner.pending_login = Some(state);
        let payload = LoginStartRequest {
            email,
            credential_request_b64: B64.encode(request),
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Finishes OPAQUE login using `POST /v1/auth/login/start` response JSON.
    /// Returns `LoginFinishRequest` JSON.
    pub fn login_finish(
        &self,
        start_response_json: String,
        device_name: String,
    ) -> Result<String, PasswowldUniffiError> {
        let start_res: LoginStartResponse =
            serde_json::from_str(&start_response_json).map_err(invalid_request)?;
        let response = B64
            .decode(&start_res.credential_response_b64)
            .map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        let state =
            inner
                .pending_login
                .take()
                .ok_or_else(|| PasswowldUniffiError::InvalidState {
                    detail: "no pending login".to_owned(),
                })?;
        let opaque_key = inner
            .opaque_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "opaque key missing".to_owned(),
            })?;
        let (finalization, _session_key) = state.finish(opaque_key, &response).map_err(|_| {
            PasswowldUniffiError::InvalidCredentials {
                detail: "Master Password or Secret Key is incorrect".to_owned(),
            }
        })?;
        let payload = LoginFinishRequest {
            login_id: start_res.login_id,
            credential_finalization_b64: B64.encode(finalization),
            device_name,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Unwraps the account key and identity keypair from an `AuthenticatedLoginResponse` JSON bundle.
    pub fn unlock_with_bundle(
        &self,
        login_bundle_json: String,
    ) -> Result<(), PasswowldUniffiError> {
        let bundle: UnlockBundleInput =
            serde_json::from_str(&login_bundle_json).map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        let master_key = inner
            .master_key
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "master key missing; call login_start first".to_owned(),
            })?;
        let wrapped_ak = B64
            .decode(&bundle.wrapped_account_key_b64)
            .map_err(invalid_request)?;
        let raw_ak = unwrap_key(
            master_key.as_symmetric(),
            &wrapped_ak,
            &WrapAad {
                purpose: "account_key",
                entity_id: bundle.account_id,
                key_version: bundle.account_key_version,
            },
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "could not unwrap account key".to_owned(),
        })?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(|e| {
            PasswowldUniffiError::InvalidCredentials {
                detail: e.to_string(),
            }
        })?;
        let wrapped_identity = B64
            .decode(&bundle.wrapped_identity_priv_b64)
            .map_err(invalid_request)?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            bundle.account_id,
            bundle.account_key_version,
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "could not unwrap identity keypair".to_owned(),
        })?;

        inner.account_key = Some(account_key);
        inner.account_key_version = Some(bundle.account_key_version);
        inner.identity = Some(identity);
        inner.account_id = Some(bundle.account_id);
        inner.vault_keys.clear();
        inner.master_key = None;
        inner.opaque_key = None;
        Ok(())
    }

    /// Zeroizes and clears all held keys and pending auth state.
    pub fn lock(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.clear();
        }
    }

    /// Returns `true` when the client holds an unlocked `AccountKey`.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.account_key.is_some())
            .unwrap_or(false)
    }

    /// Returns the active account UUID string when unlocked, or `None` when locked.
    #[must_use]
    pub fn account_id(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.account_id.map(|id| id.to_string()))
    }

    /// Returns the active `account_key_version` when unlocked, or `0` when locked.
    #[must_use]
    pub fn account_key_version(&self) -> u32 {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.account_key_version)
            .unwrap_or(0)
    }

    /// Creates a Quick PIN-wrapped key envelope using the `quick_pin_account_key` AAD.
    pub fn create_quick_pin_envelope(&self, pin: String) -> Result<String, PasswowldUniffiError> {
        let inner = self.lock_inner()?;
        inner.create_quick_pin_envelope_with_params(
            &pin,
            Argon2ParamsDto {
                memory_kib: QUICK_PIN_DEFAULT_MEMORY_KIB,
                iterations: QUICK_PIN_DEFAULT_ITERATIONS,
                parallelism: QUICK_PIN_DEFAULT_PARALLELISM,
            },
        )
    }

    /// Unlocks the native client from a Quick PIN-wrapped envelope (`quick_pin_account_key` AAD).
    pub fn unlock_with_quick_pin(
        &self,
        pin: String,
        envelope_json: String,
    ) -> Result<(), PasswowldUniffiError> {
        validate_pin(&pin)?;
        let envelope: QuickPinEnvelopeJson =
            serde_json::from_str(&envelope_json).map_err(invalid_request)?;
        if envelope.version != QUICK_PIN_ENVELOPE_VERSION {
            return Err(invalid_request("unsupported Quick PIN envelope version"));
        }
        let salt = parse_salt(&envelope.salt_b64)?;
        let pin_key = derive_quick_pin_key(&pin, &salt, envelope.argon2)?;
        let wrapped_ak = B64
            .decode(&envelope.wrapped_account_key_b64)
            .map_err(invalid_request)?;
        let raw_ak = unwrap_key(
            &pin_key,
            &wrapped_ak,
            &WrapAad {
                purpose: QUICK_PIN_PURPOSE,
                entity_id: envelope.account_id,
                key_version: QUICK_PIN_ENVELOPE_VERSION,
            },
        )
        .map_err(|_| PasswowldUniffiError::InvalidPin {
            detail: "incorrect PIN or corrupted Quick PIN envelope".to_owned(),
        })?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(|e| {
            PasswowldUniffiError::InvalidPin {
                detail: e.to_string(),
            }
        })?;
        let wrapped_identity = B64
            .decode(&envelope.wrapped_identity_priv_b64)
            .map_err(invalid_request)?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            envelope.account_id,
            envelope.account_key_version,
        )
        .map_err(|_| PasswowldUniffiError::InvalidPin {
            detail: "could not unwrap identity keypair".to_owned(),
        })?;

        let mut inner = self.lock_inner()?;
        inner.account_key = Some(account_key);
        inner.account_key_version = Some(envelope.account_key_version);
        inner.identity = Some(identity);
        inner.account_id = Some(envelope.account_id);
        inner.vault_keys.clear();
        inner.master_key = None;
        inner.opaque_key = None;
        Ok(())
    }

    /// Starts zero-knowledge Master Password change. Returns `PasswordChangeStartRequest` JSON.
    pub fn password_change_start(
        &self,
        email: String,
        current_password: String,
        new_password: String,
        secret_key: String,
        prepare_json: String,
    ) -> Result<String, PasswowldUniffiError> {
        let prepare: PasswordChangePrepareResponse =
            serde_json::from_str(&prepare_json).map_err(invalid_request)?;
        let parsed_secret =
            SecretKey::parse(&secret_key).map_err(|_| PasswowldUniffiError::InvalidSecretKey {
                detail: "Secret Key format or checksum is invalid".to_owned(),
            })?;
        let current_salt = parse_salt(&prepare.current_account_salt_b64)?;
        let new_salt = parse_salt(&prepare.new_account_salt_b64)?;

        let mut inner = self.lock_inner()?;
        let _ = inner.account_key()?;

        let current_derived = derive_root_secrets(
            &email,
            &current_password,
            &parsed_secret,
            &current_salt,
            to_argon2_params(prepare.current_argon2),
        )
        .map_err(crypto_err)?;
        let new_derived = derive_root_secrets(
            &email,
            &new_password,
            &parsed_secret,
            &new_salt,
            to_argon2_params(prepare.new_argon2),
        )
        .map_err(crypto_err)?;

        let (current_login_state, current_request) =
            client_login_start(&current_derived.opaque_password_key).map_err(crypto_err)?;
        let (new_registration_state, new_request) =
            client_register_start(&new_derived.opaque_password_key).map_err(crypto_err)?;

        inner.pending_password_change = Some(PendingPasswordChange {
            password_change_id: prepare.password_change_id,
            account_id: prepare.account_id,
            current_opaque_key: current_derived.opaque_password_key.clone(),
            current_login_state,
            new_master_key: new_derived.master_key.clone(),
            new_opaque_key: new_derived.opaque_password_key.clone(),
            new_registration_state,
        });

        let payload = PasswordChangeStartRequest {
            password_change_id: prepare.password_change_id,
            current_credential_request_b64: B64.encode(current_request),
            new_registration_request_b64: B64.encode(new_request),
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Finishes zero-knowledge Master Password change and returns `PasswordChangeFinishRequest` JSON.
    /// Does NOT bump the local `account_key_version` until [`Self::confirm_password_change`] is called.
    pub fn password_change_finish(
        &self,
        start_response_json: String,
        new_account_key_version: u32,
    ) -> Result<String, PasswowldUniffiError> {
        let start: PasswordChangeStartResponse =
            serde_json::from_str(&start_response_json).map_err(invalid_request)?;
        let current_response = B64
            .decode(&start.current_credential_response_b64)
            .map_err(invalid_request)?;
        let new_response = B64
            .decode(&start.new_registration_response_b64)
            .map_err(invalid_request)?;

        let mut inner = self.lock_inner()?;
        let pending = inner.pending_password_change.take().ok_or_else(|| {
            PasswowldUniffiError::InvalidState {
                detail: "no pending password change".to_owned(),
            }
        })?;
        let account_key = inner.account_key()?;
        let identity = inner
            .identity
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "identity keypair missing".to_owned(),
            })?;

        let (current_finalization, _session_key) = pending
            .current_login_state
            .finish(&pending.current_opaque_key, &current_response)
            .map_err(|_| PasswowldUniffiError::InvalidCredentials {
                detail: "current Master Password or Secret Key is incorrect".to_owned(),
            })?;
        let new_upload = pending
            .new_registration_state
            .finish(&pending.new_opaque_key, &new_response)
            .map_err(crypto_err)?;

        let wrapped_account_key = wrap_key(
            pending.new_master_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: "account_key",
                entity_id: pending.account_id,
                key_version: new_account_key_version,
            },
        )
        .map_err(crypto_err)?;
        let wrapped_identity_priv = wrap_identity_keypair(
            account_key,
            identity,
            pending.account_id,
            new_account_key_version,
        )
        .map_err(crypto_err)?;

        let payload = PasswordChangeFinishRequest {
            password_change_id: pending.password_change_id,
            current_credential_finalization_b64: B64.encode(current_finalization),
            new_registration_upload_b64: B64.encode(new_upload),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
            account_key_version: new_account_key_version,
            new_kdf_version: Some(2),
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Commits the new `account_key_version` locally after server confirmation.
    pub fn confirm_password_change(&self, new_version: u32) -> Result<(), PasswowldUniffiError> {
        let mut inner = self.lock_inner()?;
        let _ = inner.account_key()?;
        if new_version == 0 {
            return Err(invalid_request("account_key_version must be >= 1"));
        }
        inner.account_key_version = Some(new_version);
        Ok(())
    }

    /// Wraps the unlocked account + identity keys into an encrypted session
    /// snapshot using a 32-byte platform Keystore-protected session key.
    pub fn export_session_envelope(
        &self,
        session_key_b64: String,
    ) -> Result<String, PasswowldUniffiError> {
        let raw_key = B64
            .decode(session_key_b64.trim())
            .map_err(invalid_request)?;
        let key_bytes: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| invalid_request("session_key_b64 must be 32 bytes"))?;
        let session_key = SymmetricKey::from_bytes(key_bytes);
        let inner = self.lock_inner()?;
        let account_key = inner.account_key()?;
        let account_id = inner
            .account_id
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "account id missing".to_owned(),
            })?;
        let identity = inner
            .identity
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "identity keypair missing".to_owned(),
            })?;
        let account_key_version = inner.account_key_version.unwrap_or(1);

        let wrapped_account_key = wrap_key(
            &session_key,
            account_key.as_symmetric(),
            &WrapAad {
                purpose: SESSION_SNAPSHOT_PURPOSE,
                entity_id: account_id,
                key_version: SESSION_ENVELOPE_VERSION,
            },
        )
        .map_err(crypto_err)?;
        let wrapped_identity_priv =
            wrap_identity_keypair(account_key, identity, account_id, account_key_version)
                .map_err(crypto_err)?;

        let envelope = SessionEnvelopeJson {
            version: SESSION_ENVELOPE_VERSION,
            account_id,
            account_key_version,
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
        };
        serde_json::to_string(&envelope).map_err(internal_err)
    }

    /// Restores the unlocked key store from a session envelope previously
    /// exported via `export_session_envelope`.
    pub fn restore_session_envelope(
        &self,
        session_key_b64: String,
        envelope_json: String,
    ) -> Result<(), PasswowldUniffiError> {
        let raw_key = B64
            .decode(session_key_b64.trim())
            .map_err(invalid_request)?;
        let key_bytes: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| invalid_request("session_key_b64 must be 32 bytes"))?;
        let session_key = SymmetricKey::from_bytes(key_bytes);
        let envelope: SessionEnvelopeJson =
            serde_json::from_str(&envelope_json).map_err(invalid_request)?;
        if envelope.version != SESSION_ENVELOPE_VERSION {
            return Err(invalid_request("unsupported session envelope version"));
        }
        let wrapped_ak = B64
            .decode(&envelope.wrapped_account_key_b64)
            .map_err(invalid_request)?;
        let raw_ak = unwrap_key(
            &session_key,
            &wrapped_ak,
            &WrapAad {
                purpose: SESSION_SNAPSHOT_PURPOSE,
                entity_id: envelope.account_id,
                key_version: SESSION_ENVELOPE_VERSION,
            },
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "could not unwrap session envelope".to_owned(),
        })?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(crypto_err)?;
        let wrapped_identity = B64
            .decode(&envelope.wrapped_identity_priv_b64)
            .map_err(invalid_request)?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            envelope.account_id,
            envelope.account_key_version,
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "could not unwrap identity keypair".to_owned(),
        })?;

        let mut inner = self.lock_inner()?;
        inner.account_key = Some(account_key);
        inner.account_key_version = Some(envelope.account_key_version);
        inner.identity = Some(identity);
        inner.account_id = Some(envelope.account_id);
        inner.vault_keys.clear();
        inner.master_key = None;
        inner.opaque_key = None;
        Ok(())
    }

    /// Wraps the current Account Key under a PW1 Recovery Key for upload to
    /// `PUT /v1/auth/recovery-key`.
    pub fn create_recovery_key_bundle(
        &self,
        recovery_key: String,
        account_salt_b64: String,
    ) -> Result<String, PasswowldUniffiError> {
        let parsed = SecretKey::parse(&recovery_key).map_err(|e| {
            PasswowldUniffiError::InvalidSecretKey {
                detail: e.to_string(),
            }
        })?;
        let salt = parse_salt(&account_salt_b64)?;
        let inner = self.lock_inner()?;
        let account_key = inner.account_key()?;
        let account_id = inner
            .account_id
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "account id missing".to_owned(),
            })?;
        let account_key_version = inner.account_key_version.unwrap_or(1);
        let wrap_k =
            derive_recovery_wrapping_key(&parsed, account_id, &salt).map_err(crypto_err)?;
        let wrapped = wrap_key(
            wrap_k.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: account_id,
                key_version: account_key_version,
            },
        )
        .map_err(crypto_err)?;
        let verifier = compute_recovery_key_verifier(&parsed, &salt);
        let payload = RecoveryKeyBundleJson {
            wrapped_account_key_recovery_b64: B64.encode(wrapped),
            recovery_key_verifier_b64: B64.encode(verifier),
            account_key_version,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Starts zero-knowledge password recovery using a PW1 Recovery Key.
    pub fn begin_recovery_reset(
        &self,
        email: String,
        new_master_password: String,
        recovery_key: String,
        account_id: String,
        account_salt_b64: String,
        argon2_json: String,
    ) -> Result<String, PasswowldUniffiError> {
        let account_id = Uuid::parse_str(&account_id).map_err(invalid_request)?;
        let account_salt = parse_salt(&account_salt_b64)?;
        let parsed_rk = SecretKey::parse(&recovery_key).map_err(|e| {
            PasswowldUniffiError::InvalidSecretKey {
                detail: e.to_string(),
            }
        })?;
        let argon2: Argon2ParamsDto =
            serde_json::from_str(&argon2_json).map_err(invalid_request)?;
        let new_derived = derive_root_secrets_v2(
            &email,
            &new_master_password,
            &account_salt,
            Argon2Params {
                memory_kib: argon2.memory_kib,
                iterations: argon2.iterations,
                parallelism: argon2.parallelism,
            },
        )
        .map_err(crypto_err)?;
        let (registration_state, registration_request) =
            client_register_start(&new_derived.opaque_password_key).map_err(crypto_err)?;
        let verifier = compute_recovery_key_verifier(&parsed_rk, &account_salt);

        let mut inner = self.lock_inner()?;
        inner.pending_recovery_reset = Some(PendingRecoveryReset {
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
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Completes zero-knowledge password recovery by unwrapping the Account Key
    /// with the PW1 Recovery Key and re-wrapping it under the new Master Password.
    pub fn finish_recovery_reset(
        &self,
        registration_response_b64: String,
        wrapped_account_key_recovery_b64: String,
        wrapped_identity_priv_b64: String,
        current_account_key_version: u32,
    ) -> Result<String, PasswowldUniffiError> {
        let response = B64
            .decode(registration_response_b64.trim())
            .map_err(invalid_request)?;
        let wrapped_rec = B64
            .decode(wrapped_account_key_recovery_b64.trim())
            .map_err(invalid_request)?;
        let wrapped_identity = B64
            .decode(wrapped_identity_priv_b64.trim())
            .map_err(invalid_request)?;

        let mut inner = self.lock_inner()?;
        let pending = inner.pending_recovery_reset.take().ok_or_else(|| {
            PasswowldUniffiError::InvalidState {
                detail: "no pending recovery reset".to_owned(),
            }
        })?;

        let rec_wrap_key = derive_recovery_wrapping_key(
            &pending.recovery_key,
            pending.account_id,
            &pending.account_salt,
        )
        .map_err(crypto_err)?;
        let raw_ak = unwrap_key(
            rec_wrap_key.as_symmetric(),
            &wrapped_rec,
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: pending.account_id,
                key_version: current_account_key_version,
            },
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "Recovery Key could not unwrap Account Key".to_owned(),
        })?;
        let account_key = AccountKey::try_from_slice(raw_ak.as_bytes()).map_err(crypto_err)?;
        let identity = unwrap_identity_keypair(
            &account_key,
            &wrapped_identity,
            pending.account_id,
            current_account_key_version,
        )
        .map_err(|_| PasswowldUniffiError::InvalidCredentials {
            detail: "could not unwrap identity keypair".to_owned(),
        })?;

        let new_version = current_account_key_version.saturating_add(1);
        let registration_upload = pending
            .registration_state
            .finish(&pending.new_opaque_key, &response)
            .map_err(crypto_err)?;
        let new_wrapped_ak = wrap_key(
            pending.new_master_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: "account_key",
                entity_id: pending.account_id,
                key_version: new_version,
            },
        )
        .map_err(crypto_err)?;
        let new_wrapped_identity =
            wrap_identity_keypair(&account_key, &identity, pending.account_id, new_version)
                .map_err(crypto_err)?;
        let new_wrapped_rec = wrap_key(
            rec_wrap_key.as_symmetric(),
            account_key.as_symmetric(),
            &WrapAad {
                purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
                entity_id: pending.account_id,
                key_version: new_version,
            },
        )
        .map_err(crypto_err)?;
        let verifier = compute_recovery_key_verifier(&pending.recovery_key, &pending.account_salt);

        let payload = RecoveryFinishJson {
            registration_upload_b64: B64.encode(registration_upload),
            wrapped_account_key_b64: B64.encode(new_wrapped_ak),
            wrapped_identity_priv_b64: B64.encode(new_wrapped_identity),
            wrapped_account_key_recovery_b64: B64.encode(new_wrapped_rec),
            recovery_key_verifier_b64: B64.encode(verifier),
            account_key_version: new_version,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Creates a new encrypted Vault and returns `VaultCreateRequest` JSON.
    pub fn create_vault(&self, name: String) -> Result<String, PasswowldUniffiError> {
        let now = OffsetDateTime::now_utc();
        let mut inner = self.lock_inner()?;
        let account_key = inner.account_key()?.clone();
        let vault = inner.build_vault(&account_key, &name, now)?;
        let payload = VaultCreateRequest {
            id: vault.id,
            key_version: vault.key_version,
            wrapped_vault_key_b64: vault.wrapped_vault_key_b64,
            ciphertext_b64: vault.ciphertext_b64,
            expected_revision: 0,
        };
        serde_json::to_string(&payload).map_err(internal_err)
    }

    /// Decrypts an `EncryptedVaultEnvelope` JSON and caches its `VaultKey`.
    /// Supports both `account_key` and `x25519_share` (with `granted_by_ed25519_pub_b64`).
    pub fn decrypt_vault(&self, envelope_json: String) -> Result<String, PasswowldUniffiError> {
        let envelope: EncryptedVaultEnvelope =
            serde_json::from_str(&envelope_json).map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        let vault_key = match envelope.wrap_kind.as_str() {
            "account_key" => inner.unwrap_vault_key(
                envelope.id,
                &envelope.wrapped_vault_key_b64,
                envelope.key_version,
            )?,
            "x25519_share" => {
                let sender_ed25519_pub_b64 = envelope
                    .granted_by_ed25519_pub_b64
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        invalid_request(
                            "granted_by_ed25519_pub_b64 is required for x25519_share vault",
                        )
                    })?;
                inner.unwrap_shared_vault_key(
                    envelope.id,
                    &envelope.wrapped_vault_key_b64,
                    envelope.key_version,
                    sender_ed25519_pub_b64,
                )?
            }
            other => {
                return Err(invalid_request(format!(
                    "unsupported vault wrap_kind '{other}'"
                )));
            }
        };
        let ciphertext = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(invalid_request)?;
        let metadata = decrypt_vault_metadata(
            &ciphertext,
            &vault_key,
            VaultAad {
                vault_id: envelope.id,
                key_version: envelope.key_version,
                revision: envelope.revision,
            },
        )
        .map_err(|_| crypto_err("could not decrypt vault metadata"))?;
        serde_json::to_string(&metadata).map_err(internal_err)
    }

    /// Seals a cached `VaultKey` for a recipient's X25519 public key using the
    /// unlocked account's Ed25519 identity signature. Returns base64 envelope.
    pub fn seal_vault_key_for_recipient(
        &self,
        vault_id: String,
        recipient_x25519_pub_b64: String,
        key_version: u32,
    ) -> Result<String, PasswowldUniffiError> {
        let vault_uuid = Uuid::parse_str(&vault_id).map_err(invalid_request)?;
        let recipient_pub = parse_bytes32(&recipient_x25519_pub_b64, "recipient_x25519_pub_b64")?;
        if key_version == 0 {
            return Err(invalid_request("key_version must be >= 1"));
        }
        let inner = self.lock_inner()?;
        let _ = inner.account_key()?;
        let identity = inner
            .identity
            .as_ref()
            .ok_or_else(|| PasswowldUniffiError::Locked {
                detail: "identity keypair missing".to_owned(),
            })?;
        let vault_key = inner.cached_vault_key(vault_uuid)?;
        let envelope = core_seal_vault_key_for_recipient(
            identity,
            &recipient_pub,
            &vault_key,
            vault_uuid,
            key_version,
        )
        .map_err(crypto_err)?;
        Ok(B64.encode(envelope))
    }

    /// Encrypts an item file attachment with `ItemKey` and canonical `AttachmentAad`.
    /// Returns JSON `{ ciphertext_b64, sha256_b64, size_bytes }`.
    pub fn encrypt_attachment(
        &self,
        vault_id: String,
        item_id: String,
        wrapped_item_key_b64: String,
        attachment_id: String,
        key_version: u32,
        plaintext: Vec<u8>,
    ) -> Result<String, PasswowldUniffiError> {
        let vault_uuid = Uuid::parse_str(&vault_id).map_err(invalid_request)?;
        let item_uuid = Uuid::parse_str(&item_id).map_err(invalid_request)?;
        let attachment_uuid = Uuid::parse_str(&attachment_id).map_err(invalid_request)?;
        if key_version == 0 {
            return Err(invalid_request("key_version must be >= 1"));
        }
        let inner = self.lock_inner()?;
        let item_key =
            inner.unwrap_item_key_from_cache(vault_uuid, item_uuid, &wrapped_item_key_b64, 1)?;
        let aad = AttachmentAad {
            vault_id: vault_uuid,
            item_id: item_uuid,
            attachment_id: attachment_uuid,
            key_version,
        };
        let ciphertext =
            core_encrypt_attachment(&item_key, &aad, &plaintext).map_err(crypto_err)?;
        let digest = sha256_digest(&ciphertext);
        let json = serde_json::json!({
            "ciphertext_b64": B64.encode(&ciphertext),
            "sha256_b64": B64.encode(digest),
            "size_bytes": plaintext.len() as u64,
        });
        Ok(json.to_string())
    }

    /// Verifies the ciphertext SHA-256 digest and decrypts an item file attachment.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_attachment(
        &self,
        vault_id: String,
        item_id: String,
        wrapped_item_key_b64: String,
        attachment_id: String,
        key_version: u32,
        ciphertext_b64: String,
        expected_sha256_b64: String,
    ) -> Result<Vec<u8>, PasswowldUniffiError> {
        let vault_uuid = Uuid::parse_str(&vault_id).map_err(invalid_request)?;
        let item_uuid = Uuid::parse_str(&item_id).map_err(invalid_request)?;
        let attachment_uuid = Uuid::parse_str(&attachment_id).map_err(invalid_request)?;
        if key_version == 0 {
            return Err(invalid_request("key_version must be >= 1"));
        }
        let ciphertext = B64.decode(ciphertext_b64.trim()).map_err(invalid_request)?;
        let expected_sha256 = parse_bytes32(&expected_sha256_b64, "expected_sha256_b64")?;
        let actual_sha256 = sha256_digest(&ciphertext);
        if !constant_time_eq_32(&actual_sha256, &expected_sha256) {
            return Err(crypto_err("attachment SHA-256 digest mismatch"));
        }
        let inner = self.lock_inner()?;
        let item_key =
            inner.unwrap_item_key_from_cache(vault_uuid, item_uuid, &wrapped_item_key_b64, 1)?;
        let aad = AttachmentAad {
            vault_id: vault_uuid,
            item_id: item_uuid,
            attachment_id: attachment_uuid,
            key_version,
        };
        let plaintext = core_decrypt_attachment(&item_key, &aad, &ciphertext)
            .map_err(|_| crypto_err("could not decrypt attachment"))?;
        Ok(plaintext.to_vec())
    }

    /// Encrypts a new `Item` (any of the 6 item kinds) and returns `ItemUpsertRequest` JSON.
    /// Assigns a fresh UUIDv7 if `id` is nil.
    pub fn create_item(
        &self,
        item_json: String,
        wrapped_vault_key_b64: String,
    ) -> Result<String, PasswowldUniffiError> {
        let mut item: Item = serde_json::from_str(&item_json).map_err(invalid_request)?;
        let now = OffsetDateTime::now_utc();
        if item.id.is_nil() {
            item.id = Uuid::now_v7();
        }
        item.schema_version = SCHEMA_VERSION_V1;
        item.created_at = now;
        item.updated_at = now;
        let mut inner = self.lock_inner()?;
        let vault_key = inner.unwrap_vault_key(item.vault_id, &wrapped_vault_key_b64, 1)?;
        inner.encrypt_item_payload(&item, &vault_key, 0)
    }

    /// Encrypts an updated `Item` bound to `expected_revision + 1` and returns `ItemUpsertRequest` JSON.
    pub fn encrypt_item_update(
        &self,
        item_json: String,
        wrapped_vault_key_b64: String,
        expected_revision: u64,
    ) -> Result<String, PasswowldUniffiError> {
        let mut item: Item = serde_json::from_str(&item_json).map_err(invalid_request)?;
        item.schema_version = SCHEMA_VERSION_V1;
        item.updated_at = OffsetDateTime::now_utc();
        let mut inner = self.lock_inner()?;
        let vault_key = inner.unwrap_vault_key(item.vault_id, &wrapped_vault_key_b64, 1)?;
        inner.encrypt_item_payload(&item, &vault_key, expected_revision)
    }

    /// Decrypts an `EncryptedItemEnvelope` JSON into a plaintext `Item` JSON string.
    pub fn decrypt_item(
        &self,
        envelope_json: String,
        wrapped_vault_key_b64: String,
    ) -> Result<String, PasswowldUniffiError> {
        let envelope: EncryptedItemEnvelope =
            serde_json::from_str(&envelope_json).map_err(invalid_request)?;
        let mut inner = self.lock_inner()?;
        let vault_key = inner.unwrap_vault_key(envelope.vault_id, &wrapped_vault_key_b64, 1)?;
        inner.decrypt_item_with_aad(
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

    /// Decrypts an archived `ItemRevisionEnvelope` JSON using either the cached vault key
    /// or an explicit `wrapped_vault_key_b64`.
    pub fn decrypt_item_revision(
        &self,
        vault_id: String,
        revision_envelope_json: String,
        wrapped_vault_key_b64: Option<String>,
    ) -> Result<String, PasswowldUniffiError> {
        let vault_uuid = Uuid::parse_str(&vault_id).map_err(invalid_request)?;
        let envelope: ItemRevisionEnvelope =
            serde_json::from_str(&revision_envelope_json).map_err(invalid_request)?;
        if envelope.vault_id != vault_uuid {
            return Err(invalid_request("revision envelope vault_id mismatch"));
        }
        let mut inner = self.lock_inner()?;
        let vault_key = match wrapped_vault_key_b64.as_deref().filter(|s| !s.is_empty()) {
            Some(wk) => inner.unwrap_vault_key(vault_uuid, wk, 1)?,
            None => inner.cached_vault_key(vault_uuid)?,
        };
        inner.decrypt_item_with_aad(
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

    /// Applies one `GET /v1/sync` page to a serialized `SyncState` using `core-sync`.
    /// Passing an empty `state_json` starts from [`SyncState::new()`].
    /// Returns JSON `{ state, report }`.
    pub fn apply_sync_page(
        &self,
        state_json: String,
        pull_response_json: String,
    ) -> Result<String, PasswowldUniffiError> {
        let mut state: SyncState = if state_json.trim().is_empty() {
            SyncState::new()
        } else {
            serde_json::from_str(&state_json).map_err(invalid_request)?
        };
        let response: SyncPullResponse =
            serde_json::from_str(&pull_response_json).map_err(invalid_request)?;
        let report = state.apply_sync_response(&response);
        let output = ApplySyncPageOutput { state, report };
        serde_json::to_string(&output).map_err(internal_err)
    }
}

// ---------------------------------------------------------------------------
// Top-level stateless utility exports
// ---------------------------------------------------------------------------

/// Returns the supported vault payload schema version.
#[uniffi::export]
#[must_use]
pub fn vault_schema_version() -> u32 {
    SCHEMA_VERSION_V1
}

/// Returns the supported sync protocol version.
#[uniffi::export]
#[must_use]
pub fn sync_protocol_version() -> u32 {
    PROTOCOL_VERSION_V1
}

/// Generates a new 1Password-style formatted 128-bit Secret Key (`PW1-...`).
#[uniffi::export]
#[must_use]
pub fn generate_secret_key() -> String {
    SecretKey::generate().to_formatted_string()
}

/// Validates a formatted Secret Key string.
#[uniffi::export]
#[must_use]
pub fn validate_secret_key(input: String) -> bool {
    SecretKey::parse(&input).is_ok()
}

/// Builds the Emergency Kit payload JSON (`server_url`, `email`, `secret_key`, `setup_uri`).
#[uniffi::export]
pub fn build_emergency_kit(
    server_url: String,
    email: String,
    secret_key: String,
) -> Result<String, PasswowldUniffiError> {
    let parsed =
        SecretKey::parse(&secret_key).map_err(|_| PasswowldUniffiError::InvalidSecretKey {
            detail: "Secret Key format or checksum is invalid".to_owned(),
        })?;
    let kit = core_build_emergency_kit(&server_url, &email, &parsed).map_err(invalid_request)?;
    let json = serde_json::json!({
        "server_url": kit.server_url,
        "email": kit.email,
        "secret_key": kit.secret_key,
        "setup_uri": kit.setup_uri,
    });
    Ok(json.to_string())
}

/// Generates an RFC 6238 TOTP code. Returns JSON `{ code, remaining_seconds, period }`.
#[uniffi::export]
pub fn generate_totp(
    config_json: String,
    unix_seconds: u64,
) -> Result<String, PasswowldUniffiError> {
    let config: TotpConfig = serde_json::from_str(&config_json).map_err(invalid_request)?;
    let totp = vault_generate_totp(&config, unix_seconds).map_err(invalid_request)?;
    let json = serde_json::json!({
        "code": totp.code,
        "remaining_seconds": totp.remaining_seconds,
        "period": totp.period,
    });
    Ok(json.to_string())
}

/// Parses either an `otpauth://` URI or a raw Base32 secret. Returns JSON `TotpConfig`.
#[uniffi::export]
pub fn parse_totp_input(input: String) -> Result<String, PasswowldUniffiError> {
    let config = vault_parse_totp_input(&input).map_err(invalid_request)?;
    serde_json::to_string(&config).map_err(internal_err)
}

/// Generates a CSPRNG password. Returns JSON `{ secret, entropy }`.
#[uniffi::export]
pub fn generate_password(options_json: String) -> Result<String, PasswowldUniffiError> {
    let input: PasswordOptionsInput =
        serde_json::from_str(&options_json).map_err(invalid_request)?;
    let opts = PasswordOptions {
        length: input.length,
        uppercase: input.uppercase,
        lowercase: input.lowercase,
        digits: input.digits,
        symbols: input.symbols,
        exclude_ambiguous: input.exclude_ambiguous,
        custom_symbols: input.custom_symbols,
    };
    let generated = vault_generate_password(&opts).map_err(invalid_request)?;
    let json = serde_json::json!({
        "secret": generated.value,
        "entropy": generated.entropy,
    });
    Ok(json.to_string())
}

/// Generates a diceware passphrase. Returns JSON `{ secret, entropy }`.
#[uniffi::export]
pub fn generate_passphrase(options_json: String) -> Result<String, PasswowldUniffiError> {
    let input: PassphraseOptionsInput =
        serde_json::from_str(&options_json).map_err(invalid_request)?;
    let opts = PassphraseOptions {
        word_count: input.word_count,
        separator: input.separator,
        capitalize: input.capitalize,
        include_number: input.include_number,
    };
    let generated = vault_generate_passphrase(&opts).map_err(invalid_request)?;
    let json = serde_json::json!({
        "secret": generated.value,
        "entropy": generated.entropy,
    });
    Ok(json.to_string())
}

/// Estimates password or passphrase entropy. Returns JSON `EntropyReport`.
#[uniffi::export]
pub fn estimate_entropy(password: String) -> Result<String, PasswowldUniffiError> {
    let report = vault_estimate_entropy(&password);
    serde_json::to_string(&report).map_err(internal_err)
}

/// Matches decrypted login items against `target_uri` (supports `androidapp://` + PSL browser URLs).
#[uniffi::export]
pub fn match_items_for_uri(
    items_json: String,
    target_uri: String,
) -> Result<String, PasswowldUniffiError> {
    let items: Vec<Item> = serde_json::from_str(&items_json).map_err(invalid_request)?;
    let matched = vault_match_items_for_uri(&items, &target_uri);
    serde_json::to_string(&matched).map_err(internal_err)
}

/// Runs ranked fuzzy search over decrypted items. Secrets are excluded unless `include_secrets` is true.
#[uniffi::export]
pub fn search_items(
    items_json: String,
    query: String,
    include_secrets: bool,
) -> Result<String, PasswowldUniffiError> {
    let items: Vec<Item> = serde_json::from_str(&items_json).map_err(invalid_request)?;
    let hits = vault_search_items(
        &items,
        &query,
        &SearchOptions {
            include_secrets,
            ..Default::default()
        },
    );
    serde_json::to_string(&hits).map_err(internal_err)
}

fn parse_import_format(format: &str) -> Result<ImportFormat, PasswowldUniffiError> {
    match format.trim() {
        "passwowld_encrypted" => Ok(ImportFormat::PasswowldEncrypted),
        "passwowld_json" => Ok(ImportFormat::PasswowldJson),
        "browser_csv" => Ok(ImportFormat::BrowserCsv),
        "onepassword_1pux" => Ok(ImportFormat::OnePassword1pux),
        "bitwarden_json" => Ok(ImportFormat::BitwardenJson),
        "proton_pass" | "proton_pass_json" => Ok(ImportFormat::ProtonPassJson),
        "keepass_kdbx" | "kdbx" => Ok(ImportFormat::KeePassKdbx),
        other => Err(PasswowldUniffiError::UnsupportedFormat {
            detail: format!("unsupported import format '{other}'"),
        }),
    }
}

/// Imports vault data from `passwowld_encrypted`, `passwowld_json`, `browser_csv`,
/// `onepassword_1pux`, `bitwarden_json`, `proton_pass` / `proton_pass_json`,
/// or `keepass_kdbx` / `kdbx`.
/// Returns JSON `ImportResult`.
#[uniffi::export]
pub fn import_vault_data(
    format: String,
    data: Vec<u8>,
    password: Option<String>,
) -> Result<String, PasswowldUniffiError> {
    let parsed_format = parse_import_format(&format)?;
    let result = import_bytes(parsed_format, &data, password.as_deref()).map_err(|e| {
        PasswowldUniffiError::ImportExportError {
            detail: e.to_string(),
        }
    })?;
    serde_json::to_string(&result).map_err(internal_err)
}

/// Exports vault data to `passwowld_encrypted` (`.pwld`), `passwowld_json` (`.json`),
/// `browser_csv` (`.csv`), or `keepass_kdbx` / `kdbx` (`.kdbx`).
#[uniffi::export]
pub fn export_vault_data(
    format: String,
    vaults_json: String,
    items_json: String,
    password: Option<String>,
) -> Result<Vec<u8>, PasswowldUniffiError> {
    let vaults: Vec<VaultMetadata> = serde_json::from_str(&vaults_json).map_err(invalid_request)?;
    let items: Vec<Item> = serde_json::from_str(&items_json).map_err(invalid_request)?;
    match format.trim() {
        "passwowld_encrypted" => {
            let pw = password
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    invalid_request("password is required for passwowld_encrypted export")
                })?;
            export_pwld(&vaults, &items, pw, PwldBackupParams::default()).map_err(|e| {
                PasswowldUniffiError::ImportExportError {
                    detail: e.to_string(),
                }
            })
        }
        "passwowld_json" => export_passwowld_json(&vaults, &items).map_err(|e| {
            PasswowldUniffiError::ImportExportError {
                detail: e.to_string(),
            }
        }),
        "browser_csv" => {
            export_browser_csv(&items).map_err(|e| PasswowldUniffiError::ImportExportError {
                detail: e.to_string(),
            })
        }
        "keepass_kdbx" | "kdbx" => {
            let pw = password
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| invalid_request("password is required for keepass_kdbx export"))?;
            export_kdbx(&vaults, &items, pw).map_err(|e| PasswowldUniffiError::ImportExportError {
                detail: e.to_string(),
            })
        }
        other => Err(PasswowldUniffiError::UnsupportedFormat {
            detail: format!("unsupported export format '{other}'"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Phase 3 top-level Passkey (WebAuthn/FIDO2) & Watchtower exports
// ---------------------------------------------------------------------------

/// Creates a WebAuthn passkey credential (`ES256` or `EdDSA`).
/// Accepts JSON `PasskeyCreateRequest` and returns JSON `PasskeyCreateResult`.
#[uniffi::export]
pub fn create_passkey(request_json: String) -> Result<String, PasswowldUniffiError> {
    let req: PasskeyCreateRequest = serde_json::from_str(&request_json).map_err(invalid_request)?;
    let result = vault_create_passkey(&req).map_err(crypto_err)?;
    serde_json::to_string(&result).map_err(internal_err)
}

/// Signs a WebAuthn assertion with a stored `PasskeyCredential`.
/// Accepts JSON `PasskeyCredential` and `PasskeyAssertionRequest`, returning JSON `PasskeyAssertionResult`.
#[uniffi::export]
pub fn sign_passkey_assertion(
    passkey_json: String,
    request_json: String,
) -> Result<String, PasswowldUniffiError> {
    let mut passkey: PasskeyCredential =
        serde_json::from_str(&passkey_json).map_err(invalid_request)?;
    let req: PasskeyAssertionRequest =
        serde_json::from_str(&request_json).map_err(invalid_request)?;
    let result = vault_sign_assertion(&mut passkey, &req).map_err(crypto_err)?;
    serde_json::to_string(&result).map_err(internal_err)
}

/// Verifies a WebAuthn assertion against a base64url-encoded COSE public key or
/// registration `attestationObject`.
#[uniffi::export]
pub fn verify_passkey_assertion(
    public_key_or_attestation_b64url: String,
    rp_id: String,
    challenge_b64url: String,
    origin: String,
    assertion_json: String,
) -> Result<(), PasswowldUniffiError> {
    let trimmed = public_key_or_attestation_b64url
        .trim()
        .trim_end_matches('=');
    let pk_bytes = B64URL.decode(trimmed.as_bytes()).map_err(invalid_request)?;
    let assertion: PasskeyAssertionResult =
        serde_json::from_str(&assertion_json).map_err(invalid_request)?;
    vault_verify_assertion(&pk_bytes, &rp_id, &challenge_b64url, &origin, &assertion)
        .map_err(crypto_err)
}

/// Computes the uppercase hex SHA-1 digest of `password` split into
/// `{ "prefix": "5-char", "suffix": "35-char" }` for HIBP k-Anonymity range queries.
#[uniffi::export]
#[must_use]
pub fn hibp_sha1_prefix_suffix(password: String) -> String {
    let (prefix, suffix) = vault_hibp_sha1_prefix_suffix(&password);
    serde_json::json!({
        "prefix": prefix,
        "suffix": suffix,
    })
    .to_string()
}

/// Parses a Have I Been Pwned `/range/{prefix}` response body and returns the breach count.
#[uniffi::export]
#[must_use]
pub fn parse_hibp_range_response(suffix: String, response_body: String) -> u64 {
    vault_parse_hibp_range_response(&suffix, &response_body)
}

/// Analyzes vault items against Watchtower security health criteria and HIBP breach counts.
/// Returns JSON `WatchtowerReport`. Never contains plaintext passwords.
#[uniffi::export]
pub fn analyze_vault_health(
    items_json: String,
    now_rfc3339: String,
    breached_counts_json: String,
) -> Result<String, PasswowldUniffiError> {
    let items: Vec<Item> = serde_json::from_str(&items_json).map_err(invalid_request)?;
    let now = OffsetDateTime::parse(&now_rfc3339, &Rfc3339).map_err(invalid_request)?;
    let breached_counts: HashMap<Uuid, u64> = if breached_counts_json.trim().is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(&breached_counts_json).map_err(invalid_request)?
    };
    let report = vault_analyze_vault_health(&items, now, &breached_counts);
    serde_json::to_string(&report).map_err(internal_err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use passwowld_core_crypto::{
        OpaqueServerSetup, server_login_start, server_register_finish, server_register_start,
    };
    use time::format_description::well_known::Rfc3339;

    use super::*;

    const FAST_MEMORY_KIB: u32 = 1024;

    fn fast_argon2() -> serde_json::Value {
        serde_json::json!({
            "memory_kib": FAST_MEMORY_KIB,
            "iterations": 1,
            "parallelism": 1,
        })
    }

    fn setup_registered_client() -> (
        OpaqueServerSetup,
        PasswowldNativeClient,
        String,
        String,
        Uuid,
        String,
        Vec<u8>,
        serde_json::Value,
    ) {
        let setup = OpaqueServerSetup::generate();
        let email = "alice@example.com".to_owned();
        let secret_key = generate_secret_key();
        let account_id = Uuid::now_v7();
        let registration_id = Uuid::now_v7();
        let salt_b64 = B64.encode([0x11u8; 16]);

        let client = PasswowldNativeClient::new();
        assert!(!client.is_unlocked());
        assert_eq!(client.account_id(), None);
        assert_eq!(client.account_key_version(), 0);

        let prepare = serde_json::json!({
            "registration_id": registration_id,
            "account_id": account_id,
            "account_salt_b64": salt_b64,
            "argon2": fast_argon2(),
        });
        let start_req_json = client
            .register_start(
                email.clone(),
                "correct-horse-battery-staple".to_owned(),
                secret_key.clone(),
                prepare.to_string(),
            )
            .unwrap();
        let start_req: RegisterStartRequest = serde_json::from_str(&start_req_json).unwrap();
        let reg_res = server_register_start(
            &setup,
            &email,
            &B64.decode(&start_req.registration_request_b64).unwrap(),
        )
        .unwrap();
        let start_res = serde_json::json!({
            "registration_response_b64": B64.encode(reg_res),
        });
        let finish_json = client
            .register_finish(start_res.to_string(), "Personal".to_owned())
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
    fn uniffi_bindings_smoke_and_emergency_kit() {
        assert_eq!(vault_schema_version(), 1);
        assert_eq!(sync_protocol_version(), 1);
        let sk = generate_secret_key();
        assert!(validate_secret_key(sk.clone()));
        assert!(!validate_secret_key("PW1-INVALID".to_owned()));

        let kit: serde_json::Value = serde_json::from_str(
            &build_emergency_kit(
                "https://vault.example.com".to_owned(),
                "alice@example.com".to_owned(),
                sk,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(kit["email"], "alice@example.com");
        assert!(
            kit["setup_uri"]
                .as_str()
                .unwrap()
                .starts_with("passwowld://")
        );
    }

    #[test]
    fn register_login_vault_item_revision_and_sync_roundtrip() {
        let (setup, client, email, secret_key, account_id, salt_b64, password_file, finish) =
            setup_registered_client();
        assert!(client.is_unlocked());
        assert_eq!(
            client.account_id().as_deref(),
            Some(account_id.to_string().as_str())
        );
        assert_eq!(client.account_key_version(), 1);

        let vault_create_json = client.create_vault("Work".to_owned()).unwrap();
        let vault_req: serde_json::Value = serde_json::from_str(&vault_create_json).unwrap();
        let vault_id = vault_req["id"].as_str().unwrap().to_owned();
        let wvk = vault_req["wrapped_vault_key_b64"]
            .as_str()
            .unwrap()
            .to_owned();
        let now_str = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();

        let vault_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": wvk,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 1,
            "updated_at": now_str,
            "deleted_at": null,
        });
        let decrypted_vault: serde_json::Value =
            serde_json::from_str(&client.decrypt_vault(vault_env.to_string()).unwrap()).unwrap();
        assert_eq!(decrypted_vault["name"], "Work");

        let item_input = serde_json::json!({
            "schema_version": 1,
            "id": Uuid::nil(),
            "vault_id": vault_id,
            "title": "Bank App",
            "favorite": true,
            "tags": ["finance"],
            "notes": "primary",
            "custom_fields": [],
            "kind": {
                "type": "login",
                "username": "alice",
                "email": "alice@example.com",
                "password": "s3cr3t-password",
                "urls": [{ "uri": "androidapp://com.example.bank", "match_mode": "exact" }],
                "totp": null,
                "passkeys": []
            },
            "password_history": [],
            "attachments": [],
            "created_at": now_str,
            "updated_at": now_str
        });
        let rev1_req: serde_json::Value = serde_json::from_str(
            &client
                .create_item(item_input.to_string(), wvk.clone())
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
            "sync_seq": 2,
            "updated_at": now_str,
            "deleted_at": null,
        });
        let mut item_v1: serde_json::Value = serde_json::from_str(
            &client
                .decrypt_item(rev1_env.to_string(), wvk.clone())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(item_v1["title"], "Bank App");

        // Update item (revision 2)
        item_v1["title"] = serde_json::json!("Bank App Updated");
        let rev2_req: serde_json::Value = serde_json::from_str(
            &client
                .encrypt_item_update(item_v1.to_string(), wvk.clone(), 1)
                .unwrap(),
        )
        .unwrap();
        let rev2_env = serde_json::json!({
            "id": rev2_req["id"],
            "vault_id": vault_id,
            "key_version": 1,
            "wrapped_item_key_b64": rev2_req["wrapped_item_key_b64"],
            "ciphertext_b64": rev2_req["ciphertext_b64"],
            "revision": 2,
            "sync_seq": 3,
            "updated_at": now_str,
            "deleted_at": null,
        });
        let item_v2: serde_json::Value =
            serde_json::from_str(&client.decrypt_item(rev2_env.to_string(), wvk).unwrap()).unwrap();
        assert_eq!(item_v2["title"], "Bank App Updated");

        // Decrypt archived revision 1 using cached vault key
        let archive_env = serde_json::json!({
            "id": Uuid::now_v7(),
            "item_id": rev1_req["id"],
            "vault_id": vault_id,
            "revision": 1,
            "key_version": 1,
            "wrapped_item_key_b64": rev1_req["wrapped_item_key_b64"],
            "ciphertext_b64": rev1_req["ciphertext_b64"],
            "archived_at": now_str,
        });
        let restored: serde_json::Value = serde_json::from_str(
            &client
                .decrypt_item_revision(vault_id.clone(), archive_env.to_string(), None)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(restored["title"], "Bank App");

        // Sync state page application via core-sync
        let pull = serde_json::json!({
            "server_sync_seq": 3,
            "has_more": false,
            "vaults": [vault_env],
            "items": [rev2_env],
        });
        let synced: serde_json::Value = serde_json::from_str(
            &client
                .apply_sync_page(String::new(), pull.to_string())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(synced["report"]["vaults_upserted"], 1);
        assert_eq!(synced["report"]["items_upserted"], 1);
        assert_eq!(synced["state"]["last_sync_seq"], 3);

        // Lock clears state
        client.lock();
        assert!(!client.is_unlocked());
        assert_eq!(client.account_id(), None);
        assert_eq!(client.account_key_version(), 0);
        assert!(client.decrypt_vault(vault_env.to_string()).is_err());

        // Login with second client and unlock from bundle
        let client2 = PasswowldNativeClient::new();
        let login_prepare = serde_json::json!({
            "account_salt_b64": salt_b64,
            "argon2": fast_argon2(),
        });
        let login_start_req: LoginStartRequest = serde_json::from_str(
            &client2
                .login_start(
                    email.clone(),
                    "correct-horse-battery-staple".to_owned(),
                    secret_key,
                    login_prepare.to_string(),
                )
                .unwrap(),
        )
        .unwrap();
        let (server_login, cred_res) = server_login_start(
            &setup,
            Some(&password_file),
            &email,
            &B64.decode(&login_start_req.credential_request_b64).unwrap(),
        )
        .unwrap();
        let login_id = Uuid::now_v7();
        let login_start_res = serde_json::json!({
            "login_id": login_id,
            "credential_response_b64": B64.encode(cred_res),
        });
        let login_finish_req: LoginFinishRequest = serde_json::from_str(
            &client2
                .login_finish(login_start_res.to_string(), "Pixel 9".to_owned())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(login_finish_req.login_id, login_id);
        assert_eq!(login_finish_req.device_name, "Pixel 9");
        server_login
            .finish(
                &B64.decode(&login_finish_req.credential_finalization_b64)
                    .unwrap(),
            )
            .unwrap();

        let bundle = serde_json::json!({
            "account_id": account_id,
            "wrapped_account_key_b64": finish["wrapped_account_key_b64"],
            "account_key_version": 1,
            "wrapped_identity_priv_b64": finish["wrapped_identity_priv_b64"],
        });
        client2.unlock_with_bundle(bundle.to_string()).unwrap();
        assert!(client2.is_unlocked());
        let decrypted_vault2: serde_json::Value =
            serde_json::from_str(&client2.decrypt_vault(vault_env.to_string()).unwrap()).unwrap();
        assert_eq!(decrypted_vault2["name"], "Work");
    }

    #[test]
    fn quick_pin_and_password_change_roundtrip() {
        let (setup, client, email, secret_key, account_id, salt_b64, password_file, _) =
            setup_registered_client();

        // Quick PIN roundtrip using fast Argon2 params via internal helper
        let pin_env = client
            .lock_inner()
            .unwrap()
            .create_quick_pin_envelope_with_params(
                "2580",
                Argon2ParamsDto {
                    memory_kib: FAST_MEMORY_KIB,
                    iterations: 1,
                    parallelism: 1,
                },
            )
            .unwrap();
        client.lock();
        assert!(!client.is_unlocked());
        assert!(
            client
                .unlock_with_quick_pin("9999".to_owned(), pin_env.clone())
                .is_err()
        );
        client
            .unlock_with_quick_pin("2580".to_owned(), pin_env)
            .unwrap();
        assert!(client.is_unlocked());

        // Password change roundtrip
        let new_salt_b64 = B64.encode([0x22u8; 16]);
        let pc_id = Uuid::now_v7();
        let prepare = serde_json::json!({
            "password_change_id": pc_id,
            "account_id": account_id,
            "current_account_salt_b64": salt_b64,
            "current_argon2": fast_argon2(),
            "new_account_salt_b64": new_salt_b64,
            "new_argon2": fast_argon2(),
        });
        let start_req: PasswordChangeStartRequest = serde_json::from_str(
            &client
                .password_change_start(
                    email.clone(),
                    "correct-horse-battery-staple".to_owned(),
                    "new-password-2026".to_owned(),
                    secret_key,
                    prepare.to_string(),
                )
                .unwrap(),
        )
        .unwrap();
        let (sl, cur_res) = server_login_start(
            &setup,
            Some(&password_file),
            &email,
            &B64.decode(&start_req.current_credential_request_b64)
                .unwrap(),
        )
        .unwrap();
        let new_res = server_register_start(
            &setup,
            &email,
            &B64.decode(&start_req.new_registration_request_b64).unwrap(),
        )
        .unwrap();
        let start_res = serde_json::json!({
            "current_credential_response_b64": B64.encode(cur_res),
            "new_registration_response_b64": B64.encode(new_res),
        });
        let finish_req: PasswordChangeFinishRequest = serde_json::from_str(
            &client
                .password_change_finish(start_res.to_string(), 2)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(finish_req.password_change_id, pc_id);
        assert_eq!(finish_req.account_key_version, 2);
        assert_eq!(client.account_key_version(), 1);
        client.confirm_password_change(2).unwrap();
        assert_eq!(client.account_key_version(), 2);
        sl.finish(
            &B64.decode(&finish_req.current_credential_finalization_b64)
                .unwrap(),
        )
        .unwrap();
        server_register_finish(&B64.decode(&finish_req.new_registration_upload_b64).unwrap())
            .unwrap();
    }

    #[test]
    fn androidapp_matching_search_totp_generator_and_proton_pass_import() {
        let now = "2026-12-20T00:00:00Z";
        let items = serde_json::json!([
            {
                "schema_version": 1,
                "id": Uuid::now_v7(),
                "vault_id": Uuid::now_v7(),
                "title": "Example Bank",
                "favorite": false,
                "tags": ["finance"],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "alice",
                    "email": null,
                    "password": "hidden-secret-value",
                    "urls": [
                        { "uri": "androidapp://com.example.bank", "match_mode": "exact" },
                        { "uri": "https://login.example.co.jp", "match_mode": "base_domain" }
                    ],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": now,
                "updated_at": now
            }
        ])
        .to_string();

        // androidapp:// match
        let matched_app: serde_json::Value = serde_json::from_str(
            &match_items_for_uri(items.clone(), "androidapp://com.example.bank".to_owned())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(matched_app.as_array().unwrap().len(), 1);

        let wrong_app: serde_json::Value = serde_json::from_str(
            &match_items_for_uri(items.clone(), "androidapp://com.other.app".to_owned()).unwrap(),
        )
        .unwrap();
        assert!(wrong_app.as_array().unwrap().is_empty());

        // PSL browser URL match
        let matched_web: serde_json::Value = serde_json::from_str(
            &match_items_for_uri(items.clone(), "https://app.example.co.jp/login".to_owned())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(matched_web.as_array().unwrap().len(), 1);

        // Search excludes secrets by default
        let secret_miss: serde_json::Value = serde_json::from_str(
            &search_items(items.clone(), "hidden-secret".to_owned(), false).unwrap(),
        )
        .unwrap();
        assert!(secret_miss.as_array().unwrap().is_empty());
        let secret_hit: serde_json::Value =
            serde_json::from_str(&search_items(items, "hidden-secret".to_owned(), true).unwrap())
                .unwrap();
        assert_eq!(secret_hit.as_array().unwrap().len(), 1);

        // TOTP RFC 6238 SHA1 vector at T=59 (8 digits)
        let cfg = parse_totp_input(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30"
                .to_owned(),
        )
        .unwrap();
        let totp: serde_json::Value =
            serde_json::from_str(&generate_totp(cfg, 59).unwrap()).unwrap();
        assert_eq!(totp["code"], "94287082");

        // Generator & entropy
        let pw: serde_json::Value =
            serde_json::from_str(&generate_password(r#"{"length":20}"#.to_owned()).unwrap())
                .unwrap();
        assert_eq!(pw["secret"].as_str().unwrap().len(), 20);
        let pp: serde_json::Value =
            serde_json::from_str(&generate_passphrase(r#"{"word_count":4}"#.to_owned()).unwrap())
                .unwrap();
        assert_eq!(pp["secret"].as_str().unwrap().split('-').count(), 4);
        let ent: serde_json::Value =
            serde_json::from_str(&estimate_entropy("1234".to_owned()).unwrap()).unwrap();
        assert_eq!(ent["tier"], "weak");

        // Proton Pass import skips email alias item
        let proton_json = r#"{
            "encrypted": false,
            "vaults": {
                "v1": {
                    "name": "Personal",
                    "items": [
                        {
                            "itemId": "l1",
                            "state": 1,
                            "data": {
                                "metadata": { "name": "GitLab" },
                                "type": "login",
                                "content": { "itemUsername": "bob", "password": "pw", "urls": ["https://gitlab.com"] }
                            }
                        },
                        {
                            "itemId": "a1",
                            "state": 1,
                            "data": {
                                "metadata": { "name": "shop@passmail.net" },
                                "type": "alias",
                                "content": {}
                            }
                        }
                    ]
                }
            }
        }"#;
        let imported: serde_json::Value = serde_json::from_str(
            &import_vault_data(
                "proton_pass".to_owned(),
                proton_json.as_bytes().to_vec(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(imported["items"].as_array().unwrap().len(), 1);
        assert_eq!(imported["skipped"], 1);
        assert!(
            imported["warnings"][0]
                .as_str()
                .unwrap()
                .contains("email alias")
        );
    }

    #[test]
    fn phase3_passkey_es256_and_eddsa_roundtrip_and_rejections() {
        for alg in ["ES256", "EdDSA"] {
            let create_req = serde_json::json!({
                "rp_id": "example.com",
                "rp_name": "Example",
                "user_handle_b64url": B64URL.encode(b"user-handle-42"),
                "user_name": "alice@example.com",
                "challenge_b64url": B64URL.encode(b"create-challenge-0123456789"),
                "origin": "https://login.example.com",
                "algorithm": alg,
                "user_verified": true,
            });
            let created: serde_json::Value =
                serde_json::from_str(&create_passkey(create_req.to_string()).unwrap()).unwrap();
            let passkey_json = created["passkey"].to_string();
            let attestation_b64url = created["attestation_object_b64url"].as_str().unwrap();

            let assertion_challenge = B64URL.encode(b"assert-challenge-9876543210");
            let assert_req = serde_json::json!({
                "rp_id": "example.com",
                "challenge_b64url": assertion_challenge,
                "origin": "https://login.example.com",
                "user_verified": true,
            });
            let assertion_json =
                sign_passkey_assertion(passkey_json.clone(), assert_req.to_string()).unwrap();
            let assertion: serde_json::Value = serde_json::from_str(&assertion_json).unwrap();
            assert_eq!(assertion["new_sign_count"], 1);

            verify_passkey_assertion(
                attestation_b64url.to_owned(),
                "example.com".to_owned(),
                assertion_challenge.clone(),
                "https://login.example.com".to_owned(),
                assertion_json.clone(),
            )
            .unwrap();

            // Wrong origin rejected
            assert!(
                verify_passkey_assertion(
                    attestation_b64url.to_owned(),
                    "example.com".to_owned(),
                    assertion_challenge.clone(),
                    "https://evil.example.net".to_owned(),
                    assertion_json.clone(),
                )
                .is_err()
            );

            // Wrong challenge rejected
            assert!(
                verify_passkey_assertion(
                    attestation_b64url.to_owned(),
                    "example.com".to_owned(),
                    B64URL.encode(b"wrong-challenge"),
                    "https://login.example.com".to_owned(),
                    assertion_json,
                )
                .is_err()
            );

            // RP ID mismatch rejected at signing time
            let bad_req = serde_json::json!({
                "rp_id": "phishing.example.net",
                "challenge_b64url": assertion_challenge,
                "origin": "https://phishing.example.net",
                "user_verified": true,
            });
            assert!(sign_passkey_assertion(passkey_json, bad_req.to_string()).is_err());
        }
    }

    #[test]
    fn phase3_watchtower_hibp_and_kdbx_roundtrip() {
        let split: serde_json::Value =
            serde_json::from_str(&hibp_sha1_prefix_suffix("password".to_owned())).unwrap();
        assert_eq!(split["prefix"], "5BAA6");
        let suffix = split["suffix"].as_str().unwrap().to_owned();
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");

        let range_body = "00000000000000000000000000000000000:1\r\n1e4c9b93f3f0682250b6cf8331b7ee68fd8:3861493\r\n";
        assert_eq!(
            parse_hibp_range_response(suffix, range_body.to_owned()),
            3_861_493
        );
        assert_eq!(
            parse_hibp_range_response(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF".to_owned(),
                range_body.to_owned()
            ),
            0
        );

        let now = "2026-12-20T00:00:00Z";
        let vault_id = Uuid::now_v7();
        let breached_id = Uuid::now_v7();
        let weak_id = Uuid::now_v7();
        let items_json = serde_json::json!([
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
                    "username": "alice",
                    "email": null,
                    "password": "ReusedPassword!2026",
                    "urls": [{ "uri": "https://a.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": now,
                "updated_at": now
            },
            {
                "schema_version": 1,
                "id": weak_id,
                "vault_id": vault_id,
                "title": "WeakAndReused",
                "favorite": false,
                "tags": [],
                "notes": null,
                "custom_fields": [],
                "kind": {
                    "type": "login",
                    "username": "alice",
                    "email": null,
                    "password": "ReusedPassword!2026",
                    "urls": [{ "uri": "https://b.example.com", "match_mode": "base_domain" }],
                    "totp": null,
                    "passkeys": []
                },
                "password_history": [],
                "attachments": [],
                "created_at": now,
                "updated_at": now
            }
        ])
        .to_string();

        let breached_counts = serde_json::json!({ breached_id.to_string(): 1234 }).to_string();
        let report_json =
            analyze_vault_health(items_json.clone(), now.to_owned(), breached_counts).unwrap();
        assert!(!report_json.contains("ReusedPassword!2026"));
        let report: serde_json::Value = serde_json::from_str(&report_json).unwrap();
        assert_eq!(report["summary"]["breached_count"], 1);
        assert_eq!(report["summary"]["reused_count"], 2);
        assert_eq!(report["summary"]["missing_2fa_count"], 2);

        // KDBX export + import roundtrip (both format aliases)
        let vaults_json = serde_json::json!([
            {
                "schema_version": 1,
                "id": vault_id,
                "name": "SharedTeam",
                "icon": null,
                "color": null,
                "created_at": now,
                "updated_at": now
            }
        ])
        .to_string();
        assert!(
            export_vault_data(
                "keepass_kdbx".to_owned(),
                vaults_json.clone(),
                items_json.clone(),
                None
            )
            .is_err()
        );
        let kdbx_bytes = export_vault_data(
            "kdbx".to_owned(),
            vaults_json,
            items_json,
            Some("kdbx-master-pass".to_owned()),
        )
        .unwrap();
        let imported: serde_json::Value = serde_json::from_str(
            &import_vault_data(
                "keepass_kdbx".to_owned(),
                kdbx_bytes,
                Some("kdbx-master-pass".to_owned()),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(imported["items"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn phase3_x25519_vault_sharing_and_attachment_roundtrip() {
        let (_setup_a, alice, _email_a, _sk_a, _id_a, _salt_a, _pw_a, finish_a) =
            setup_registered_client();
        let (_setup_b, bob, _email_b, _sk_b, _id_b, _salt_b, _pw_b, finish_b) =
            setup_registered_client();
        let (_setup_c, _carol, _email_c, _sk_c, _id_c, _salt_c, _pw_c, finish_c) =
            setup_registered_client();

        let alice_ed25519_pub = finish_a["identity_ed25519_pub_b64"].as_str().unwrap();
        let bob_x25519_pub = finish_b["identity_x25519_pub_b64"].as_str().unwrap();
        let carol_ed25519_pub = finish_c["identity_ed25519_pub_b64"].as_str().unwrap();

        let vault_req: serde_json::Value =
            serde_json::from_str(&alice.create_vault("Team Secrets".to_owned()).unwrap()).unwrap();
        let vault_id = vault_req["id"].as_str().unwrap().to_owned();
        let alice_wvk = vault_req["wrapped_vault_key_b64"]
            .as_str()
            .unwrap()
            .to_owned();
        let now_str = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();

        // Alice seals vault key for Bob
        let sealed_for_bob = alice
            .seal_vault_key_for_recipient(vault_id.clone(), bob_x25519_pub.to_owned(), 1)
            .unwrap();

        // Bob opens shared vault via decrypt_vault(wrap_kind="x25519_share")
        let shared_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": sealed_for_bob,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 5,
            "updated_at": now_str,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": alice_ed25519_pub,
        });
        let bob_meta: serde_json::Value =
            serde_json::from_str(&bob.decrypt_vault(shared_env.to_string()).unwrap()).unwrap();
        assert_eq!(bob_meta["name"], "Team Secrets");

        // Wrong sender Ed25519 pubkey is rejected
        let spoofed_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": sealed_for_bob,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 5,
            "updated_at": now_str,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": carol_ed25519_pub,
        });
        assert!(bob.decrypt_vault(spoofed_env.to_string()).is_err());

        // Missing sender pubkey is rejected
        let missing_sender_env = serde_json::json!({
            "id": vault_id,
            "key_version": 1,
            "wrapped_vault_key_b64": sealed_for_bob,
            "ciphertext_b64": vault_req["ciphertext_b64"],
            "revision": 1,
            "sync_seq": 5,
            "updated_at": now_str,
            "deleted_at": null,
            "wrap_kind": "x25519_share",
            "granted_by_ed25519_pub_b64": null,
        });
        assert!(bob.decrypt_vault(missing_sender_env.to_string()).is_err());

        // Create item in Alice's vault and roundtrip encrypted attachment across Alice -> Bob
        let item_input = serde_json::json!({
            "schema_version": 1,
            "id": Uuid::nil(),
            "vault_id": vault_id,
            "title": "Recovery PDF",
            "favorite": false,
            "tags": [],
            "notes": null,
            "custom_fields": [],
            "kind": { "type": "secure_note", "body_markdown": "doc" },
            "password_history": [],
            "attachments": [],
            "created_at": now_str,
            "updated_at": now_str
        });
        let item_req: serde_json::Value = serde_json::from_str(
            &alice
                .create_item(item_input.to_string(), alice_wvk)
                .unwrap(),
        )
        .unwrap();
        let item_id = item_req["id"].as_str().unwrap().to_owned();
        let wrapped_item_key_b64 = item_req["wrapped_item_key_b64"]
            .as_str()
            .unwrap()
            .to_owned();
        let attachment_id = Uuid::now_v7().to_string();
        let plaintext = b"top-secret-attachment-payload-v1".to_vec();

        let enc: serde_json::Value = serde_json::from_str(
            &alice
                .encrypt_attachment(
                    vault_id.clone(),
                    item_id.clone(),
                    wrapped_item_key_b64.clone(),
                    attachment_id.clone(),
                    1,
                    plaintext.clone(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(enc["size_bytes"], plaintext.len() as u64);
        let ct_b64 = enc["ciphertext_b64"].as_str().unwrap().to_owned();
        let sha256_b64 = enc["sha256_b64"].as_str().unwrap().to_owned();

        // Bob already cached the shared vault key via decrypt_vault, so Bob can decrypt the attachment
        let decrypted = bob
            .decrypt_attachment(
                vault_id.clone(),
                item_id.clone(),
                wrapped_item_key_b64.clone(),
                attachment_id.clone(),
                1,
                ct_b64.clone(),
                sha256_b64.clone(),
            )
            .unwrap();
        assert_eq!(decrypted, plaintext);

        // Wrong SHA-256 digest rejected
        let wrong_digest = B64.encode([0xFFu8; 32]);
        assert!(
            bob.decrypt_attachment(
                vault_id,
                item_id,
                wrapped_item_key_b64,
                attachment_id,
                1,
                ct_b64,
                wrong_digest,
            )
            .is_err()
        );
    }
}
