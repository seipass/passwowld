//! WebAssembly bindings for Web Vault and Browser Extension (Background/Offscreen only).
//!
//! Boundary design (Phase 1A): a stateful [`PasswowldClient`] holds all key
//! material inside WASM memory; TypeScript only passes JSON strings / base64
//! envelopes and never sees MasterKey / AccountKey / identity private keys.
//! No cryptographic logic lives on the TypeScript side (`AGENTS.md` §1).

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use passwowld_core_crypto::{
    AccountKey, Argon2Params, ClientLoginState, ClientRegistrationState, IdentityKeypair, ItemKey,
    MasterKey, OpaquePasswordKey, SecretKey, VaultAad, VaultKey, WrapAad, build_emergency_kit,
    client_login_start, client_register_start, derive_root_secrets, unwrap_identity_keypair,
    unwrap_key, wrap_identity_keypair, wrap_key,
};
use passwowld_core_sync::{EncryptedItemEnvelope, EncryptedVaultEnvelope, PROTOCOL_VERSION_V1};
use passwowld_core_vault::{
    Item, ItemKind, LoginData, SCHEMA_VERSION_V1, UrlEntry, UrlMatchMode, VaultMetadata,
    decrypt_item as vault_decrypt_item, decrypt_vault_metadata, encrypt_item,
    encrypt_vault_metadata,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use wasm_bindgen::prelude::*;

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

#[derive(Debug, Deserialize)]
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

struct PendingRegistration {
    state: ClientRegistrationState,
    account_id: Uuid,
    account_key: AccountKey,
    identity: IdentityKeypair,
}

/// Plain-Rust client core (unit-testable natively); the wasm wrapper below is
/// a thin `JsError`-mapping shell over this type.
#[derive(Default)]
struct ClientCore {
    master_key: Option<MasterKey>,
    opaque_key: Option<OpaquePasswordKey>,
    account_key: Option<AccountKey>,
    identity: Option<IdentityKeypair>,
    account_id: Option<Uuid>,
    pending_registration: Option<PendingRegistration>,
    pending_login: Option<ClientLoginState>,
}

type CoreResult<T> = Result<T, String>;

fn err(code: &str, detail: impl std::fmt::Display) -> String {
    format!("{code}: {detail}")
}

fn parse_argon2(json: &str) -> CoreResult<Argon2Params> {
    let parsed: Argon2Json = serde_json::from_str(json).map_err(|e| err("invalid_request", e))?;
    Ok(Argon2Params {
        memory_kib: parsed.memory_kib,
        iterations: parsed.iterations,
        parallelism: parsed.parallelism,
    })
}

fn parse_salt(b64: &str) -> CoreResult<[u8; 16]> {
    let bytes = B64.decode(b64).map_err(|e| err("invalid_request", e))?;
    bytes
        .try_into()
        .map_err(|_| "invalid_request: account_salt must be 16 bytes".to_owned())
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

        let payload = RegisterFinishJson {
            registration_upload_b64: B64.encode(upload),
            wrapped_account_key_b64: B64.encode(wrapped_account_key),
            account_key_version,
            identity_x25519_pub_b64: B64.encode(pending.identity.x25519_public_key()),
            identity_ed25519_pub_b64: B64.encode(pending.identity.ed25519_public_key()),
            wrapped_identity_priv_b64: B64.encode(wrapped_identity_priv),
            initial_vault,
        };

        self.account_key = Some(pending.account_key);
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
        self.identity = Some(identity);
        self.account_id = Some(account_id);
        self.master_key = None;
        self.opaque_key = None;
        Ok(())
    }

    fn lock(&mut self) {
        self.master_key = None;
        self.opaque_key = None;
        self.account_key = None;
        self.identity = None;
        self.account_id = None;
        self.pending_registration = None;
        self.pending_login = None;
    }

    fn is_unlocked(&self) -> bool {
        self.account_key.is_some()
    }

    fn account_key(&self) -> CoreResult<&AccountKey> {
        self.account_key
            .as_ref()
            .ok_or_else(|| "locked: vault is locked".to_owned())
    }

    fn unwrap_vault_key(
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
        VaultKey::try_from_slice(raw.as_bytes()).map_err(|e| err("decryption_failed", e))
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
        let vault_key = self.unwrap_vault_key(metadata.id, wrapped_vault_key_b64, key_version)?;
        let ciphertext = encrypt_vault_metadata(&metadata, &vault_key, key_version, revision)
            .map_err(|e| err("encryption_failed", e))?;
        Ok(B64.encode(ciphertext))
    }

    fn decrypt_vault(&self, envelope_json: &str) -> CoreResult<String> {
        let envelope: EncryptedVaultEnvelope =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        let vault_key = self.unwrap_vault_key(
            envelope.id,
            &envelope.wrapped_vault_key_b64,
            envelope.key_version,
        )?;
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
        let vault_key = self.unwrap_vault_key(vault_id, wrapped_vault_key_b64, 1)?;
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
        self.encrypt_item_payload(&item, &vault_key, 0)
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
        let vault_key = self.unwrap_vault_key(item.vault_id, wrapped_vault_key_b64, 1)?;
        self.encrypt_item_payload(&item, &vault_key, expected_revision)
    }

    fn encrypt_item_payload(
        &self,
        item: &Item,
        vault_key: &VaultKey,
        expected_revision: u64,
    ) -> CoreResult<String> {
        // Fresh item key on every write; ciphertext AAD binds the NEW revision.
        let item_key = ItemKey::generate();
        let new_revision = expected_revision + 1;
        let ciphertext = encrypt_item(item, &item_key, 1, new_revision)
            .map_err(|e| err("encryption_failed", e))?;
        let wrapped_item_key = wrap_key(
            vault_key.as_symmetric(),
            item_key.as_symmetric(),
            &WrapAad {
                purpose: "item_key",
                entity_id: item.id,
                key_version: 1,
            },
        )
        .map_err(|e| err("encryption_failed", e))?;
        let payload = ItemUpsertJson {
            id: item.id,
            key_version: 1,
            wrapped_item_key_b64: B64.encode(wrapped_item_key),
            ciphertext_b64: B64.encode(ciphertext),
            expected_revision,
        };
        serde_json::to_string(&payload).map_err(|e| err("internal_error", e))
    }

    fn decrypt_item(&self, envelope_json: &str, wrapped_vault_key_b64: &str) -> CoreResult<String> {
        let envelope: EncryptedItemEnvelope =
            serde_json::from_str(envelope_json).map_err(|e| err("invalid_request", e))?;
        let vault_key = self.unwrap_vault_key(envelope.vault_id, wrapped_vault_key_b64, 1)?;
        let wrapped_item_key = B64
            .decode(&envelope.wrapped_item_key_b64)
            .map_err(|e| err("invalid_request", e))?;
        let raw_item_key = unwrap_key(
            vault_key.as_symmetric(),
            &wrapped_item_key,
            &WrapAad {
                purpose: "item_key",
                entity_id: envelope.id,
                key_version: envelope.key_version,
            },
        )
        .map_err(|_| "decryption_failed: could not unwrap item key".to_owned())?;
        let item_key = ItemKey::try_from_slice(raw_item_key.as_bytes())
            .map_err(|e| err("decryption_failed", e))?;
        let ciphertext = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| err("invalid_request", e))?;
        let item = vault_decrypt_item(
            &ciphertext,
            &item_key,
            passwowld_core_crypto::ItemAad {
                vault_id: envelope.vault_id,
                item_id: envelope.id,
                key_version: envelope.key_version,
                revision: envelope.revision,
            },
        )
        .map_err(|_| "decryption_failed: could not decrypt item".to_owned())?;
        serde_json::to_string(&item).map_err(|e| err("internal_error", e))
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

    pub fn lock(&mut self) {
        self.core.lock();
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.core.is_unlocked()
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
        let setup = OpaqueServerSetup::generate();
        let email = "alice@example.com";
        let secret_key = SecretKey::from_bytes([0x42; 16]).to_formatted_string();
        let account_id = Uuid::now_v7();
        let salt_b64 = B64.encode([0x11u8; 16]);

        // Registration (client core + simulated server).
        let mut client = ClientCore::default();
        let request_b64 = client
            .begin_registration(
                email,
                "correct-horse-battery-staple",
                &secret_key,
                &account_id.to_string(),
                &salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let response =
            server_register_start(&setup, email, &B64.decode(&request_b64).unwrap()).unwrap();
        let finish_json = client
            .finish_registration(&B64.encode(response), "Personal", NOW)
            .unwrap();
        let finish: serde_json::Value = serde_json::from_str(&finish_json).unwrap();
        let upload = B64
            .decode(finish["registration_upload_b64"].as_str().unwrap())
            .unwrap();
        let password_file = server_register_finish(&upload).unwrap();
        assert!(client.is_unlocked());

        // Vault + item creation and decryption while unlocked.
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

        // Lock clears key material; decryption must fail.
        client.lock();
        assert!(!client.is_unlocked());
        assert!(client.decrypt_vault(&envelope.to_string()).is_err());

        // Fresh login on a second client, then unlock with server bundle.
        let mut client2 = ClientCore::default();
        let cred_req_b64 = client2
            .begin_login(
                email,
                "correct-horse-battery-staple",
                &secret_key,
                &salt_b64,
                FAST_ARGON2,
            )
            .unwrap();
        let (server_state, cred_response) = server_login_start(
            &setup,
            Some(&password_file),
            email,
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
}
