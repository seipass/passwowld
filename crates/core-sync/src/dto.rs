//! Wire DTOs for the Passwowld sync/auth protocol (v1).
//!
//! All binary material (OPAQUE messages, salts, wrapped keys, ciphertexts,
//! identity public keys) travels as standard Base64 in `*_b64` string fields.
//! The server never sees plaintext: every `ciphertext_b64` / `wrapped_*_b64`
//! value is opaque to it. Timestamps are UTC RFC 3339
//! (`time::serde::rfc3339`), per `SPEC/SYNC_PROTOCOL.md`.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

fn default_kdf_version_v1() -> u8 {
    1
}

/// Machine-readable error codes carried in [`ApiErrorResponse::code`] (and in
/// the `code` field of conflict responses). Clients must branch on these
/// strings, never on the human-readable `message`.
pub mod error_codes {
    /// Malformed or semantically invalid request body/parameters.
    pub const INVALID_REQUEST: &str = "invalid_request";
    /// OPAQUE login failed (also used for unknown accounts; no enumeration).
    pub const INVALID_CREDENTIALS: &str = "invalid_credentials";
    /// TOTP or recovery code invalid/replayed, or 2FA challenge expired/exhausted.
    pub const INVALID_2FA_CODE: &str = "invalid_2fa_code";
    /// Registration attempted while `REGISTRATION_ENABLED=false`.
    pub const REGISTRATION_DISABLED: &str = "registration_disabled";
    /// Registration attempted for an email that already has an account.
    pub const EMAIL_ALREADY_REGISTERED: &str = "email_already_registered";
    /// Missing, malformed, expired, or revoked access token.
    pub const UNAUTHORIZED: &str = "unauthorized";
    /// Refresh token unknown, expired, or revoked.
    pub const INVALID_REFRESH_TOKEN: &str = "invalid_refresh_token";
    /// A previously rotated refresh token was presented again; the whole
    /// token family has been revoked.
    pub const REFRESH_TOKEN_REUSE_DETECTED: &str = "refresh_token_reuse_detected";
    /// Too many requests (per-IP and/or per-account fixed window).
    pub const RATE_LIMITED: &str = "rate_limited";
    /// The addressed resource does not exist (or is not visible).
    pub const NOT_FOUND: &str = "not_found";
    /// Authenticated, but not allowed to access this resource.
    pub const FORBIDDEN: &str = "forbidden";
    /// `expected_revision` did not match the current server revision.
    pub const REVISION_CONFLICT: &str = "revision_conflict";
    /// Create attempted with an ID that already exists.
    pub const ALREADY_EXISTS: &str = "already_exists";
    /// Unexpected server error; no internal detail is leaked.
    pub const INTERNAL_ERROR: &str = "internal_error";
    /// No database is configured/reachable on the server.
    pub const DATABASE_UNAVAILABLE: &str = "database_unavailable";
}

/// Unified error body for every non-2xx API response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    /// One of [`error_codes`].
    pub code: String,
    /// Human-readable description; not for programmatic branching.
    pub message: String,
}

/// `GET /v1/status` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatusResponse {
    pub service: String,
    pub version: String,
    pub protocol_version: u32,
    pub database_backend: String,
    pub registration_enabled: bool,
}

/// Argon2id parameters the client must use for 2SKD key derivation.
/// Server-chosen so parameters can be raised over time; the client must use
/// exactly these values (they are not secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2ParamsDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

// ---------------------------------------------------------------------------
// Registration (OPAQUE, three rounds: prepare -> start -> finish)
// ---------------------------------------------------------------------------

/// `POST /v1/auth/register/prepare` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPrepareRequest {
    pub email: String,
}

/// `POST /v1/auth/register/prepare` response. The client derives its 2SKD
/// secrets from `account_salt_b64` + `argon2`, then starts OPAQUE
/// registration. `registration_id` binds the following start/finish rounds;
/// `account_id` is the server-assigned ID the client needs up front because
/// it is bound into key-wrapping AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPrepareResponse {
    pub registration_id: Uuid,
    pub account_id: Uuid,
    pub account_salt_b64: String,
    pub argon2: Argon2ParamsDto,
    #[serde(default = "default_kdf_version_v1")]
    pub kdf_version: u8,
}

/// `POST /v1/auth/register/start` request (OPAQUE RegistrationRequest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterStartRequest {
    pub registration_id: Uuid,
    pub registration_request_b64: String,
}

/// `POST /v1/auth/register/start` response (OPAQUE RegistrationResponse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterStartResponse {
    pub registration_response_b64: String,
}

/// The initial Personal Vault created atomically with the account.
/// Encrypted client-side at revision 1 before registration finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialVaultRequest {
    pub id: Uuid,
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    pub ciphertext_b64: String,
}

/// `POST /v1/auth/register/finish` request (OPAQUE RegistrationUpload plus
/// the wrapped account/identity key bundle and the initial vault).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterFinishRequest {
    pub registration_id: Uuid,
    pub registration_upload_b64: String,
    pub wrapped_account_key_b64: String,
    pub account_key_version: u32,
    pub identity_x25519_pub_b64: String,
    pub identity_ed25519_pub_b64: String,
    pub wrapped_identity_priv_b64: String,
    pub initial_vault: InitialVaultRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_account_key_recovery_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_verifier_b64: Option<String>,
}

/// `POST /v1/auth/register/finish` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterFinishResponse {
    pub account_id: Uuid,
    pub vault_id: Uuid,
}

// ---------------------------------------------------------------------------
// Login (OPAQUE, three rounds: prepare -> start -> finish), refresh, logout
// ---------------------------------------------------------------------------

/// `POST /v1/auth/login/prepare` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginPrepareRequest {
    pub email: String,
}

/// `POST /v1/auth/login/prepare` response. For unknown emails the server
/// returns a deterministic fake salt and default parameters with the exact
/// same shape, so accounts cannot be enumerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginPrepareResponse {
    pub account_salt_b64: String,
    pub argon2: Argon2ParamsDto,
    #[serde(default = "default_kdf_version_v1")]
    pub kdf_version: u8,
}

/// `POST /v1/auth/login/start` request (OPAQUE CredentialRequest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStartRequest {
    pub email: String,
    pub credential_request_b64: String,
}

/// `POST /v1/auth/login/start` response (OPAQUE CredentialResponse).
/// `login_id` binds the finish round; it is issued for unknown emails too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStartResponse {
    pub login_id: Uuid,
    pub credential_response_b64: String,
}

/// `POST /v1/auth/login/finish` request (OPAQUE CredentialFinalization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFinishRequest {
    pub login_id: Uuid,
    pub credential_finalization_b64: String,
    pub device_name: String,
}

/// Authenticated session tokens plus the wrapped key bundle the client needs
/// to unlock locally. Returned directly from `POST /v1/auth/login/finish`
/// (when 2FA is disabled) and from `POST /v1/auth/login/2fa`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedLoginResponse {
    pub account_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub access_token_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub refresh_token_expires_at: OffsetDateTime,
    pub wrapped_account_key_b64: String,
    pub account_key_version: u32,
    pub wrapped_identity_priv_b64: String,
    pub identity_x25519_pub_b64: String,
    pub identity_ed25519_pub_b64: String,
}

/// `POST /v1/auth/login/finish` response: either immediately authenticated
/// (`status = "authenticated"`) or challenged for 2FA (`status = "requires_2fa"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginFinishResponse {
    Authenticated(AuthenticatedLoginResponse),
    #[serde(rename = "requires_2fa")]
    Requires2fa {
        challenge_id: Uuid,
        methods: Vec<String>,
    },
}

/// `POST /v1/auth/login/2fa` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login2faRequest {
    pub challenge_id: Uuid,
    pub code: String,
}

// ---------------------------------------------------------------------------
// Account 2FA (TOTP + recovery codes)
// ---------------------------------------------------------------------------

/// `GET /v1/auth/2fa/status` response (Bearer required).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorStatusResponse {
    pub totp_enabled: bool,
    pub recovery_codes_remaining: usize,
}

/// `POST /v1/auth/2fa/totp/setup` response (Bearer required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSetupResponse {
    pub setup_id: Uuid,
    pub secret_base32: String,
    pub otpauth_uri: String,
}

/// `POST /v1/auth/2fa/totp/confirm` request (Bearer required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfirmRequest {
    pub setup_id: Uuid,
    pub totp_code: String,
}

/// `POST /v1/auth/2fa/totp/confirm` response (Bearer required).
/// Recovery codes are shown once and never stored in plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfirmResponse {
    pub recovery_codes: Vec<String>,
}

/// `POST /v1/auth/2fa/totp/disable` request (Bearer required).
/// Accepts either a valid TOTP code or a valid unused recovery code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpDisableRequest {
    pub code: String,
}

// ---------------------------------------------------------------------------
// Master Password Change (zero-knowledge, Bearer required)
// ---------------------------------------------------------------------------

/// `POST /v1/auth/password/prepare` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangePrepareResponse {
    pub password_change_id: Uuid,
    pub account_id: Uuid,
    pub current_account_salt_b64: String,
    pub current_argon2: Argon2ParamsDto,
    pub new_account_salt_b64: String,
    pub new_argon2: Argon2ParamsDto,
    #[serde(default = "default_kdf_version_v1")]
    pub current_kdf_version: u8,
    #[serde(default = "default_kdf_version_v1")]
    pub new_kdf_version: u8,
}

/// `POST /v1/auth/password/start` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangeStartRequest {
    pub password_change_id: Uuid,
    pub current_credential_request_b64: String,
    pub new_registration_request_b64: String,
}

/// `POST /v1/auth/password/start` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangeStartResponse {
    pub current_credential_response_b64: String,
    pub new_registration_response_b64: String,
}

/// `POST /v1/auth/password/finish` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangeFinishRequest {
    pub password_change_id: Uuid,
    pub current_credential_finalization_b64: String,
    pub new_registration_upload_b64: String,
    pub wrapped_account_key_b64: String,
    pub wrapped_identity_priv_b64: String,
    pub account_key_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_kdf_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_account_key_recovery_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_verifier_b64: Option<String>,
}

/// `POST /v1/auth/password/finish` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangeFinishResponse {
    pub account_key_version: u32,
    pub revoked_sessions: usize,
}

// ---------------------------------------------------------------------------
// Recovery Key & Zero-Knowledge Password Recovery (v2)
// ---------------------------------------------------------------------------

/// `GET /v1/auth/recovery-key/status` response (Bearer required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyStatusResponse {
    pub configured: bool,
    pub account_key_version: u32,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub updated_at: Option<OffsetDateTime>,
}

/// `PUT /v1/auth/recovery-key` request (Bearer required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetRecoveryKeyRequest {
    pub wrapped_account_key_recovery_b64: String,
    pub recovery_key_verifier_b64: String,
    pub account_key_version: u32,
}

/// `POST /v1/auth/recover/prepare` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverPrepareRequest {
    pub email: String,
}

/// `POST /v1/auth/recover/prepare` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverPrepareResponse {
    pub account_id: Uuid,
    pub account_salt_b64: String,
    pub argon2: Argon2ParamsDto,
    pub kdf_version: u8,
}

/// `POST /v1/auth/recover/start` request. Proves possession of the Recovery Key
/// via `recovery_key_verifier_b64` and begins OPAQUE registration for the new
/// master password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverStartRequest {
    pub email: String,
    pub recovery_key_verifier_b64: String,
    pub registration_request_b64: String,
}

/// `POST /v1/auth/recover/start` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverStartResponse {
    pub recovery_session_id: Uuid,
    pub account_id: Uuid,
    pub new_account_salt_b64: String,
    pub new_argon2: Argon2ParamsDto,
    pub registration_response_b64: String,
    pub wrapped_account_key_recovery_b64: String,
    pub wrapped_identity_priv_b64: String,
    pub account_key_version: u32,
}

/// `POST /v1/auth/recover/finish` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverFinishRequest {
    pub recovery_session_id: Uuid,
    pub registration_upload_b64: String,
    pub wrapped_account_key_b64: String,
    pub wrapped_identity_priv_b64: String,
    pub wrapped_account_key_recovery_b64: String,
    pub recovery_key_verifier_b64: String,
    pub account_key_version: u32,
}

/// `POST /v1/auth/recover/finish` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverFinishResponse {
    pub account_key_version: u32,
    pub revoked_sessions: usize,
}

// ---------------------------------------------------------------------------
// Device / Session management
// ---------------------------------------------------------------------------

/// One active session belonging to the authenticated account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: Uuid,
    pub device_name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_used_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub is_current: bool,
}

/// `GET /v1/sessions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionsListResponse {
    pub sessions: Vec<SessionInfo>,
}

/// `DELETE /v1/sessions` response (revokes all other active sessions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSessionsResponse {
    pub revoked_sessions: usize,
}

/// `POST /v1/auth/refresh` request. Refresh tokens are one-time: each use
/// rotates to a new token in the same family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// `POST /v1/auth/refresh` response (rotated token pair).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub access_token_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub refresh_token_expires_at: OffsetDateTime,
}

/// `POST /v1/auth/logout` request (Bearer access token required). The
/// refresh token is optional; when present its session is revoked too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutRequest {
    #[serde(default)]
    pub refresh_token: Option<String>,
}

// ---------------------------------------------------------------------------
// Vault / Item envelopes and CRUD
// ---------------------------------------------------------------------------

fn default_wrap_kind() -> String {
    "account_key".to_owned()
}

/// An encrypted Vault as stored on and synced from the server.
/// `deleted_at = Some(_)` marks a tombstone: the client must drop its local
/// copy. Deletion does not bump `revision` (ciphertext is unchanged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultEnvelope {
    pub id: Uuid,
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    pub ciphertext_b64: String,
    pub revision: u64,
    pub sync_seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
    #[serde(default = "default_wrap_kind")]
    pub wrap_kind: String,
    #[serde(default)]
    pub granted_by_ed25519_pub_b64: Option<String>,
}

/// An encrypted Item as stored on and synced from the server.
/// `deleted_at = Some(_)` marks a tombstone (soft delete).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedItemEnvelope {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub key_version: u32,
    pub wrapped_item_key_b64: String,
    pub ciphertext_b64: String,
    pub revision: u64,
    pub sync_seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
}

/// `POST /v1/vaults` request. `expected_revision` must be 0 on create; the
/// stored vault starts at revision 1 (the client encrypts with AAD
/// revision 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCreateRequest {
    pub id: Uuid,
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    pub ciphertext_b64: String,
    pub expected_revision: u64,
}

/// `PUT /v1/vaults/{vault_id}` request. On success the revision becomes
/// `expected_revision + 1`; the client encrypts with AAD revision
/// `expected_revision + 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUpdateRequest {
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    pub ciphertext_b64: String,
    pub expected_revision: u64,
}

/// `409 Conflict` body for a vault update whose `expected_revision` is
/// stale. `current_vault` is the server's winning envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConflictResponse {
    /// Always [`error_codes::REVISION_CONFLICT`].
    pub code: String,
    pub message: String,
    pub current_vault: EncryptedVaultEnvelope,
}

/// Item create/update body (`POST /v1/vaults/{vault_id}/items`,
/// `PUT /v1/vaults/{vault_id}/items/{item_id}`). `id` is client-generated
/// (UUIDv7) and must match the path on update. `expected_revision` must
/// match the current server revision on update; set 0 on create (the stored
/// item starts at revision 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemUpsertRequest {
    pub id: Uuid,
    pub key_version: u32,
    pub wrapped_item_key_b64: String,
    pub ciphertext_b64: String,
    pub expected_revision: u64,
}

/// `409 Conflict` body for an item upsert whose `expected_revision` is
/// stale. `current_item` is the server's winning envelope; the client
/// stashes its local copy (see `state::SyncState::stash_conflict`) instead of
/// silently overwriting either side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictResponse {
    /// Always [`error_codes::REVISION_CONFLICT`].
    pub code: String,
    pub message: String,
    pub current_item: EncryptedItemEnvelope,
}

// ---------------------------------------------------------------------------
// Delta sync + SSE
// ---------------------------------------------------------------------------

/// `GET /v1/sync?since={sync_seq}&limit={n}` response. While `has_more` is
/// true the client immediately re-pulls with `since = server_sync_seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub server_sync_seq: i64,
    pub has_more: bool,
    pub vaults: Vec<EncryptedVaultEnvelope>,
    pub items: Vec<EncryptedItemEnvelope>,
}

/// SSE `sync_available` event payload (`GET /v1/events`). Carries no
/// ciphertext, only the newest `sync_seq` the client may pull up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseSyncAvailableEvent {
    pub sync_seq: i64,
}

// ---------------------------------------------------------------------------
// Trash & Item revision history
// ---------------------------------------------------------------------------

/// `GET /v1/trash` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashListResponse {
    pub items: Vec<EncryptedItemEnvelope>,
}

/// One archived item revision returned by
/// `GET /v1/vaults/{vault_id}/items/{item_id}/revisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRevisionEnvelope {
    pub id: Uuid,
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub revision: u64,
    pub key_version: u32,
    pub wrapped_item_key_b64: String,
    pub ciphertext_b64: String,
    #[serde(with = "time::serde::rfc3339")]
    pub archived_at: OffsetDateTime,
}

/// `GET /v1/vaults/{vault_id}/items/{item_id}/revisions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRevisionsResponse {
    pub revisions: Vec<ItemRevisionEnvelope>,
}

// ---------------------------------------------------------------------------
// Vault sharing & key rotation (Phase 3)
// ---------------------------------------------------------------------------

/// `GET /v1/accounts/public-key?email=...` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPublicKeyResponse {
    pub account_id: Uuid,
    pub email_normalized: String,
    pub identity_x25519_pub_b64: String,
    pub identity_ed25519_pub_b64: String,
}

/// One member entry returned by vault sharing endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMemberInfo {
    pub account_id: Uuid,
    pub email_normalized: String,
    pub role: String,
    pub key_version: u32,
    pub wrap_kind: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// `GET /v1/vaults/{vault_id}/members` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMembersResponse {
    pub members: Vec<VaultMemberInfo>,
}

/// `POST /v1/vaults/{vault_id}/members` request (owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddVaultMemberRequest {
    pub account_id: Uuid,
    pub role: String,
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    #[serde(default = "default_wrap_kind")]
    pub wrap_kind: String,
}

/// `PATCH /v1/vaults/{vault_id}/members/{account_id}` request (owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVaultMemberRoleRequest {
    pub role: String,
}

/// Re-wrapped vault key for one current member during vault key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateVaultKeyMemberWrap {
    pub account_id: Uuid,
    pub wrapped_vault_key_b64: String,
    #[serde(default = "default_wrap_kind")]
    pub wrap_kind: String,
}

/// `POST /v1/vaults/{vault_id}/rotate-key` request (owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateVaultKeyRequest {
    pub new_key_version: u32,
    pub expected_revision: u64,
    pub ciphertext_b64: String,
    pub member_wraps: Vec<RotateVaultKeyMemberWrap>,
}

// ---------------------------------------------------------------------------
// Encrypted file attachments (Phase 3)
// ---------------------------------------------------------------------------

/// `POST /v1/vaults/{vault_id}/items/{item_id}/attachments` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentUploadRequest {
    pub id: Uuid,
    pub key_version: u32,
    pub ciphertext_b64: String,
    pub size_bytes: u64,
    pub sha256_b64: String,
}

/// Metadata for a stored encrypted attachment (no ciphertext bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMetadataResponse {
    pub id: Uuid,
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub key_version: u32,
    pub size_bytes: u64,
    pub sha256_b64: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// `GET /v1/vaults/{vault_id}/items/{item_id}/attachments/{attachment_id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentDownloadResponse {
    pub id: Uuid,
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub key_version: u32,
    pub size_bytes: u64,
    pub sha256_b64: String,
    pub ciphertext_b64: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// `GET /v1/vaults/{vault_id}/items/{item_id}/attachments` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentListResponse {
    pub attachments: Vec<AttachmentMetadataResponse>,
}

// ---------------------------------------------------------------------------
// Zero-Knowledge One-Time Device Pairing (Web QR -> Browser Extension / Mobile)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePairCreateRequest {
    /// Rust-encrypted `SessionEnvelope` JSON sealed under an ephemeral 32-byte
    /// pairing key that lives strictly in the client-rendered QR code (never
    /// transmitted to the server).
    pub envelope_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePairCreateResponse {
    /// Single-use, 256-bit URL-safe pairing identifier.
    pub pair_id: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePairClaimRequest {
    pub pair_id: String,
    #[serde(default)]
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePairClaimResponse {
    pub account_id: Uuid,
    pub email: String,
    pub account_salt_b64: String,
    #[serde(default = "default_kdf_version_v1")]
    pub kdf_version: u8,
    pub account_key_version: u32,
    pub envelope_json: String,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub access_token_expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub refresh_token_expires_at: OffsetDateTime,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use std::collections::BTreeSet;
    use std::fmt::Debug;

    fn ts() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    fn roundtrip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug,
    {
        let json = serde_json::to_string(value).unwrap();
        let back: T = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, value, "roundtrip via {json}");
    }

    fn vault_envelope() -> EncryptedVaultEnvelope {
        EncryptedVaultEnvelope {
            id: Uuid::from_u128(0x11),
            key_version: 1,
            wrapped_vault_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            revision: 3,
            sync_seq: 42,
            updated_at: ts(),
            deleted_at: None,
            wrap_kind: "account_key".to_owned(),
            granted_by_ed25519_pub_b64: None,
        }
    }

    fn item_envelope() -> EncryptedItemEnvelope {
        EncryptedItemEnvelope {
            id: Uuid::from_u128(0x22),
            vault_id: Uuid::from_u128(0x11),
            key_version: 1,
            wrapped_item_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            revision: 2,
            sync_seq: 43,
            updated_at: ts(),
            deleted_at: Some(ts()),
        }
    }

    #[test]
    fn sse_event_roundtrip() {
        let ev = SseSyncAvailableEvent { sync_seq: 42 };
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(s, r#"{"sync_seq":42}"#);
        roundtrip(&ev);
    }

    #[test]
    fn auth_dtos_roundtrip() {
        let argon2 = Argon2ParamsDto {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        };
        roundtrip(&argon2);
        roundtrip(&RegisterPrepareRequest {
            email: "user@example.com".to_owned(),
        });
        roundtrip(&RegisterPrepareResponse {
            registration_id: Uuid::from_u128(1),
            account_id: Uuid::from_u128(2),
            account_salt_b64: "c2FsdA==".to_owned(),
            argon2,
            kdf_version: 2,
        });
        roundtrip(&RegisterStartRequest {
            registration_id: Uuid::from_u128(1),
            registration_request_b64: "cmVx".to_owned(),
        });
        roundtrip(&RegisterStartResponse {
            registration_response_b64: "cmVz".to_owned(),
        });
        let initial_vault = InitialVaultRequest {
            id: Uuid::from_u128(3),
            key_version: 1,
            wrapped_vault_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
        };
        roundtrip(&initial_vault);
        roundtrip(&RegisterFinishRequest {
            registration_id: Uuid::from_u128(1),
            registration_upload_b64: "dXBsb2Fk".to_owned(),
            wrapped_account_key_b64: "d3JhcHBlZA==".to_owned(),
            account_key_version: 1,
            identity_x25519_pub_b64: "eDI1NTE5".to_owned(),
            identity_ed25519_pub_b64: "ZWQyNTUxOQ==".to_owned(),
            wrapped_identity_priv_b64: "d3JhcHBlZA==".to_owned(),
            initial_vault,
            kdf_version: Some(2),
            wrapped_account_key_recovery_b64: Some("cmVj".to_owned()),
            recovery_key_verifier_b64: Some("dmVy".to_owned()),
        });
        roundtrip(&RegisterFinishResponse {
            account_id: Uuid::from_u128(2),
            vault_id: Uuid::from_u128(3),
        });
        roundtrip(&LoginPrepareRequest {
            email: "user@example.com".to_owned(),
        });
        roundtrip(&LoginPrepareResponse {
            account_salt_b64: "c2FsdA==".to_owned(),
            argon2,
            kdf_version: 2,
        });
        roundtrip(&LoginStartRequest {
            email: "user@example.com".to_owned(),
            credential_request_b64: "cmVx".to_owned(),
        });
        roundtrip(&LoginStartResponse {
            login_id: Uuid::from_u128(4),
            credential_response_b64: "cmVz".to_owned(),
        });
        roundtrip(&LoginFinishRequest {
            login_id: Uuid::from_u128(4),
            credential_finalization_b64: "Zmlu".to_owned(),
            device_name: "test device".to_owned(),
        });
        let auth_payload = AuthenticatedLoginResponse {
            account_id: Uuid::from_u128(2),
            access_token: "access".to_owned(),
            refresh_token: "refresh".to_owned(),
            access_token_expires_at: ts(),
            refresh_token_expires_at: ts(),
            wrapped_account_key_b64: "d3JhcHBlZA==".to_owned(),
            account_key_version: 1,
            wrapped_identity_priv_b64: "d3JhcHBlZA==".to_owned(),
            identity_x25519_pub_b64: "eDI1NTE5".to_owned(),
            identity_ed25519_pub_b64: "ZWQyNTUxOQ==".to_owned(),
        };
        roundtrip(&auth_payload);
        roundtrip(&LoginFinishResponse::Authenticated(auth_payload));
        roundtrip(&LoginFinishResponse::Requires2fa {
            challenge_id: Uuid::from_u128(5),
            methods: vec!["totp".to_owned(), "recovery_code".to_owned()],
        });
        roundtrip(&Login2faRequest {
            challenge_id: Uuid::from_u128(5),
            code: "123456".to_owned(),
        });
        roundtrip(&TwoFactorStatusResponse {
            totp_enabled: true,
            recovery_codes_remaining: 10,
        });
        roundtrip(&TotpSetupResponse {
            setup_id: Uuid::from_u128(6),
            secret_base32: "JBSWY3DPEHPK3PXP".to_owned(),
            otpauth_uri: "otpauth://totp/Passwowld:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Passwowld&algorithm=SHA1&digits=6&period=30".to_owned(),
        });
        roundtrip(&TotpConfirmRequest {
            setup_id: Uuid::from_u128(6),
            totp_code: "123456".to_owned(),
        });
        roundtrip(&TotpConfirmResponse {
            recovery_codes: vec!["ABCD-EFGH-JKLM".to_owned()],
        });
        roundtrip(&TotpDisableRequest {
            code: "123456".to_owned(),
        });
        roundtrip(&PasswordChangePrepareResponse {
            password_change_id: Uuid::from_u128(7),
            account_id: Uuid::from_u128(2),
            current_account_salt_b64: "c2FsdDE=".to_owned(),
            current_argon2: argon2,
            new_account_salt_b64: "c2FsdDI=".to_owned(),
            new_argon2: argon2,
            current_kdf_version: 2,
            new_kdf_version: 2,
        });
        roundtrip(&PasswordChangeStartRequest {
            password_change_id: Uuid::from_u128(7),
            current_credential_request_b64: "cmVxMQ==".to_owned(),
            new_registration_request_b64: "cmVxMg==".to_owned(),
        });
        roundtrip(&PasswordChangeStartResponse {
            current_credential_response_b64: "cmVzMQ==".to_owned(),
            new_registration_response_b64: "cmVzMg==".to_owned(),
        });
        roundtrip(&PasswordChangeFinishRequest {
            password_change_id: Uuid::from_u128(7),
            current_credential_finalization_b64: "Zmlu".to_owned(),
            new_registration_upload_b64: "dXBsb2Fk".to_owned(),
            wrapped_account_key_b64: "d3JhcHBlZA==".to_owned(),
            wrapped_identity_priv_b64: "aWRlbnRpdHk=".to_owned(),
            account_key_version: 2,
            new_kdf_version: Some(2),
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        });
        roundtrip(&RecoveryKeyStatusResponse {
            configured: true,
            account_key_version: 2,
            updated_at: Some(OffsetDateTime::UNIX_EPOCH),
        });
        roundtrip(&SetRecoveryKeyRequest {
            wrapped_account_key_recovery_b64: "cmVj".to_owned(),
            recovery_key_verifier_b64: "dmVy".to_owned(),
            account_key_version: 2,
        });
        roundtrip(&RecoverPrepareRequest {
            email: "user@example.com".to_owned(),
        });
        roundtrip(&RecoverPrepareResponse {
            account_id: Uuid::from_u128(2),
            account_salt_b64: "c2FsdA==".to_owned(),
            argon2,
            kdf_version: 2,
        });
        roundtrip(&RecoverStartRequest {
            email: "user@example.com".to_owned(),
            recovery_key_verifier_b64: "dmVy".to_owned(),
            registration_request_b64: "cmVx".to_owned(),
        });
        roundtrip(&RecoverStartResponse {
            recovery_session_id: Uuid::from_u128(9),
            account_id: Uuid::from_u128(2),
            new_account_salt_b64: "c2FsdDI=".to_owned(),
            new_argon2: argon2,
            registration_response_b64: "cmVz".to_owned(),
            wrapped_account_key_recovery_b64: "cmVj".to_owned(),
            wrapped_identity_priv_b64: "d2lw".to_owned(),
            account_key_version: 1,
        });
        roundtrip(&RecoverFinishRequest {
            recovery_session_id: Uuid::from_u128(9),
            registration_upload_b64: "dXA=".to_owned(),
            wrapped_account_key_b64: "d2Fr".to_owned(),
            wrapped_identity_priv_b64: "d2lwMg==".to_owned(),
            wrapped_account_key_recovery_b64: "cmVjMg==".to_owned(),
            recovery_key_verifier_b64: "dmVyMg==".to_owned(),
            account_key_version: 2,
        });
        roundtrip(&RecoverFinishResponse {
            account_key_version: 2,
            revoked_sessions: 1,
        });
        roundtrip(&PasswordChangeFinishResponse {
            account_key_version: 2,
            revoked_sessions: 1,
        });
        roundtrip(&SessionsListResponse {
            sessions: vec![SessionInfo {
                id: Uuid::from_u128(8),
                device_name: "laptop".to_owned(),
                created_at: ts(),
                last_used_at: ts(),
                expires_at: ts(),
                is_current: true,
            }],
        });
        roundtrip(&RevokeSessionsResponse {
            revoked_sessions: 2,
        });
        roundtrip(&RefreshRequest {
            refresh_token: "refresh".to_owned(),
        });
        roundtrip(&RefreshResponse {
            access_token: "access2".to_owned(),
            refresh_token: "refresh2".to_owned(),
            access_token_expires_at: ts(),
            refresh_token_expires_at: ts(),
        });
        roundtrip(&LogoutRequest {
            refresh_token: Some("refresh".to_owned()),
        });
        roundtrip(&LogoutRequest {
            refresh_token: None,
        });
    }

    #[test]
    fn vault_item_sync_dtos_roundtrip() {
        roundtrip(&ApiErrorResponse {
            code: error_codes::INVALID_CREDENTIALS.to_owned(),
            message: "invalid credentials".to_owned(),
        });
        roundtrip(&ServerStatusResponse {
            service: "passwowld".to_owned(),
            version: "0.1.0".to_owned(),
            protocol_version: 1,
            database_backend: "postgresql".to_owned(),
            registration_enabled: true,
        });
        roundtrip(&vault_envelope());
        roundtrip(&item_envelope());
        roundtrip(&VaultCreateRequest {
            id: Uuid::from_u128(0x11),
            key_version: 1,
            wrapped_vault_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            expected_revision: 0,
        });
        roundtrip(&VaultUpdateRequest {
            key_version: 1,
            wrapped_vault_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            expected_revision: 3,
        });
        roundtrip(&VaultConflictResponse {
            code: error_codes::REVISION_CONFLICT.to_owned(),
            message: "revision conflict".to_owned(),
            current_vault: vault_envelope(),
        });
        roundtrip(&ItemUpsertRequest {
            id: Uuid::from_u128(0x22),
            key_version: 1,
            wrapped_item_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            expected_revision: 0,
        });
        roundtrip(&ConflictResponse {
            code: error_codes::REVISION_CONFLICT.to_owned(),
            message: "revision conflict".to_owned(),
            current_item: item_envelope(),
        });
        roundtrip(&SyncPullResponse {
            server_sync_seq: 43,
            has_more: false,
            vaults: vec![vault_envelope()],
            items: vec![item_envelope()],
        });
        roundtrip(&TrashListResponse {
            items: vec![item_envelope()],
        });
        roundtrip(&ItemRevisionsResponse {
            revisions: vec![ItemRevisionEnvelope {
                id: Uuid::from_u128(0x33),
                item_id: Uuid::from_u128(0x22),
                vault_id: Uuid::from_u128(0x11),
                revision: 1,
                key_version: 1,
                wrapped_item_key_b64: "d3JhcHBlZA==".to_owned(),
                ciphertext_b64: "Y2lwaGVy".to_owned(),
                archived_at: ts(),
            }],
        });
    }

    #[test]
    fn exact_wire_field_names() {
        // Registration prepare: nested argon2 object, *_b64 naming.
        let prepare = RegisterPrepareResponse {
            registration_id: Uuid::from_u128(1),
            account_id: Uuid::from_u128(2),
            account_salt_b64: "c2FsdA==".to_owned(),
            argon2: Argon2ParamsDto {
                memory_kib: 65_536,
                iterations: 3,
                parallelism: 4,
            },
            kdf_version: 2,
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&prepare).unwrap()).unwrap();
        assert_eq!(json["account_salt_b64"], "c2FsdA==");
        assert_eq!(json["argon2"]["memory_kib"], 65_536);
        assert_eq!(json["argon2"]["iterations"], 3);
        assert_eq!(json["argon2"]["parallelism"], 4);
        assert!(json.get("registration_id").is_some());
        assert!(json.get("account_id").is_some());

        // Login finish: tagged enum with RFC 3339 timestamps on authenticated branch.
        let finish = LoginFinishResponse::Authenticated(AuthenticatedLoginResponse {
            account_id: Uuid::from_u128(2),
            access_token: "access".to_owned(),
            refresh_token: "refresh".to_owned(),
            access_token_expires_at: ts(),
            refresh_token_expires_at: ts(),
            wrapped_account_key_b64: "d3JhcHBlZA==".to_owned(),
            account_key_version: 1,
            wrapped_identity_priv_b64: "d3JhcHBlZA==".to_owned(),
            identity_x25519_pub_b64: "eDI1NTE5".to_owned(),
            identity_ed25519_pub_b64: "ZWQyNTUxOQ==".to_owned(),
        });
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&finish).unwrap()).unwrap();
        assert_eq!(json["status"], "authenticated");
        assert_eq!(json["access_token_expires_at"], "2023-11-14T22:13:20Z");
        assert_eq!(json["refresh_token_expires_at"], "2023-11-14T22:13:20Z");
        assert_eq!(json["account_key_version"], 1);

        let challenge = LoginFinishResponse::Requires2fa {
            challenge_id: Uuid::from_u128(9),
            methods: vec!["totp".to_owned(), "recovery_code".to_owned()],
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&challenge).unwrap()).unwrap();
        assert_eq!(json["status"], "requires_2fa");
        assert_eq!(json["challenge_id"], "00000000-0000-0000-0000-000000000009");
        assert_eq!(json["methods"][0], "totp");
        assert!(json.get("access_token").is_none());
        assert!(json.get("wrapped_account_key_b64").is_none());

        // Item upsert carries the client-generated id.
        let upsert = ItemUpsertRequest {
            id: Uuid::from_u128(0x22),
            key_version: 1,
            wrapped_item_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: "Y2lwaGVy".to_owned(),
            expected_revision: 0,
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&upsert).unwrap()).unwrap();
        assert_eq!(json["id"], "00000000-0000-0000-0000-000000000022");
        assert_eq!(json["expected_revision"], 0);

        // Envelope tombstone / non-tombstone deleted_at shapes.
        let alive: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&vault_envelope()).unwrap()).unwrap();
        assert!(alive["deleted_at"].is_null());
        assert_eq!(alive["updated_at"], "2023-11-14T22:13:20Z");
        let dead: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&item_envelope()).unwrap()).unwrap();
        assert_eq!(dead["deleted_at"], "2023-11-14T22:13:20Z");
    }

    #[test]
    fn logout_request_refresh_token_is_optional() {
        let empty: LogoutRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.refresh_token, None);
        let null: LogoutRequest = serde_json::from_str(r#"{"refresh_token":null}"#).unwrap();
        assert_eq!(null.refresh_token, None);
        let some: LogoutRequest = serde_json::from_str(r#"{"refresh_token":"abc"}"#).unwrap();
        assert_eq!(some.refresh_token.as_deref(), Some("abc"));
    }

    #[test]
    fn envelope_deleted_at_defaults_to_none_when_absent() {
        let json = r#"{
            "id": "00000000-0000-0000-0000-000000000011",
            "key_version": 1,
            "wrapped_vault_key_b64": "d3JhcHBlZA==",
            "ciphertext_b64": "Y2lwaGVy",
            "revision": 3,
            "sync_seq": 42,
            "updated_at": "2023-11-14T22:13:20Z"
        }"#;
        let envelope: EncryptedVaultEnvelope = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.deleted_at, None);
        assert_eq!(envelope.wrap_kind, "account_key");
        assert_eq!(envelope.granted_by_ed25519_pub_b64, None);
        assert_eq!(envelope, vault_envelope());
    }

    #[test]
    fn phase3_sharing_and_attachment_dtos_roundtrip() {
        roundtrip(&AccountPublicKeyResponse {
            account_id: Uuid::from_u128(1),
            email_normalized: "bob@example.com".to_owned(),
            identity_x25519_pub_b64: "eDI1NTE5".to_owned(),
            identity_ed25519_pub_b64: "ZWQyNTUxOQ==".to_owned(),
        });
        let member = VaultMemberInfo {
            account_id: Uuid::from_u128(2),
            email_normalized: "bob@example.com".to_owned(),
            role: "viewer".to_owned(),
            key_version: 1,
            wrap_kind: "x25519_share".to_owned(),
            created_at: ts(),
        };
        roundtrip(&VaultMembersResponse {
            members: vec![member],
        });
        roundtrip(&AddVaultMemberRequest {
            account_id: Uuid::from_u128(2),
            role: "viewer".to_owned(),
            key_version: 1,
            wrapped_vault_key_b64: "c2hhcmVk".to_owned(),
            wrap_kind: "x25519_share".to_owned(),
        });
        roundtrip(&UpdateVaultMemberRoleRequest {
            role: "editor".to_owned(),
        });
        roundtrip(&RotateVaultKeyRequest {
            new_key_version: 2,
            expected_revision: 1,
            ciphertext_b64: "Y2lwaGVyMg==".to_owned(),
            member_wraps: vec![RotateVaultKeyMemberWrap {
                account_id: Uuid::from_u128(1),
                wrapped_vault_key_b64: "d3JhcDI=".to_owned(),
                wrap_kind: "account_key".to_owned(),
            }],
        });
        let meta = AttachmentMetadataResponse {
            id: Uuid::from_u128(9),
            item_id: Uuid::from_u128(8),
            vault_id: Uuid::from_u128(7),
            key_version: 1,
            size_bytes: 1234,
            sha256_b64: "ZGlnZXN0".to_owned(),
            created_at: ts(),
        };
        roundtrip(&AttachmentUploadRequest {
            id: Uuid::from_u128(9),
            key_version: 1,
            ciphertext_b64: "YXR0YWNo".to_owned(),
            size_bytes: 1234,
            sha256_b64: "ZGlnZXN0".to_owned(),
        });
        roundtrip(&AttachmentListResponse {
            attachments: vec![meta],
        });
        roundtrip(&AttachmentDownloadResponse {
            id: Uuid::from_u128(9),
            item_id: Uuid::from_u128(8),
            vault_id: Uuid::from_u128(7),
            key_version: 1,
            size_bytes: 1234,
            sha256_b64: "ZGlnZXN0".to_owned(),
            ciphertext_b64: "YXR0YWNo".to_owned(),
            created_at: ts(),
        });
    }

    #[test]
    fn error_codes_have_stable_unique_values() {
        let all = [
            error_codes::INVALID_REQUEST,
            error_codes::INVALID_CREDENTIALS,
            error_codes::INVALID_2FA_CODE,
            error_codes::REGISTRATION_DISABLED,
            error_codes::EMAIL_ALREADY_REGISTERED,
            error_codes::UNAUTHORIZED,
            error_codes::INVALID_REFRESH_TOKEN,
            error_codes::REFRESH_TOKEN_REUSE_DETECTED,
            error_codes::RATE_LIMITED,
            error_codes::NOT_FOUND,
            error_codes::FORBIDDEN,
            error_codes::REVISION_CONFLICT,
            error_codes::ALREADY_EXISTS,
            error_codes::INTERNAL_ERROR,
            error_codes::DATABASE_UNAVAILABLE,
        ];
        assert_eq!(
            all,
            [
                "invalid_request",
                "invalid_credentials",
                "invalid_2fa_code",
                "registration_disabled",
                "email_already_registered",
                "unauthorized",
                "invalid_refresh_token",
                "refresh_token_reuse_detected",
                "rate_limited",
                "not_found",
                "forbidden",
                "revision_conflict",
                "already_exists",
                "internal_error",
                "database_unavailable",
            ]
        );
        let unique: BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len());
    }
}
