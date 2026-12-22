//! Phase 1B account-management endpoints:
//! - Account 2FA (TOTP setup/confirm/disable/status + single-use recovery codes)
//! - Zero-knowledge master password change (with current OPAQUE verification)
//! - Device / session listing and revocation

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use passwowld_core_crypto::{server_login_start, server_register_finish, server_register_start};
use passwowld_core_sync::{
    Argon2ParamsDto, PasswordChangeFinishRequest, PasswordChangeFinishResponse,
    PasswordChangePrepareResponse, PasswordChangeStartRequest, PasswordChangeStartResponse,
    RecoveryKeyStatusResponse, RevokeSessionsResponse, SessionInfo, SessionsListResponse,
    SetRecoveryKeyRequest, TotpConfirmRequest, TotpConfirmResponse, TotpDisableRequest,
    TotpSetupResponse, TwoFactorStatusResponse,
};
use rand_core::{OsRng, RngCore};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::auth::{AuthUser, MAX_2FA_ATTEMPTS, argon2_dto, verify_and_consume_2fa_code};
use crate::error::{
    ApiError, ApiJson, MAX_OPAQUE_MESSAGE_LEN, MAX_WRAPPED_KEY_LEN, decode_b64, decode_b64_exact,
    encode_b64, validate_key_version,
};
use crate::state::{
    AppState, MAX_PENDING_ENTRIES, Pending2faSetup, PendingPasswordChange, ensure_pending_capacity,
    lock,
};
use crate::totp::{
    TotpSecret, build_otpauth_uri, encrypt_totp_secret, generate_recovery_codes, verify_totp_code,
};

const TOTP_SETUP_TTL: Duration = Duration::minutes(10);
const PASSWORD_CHANGE_TTL: Duration = Duration::minutes(10);

fn parse_path_uuid(raw: &str, field: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiError::invalid_request(format!("{field} is not a valid UUID")))
}

// ---------------------------------------------------------------------------
// Account 2FA (TOTP + recovery codes)
// ---------------------------------------------------------------------------

pub(crate) async fn two_factor_status(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<TwoFactorStatusResponse>, ApiError> {
    let pool = state.require_db()?;
    let totp_enabled: bool =
        sqlx::query_scalar("SELECT totp_2fa_enabled FROM accounts WHERE id = $1")
            .bind(user.account_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_recovery_codes
         WHERE account_id = $1 AND used_at IS NULL",
    )
    .bind(user.account_id)
    .fetch_one(pool)
    .await?;
    Ok(Json(TwoFactorStatusResponse {
        totp_enabled,
        recovery_codes_remaining: usize::try_from(remaining).unwrap_or_default(),
    }))
}

#[derive(sqlx::FromRow)]
struct TotpSetupAccountRow {
    email_normalized: String,
    totp_2fa_enabled: bool,
}

pub(crate) async fn totp_setup(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<TotpSetupResponse>, ApiError> {
    let pool = state.require_db()?;
    let account: TotpSetupAccountRow =
        sqlx::query_as("SELECT email_normalized, totp_2fa_enabled FROM accounts WHERE id = $1")
            .bind(user.account_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
    if account.totp_2fa_enabled {
        return Err(ApiError::already_exists("totp 2fa is already enabled"));
    }

    let secret = TotpSecret::generate();
    let secret_base32 = secret.to_base32();
    let otpauth_uri = build_otpauth_uri(&account.email_normalized, &secret_base32);
    let setup_id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    state.prune_pending(now);
    {
        let mut setups = lock(&state.pending_2fa_setups);
        ensure_pending_capacity(&setups, MAX_PENDING_ENTRIES)?;
        setups.insert(
            setup_id,
            Pending2faSetup {
                account_id: user.account_id,
                secret,
                attempts: 0,
                expires_at: now + TOTP_SETUP_TTL,
            },
        );
    }

    Ok(Json(TotpSetupResponse {
        setup_id,
        secret_base32,
        otpauth_uri,
    }))
}

pub(crate) async fn totp_confirm(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<TotpConfirmRequest>,
) -> Result<Json<TotpConfirmResponse>, ApiError> {
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    let secret = {
        let mut setups = lock(&state.pending_2fa_setups);
        let Some(entry) = setups.get_mut(&req.setup_id) else {
            return Err(ApiError::invalid_2fa_code());
        };
        if entry.account_id != user.account_id
            || entry.expires_at <= now
            || entry.attempts >= MAX_2FA_ATTEMPTS
        {
            if entry.expires_at <= now || entry.attempts >= MAX_2FA_ATTEMPTS {
                setups.remove(&req.setup_id);
            }
            return Err(ApiError::invalid_2fa_code());
        }
        entry.attempts += 1;
        entry.secret.clone()
    };

    let Some(matched_step) = verify_totp_code(&secret, &req.totp_code, now.unix_timestamp(), None)
    else {
        let mut setups = lock(&state.pending_2fa_setups);
        if setups
            .get(&req.setup_id)
            .is_some_and(|e| e.attempts >= MAX_2FA_ATTEMPTS)
        {
            setups.remove(&req.setup_id);
        }
        return Err(ApiError::invalid_2fa_code());
    };

    // Consume setup once before committing.
    let consumed = lock(&state.pending_2fa_setups)
        .remove(&req.setup_id)
        .filter(|e| e.account_id == user.account_id && e.expires_at > now)
        .ok_or_else(ApiError::invalid_2fa_code)?;

    let secret_enc = encrypt_totp_secret(&state.kms_key, user.account_id, &consumed.secret)?;
    let recovery = generate_recovery_codes(user.account_id);

    let mut tx = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE accounts
         SET totp_2fa_enabled = TRUE,
             totp_2fa_secret_enc = $2,
             totp_2fa_last_step = $3,
             updated_at = $4
         WHERE id = $1 AND totp_2fa_enabled = FALSE",
    )
    .bind(user.account_id)
    .bind(&secret_enc)
    .bind(matched_step)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::already_exists("totp 2fa is already enabled"));
    }

    sqlx::query("DELETE FROM account_recovery_codes WHERE account_id = $1")
        .bind(user.account_id)
        .execute(&mut *tx)
        .await?;

    let mut recovery_codes = Vec::with_capacity(recovery.len());
    for (code, hash) in recovery {
        sqlx::query(
            "INSERT INTO account_recovery_codes (id, account_id, code_hash, created_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(user.account_id)
        .bind(hash.as_slice())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        recovery_codes.push(code);
    }
    tx.commit().await?;

    Ok(Json(TotpConfirmResponse { recovery_codes }))
}

pub(crate) async fn totp_disable(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<TotpDisableRequest>,
) -> Result<StatusCode, ApiError> {
    if req.code.trim().is_empty() || req.code.len() > 64 {
        return Err(ApiError::invalid_2fa_code());
    }
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    let enabled: bool = sqlx::query_scalar("SELECT totp_2fa_enabled FROM accounts WHERE id = $1")
        .bind(user.account_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if !enabled {
        return Err(ApiError::invalid_request("totp 2fa is not enabled"));
    }

    let ok = verify_and_consume_2fa_code(&state, pool, user.account_id, &req.code, now).await?;
    if !ok {
        return Err(ApiError::invalid_2fa_code());
    }

    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE accounts
         SET totp_2fa_enabled = FALSE,
             totp_2fa_secret_enc = NULL,
             totp_2fa_last_step = NULL,
             updated_at = $2
         WHERE id = $1",
    )
    .bind(user.account_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM account_recovery_codes WHERE account_id = $1")
        .bind(user.account_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Master password change (zero-knowledge, current password verified via OPAQUE)
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct PasswordPrepareRow {
    email_normalized: String,
    account_salt: Vec<u8>,
    argon2_memory_kib: i32,
    argon2_iterations: i32,
    argon2_parallelism: i32,
    kdf_version: i16,
}

pub(crate) async fn password_prepare(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<PasswordChangePrepareResponse>, ApiError> {
    let pool = state.require_db()?;
    let row: PasswordPrepareRow = sqlx::query_as(
        "SELECT email_normalized, account_salt,
                argon2_memory_kib, argon2_iterations, argon2_parallelism, kdf_version
         FROM accounts WHERE id = $1",
    )
    .bind(user.account_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(ApiError::unauthorized)?;

    let current_argon2 = Argon2ParamsDto {
        memory_kib: u32::try_from(row.argon2_memory_kib).unwrap_or_default(),
        iterations: u32::try_from(row.argon2_iterations).unwrap_or_default(),
        parallelism: u32::try_from(row.argon2_parallelism).unwrap_or_default(),
    };
    let mut new_account_salt = [0u8; 16];
    OsRng.fill_bytes(&mut new_account_salt);
    let new_argon2 = state.argon2_params;
    let password_change_id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    state.prune_pending(now);
    {
        let mut pending = lock(&state.pending_password_changes);
        ensure_pending_capacity(&pending, MAX_PENDING_ENTRIES)?;
        pending.insert(
            password_change_id,
            PendingPasswordChange {
                account_id: user.account_id,
                email_normalized: row.email_normalized,
                new_account_salt,
                new_argon2,
                current_server_login: None,
                expires_at: now + PASSWORD_CHANGE_TTL,
            },
        );
    }

    Ok(Json(PasswordChangePrepareResponse {
        password_change_id,
        account_id: user.account_id,
        current_account_salt_b64: encode_b64(&row.account_salt),
        current_argon2,
        new_account_salt_b64: encode_b64(&new_account_salt),
        new_argon2: argon2_dto(new_argon2),
        current_kdf_version: u8::try_from(row.kdf_version).unwrap_or(1),
        new_kdf_version: 2,
    }))
}

pub(crate) async fn password_start(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<PasswordChangeStartRequest>,
) -> Result<Json<PasswordChangeStartResponse>, ApiError> {
    let current_request = decode_b64(
        "current_credential_request_b64",
        &req.current_credential_request_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let new_request = decode_b64(
        "new_registration_request_b64",
        &req.new_registration_request_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    let email = {
        let pending = lock(&state.pending_password_changes);
        let entry = pending
            .get(&req.password_change_id)
            .filter(|p| {
                p.account_id == user.account_id
                    && p.expires_at > now
                    && p.current_server_login.is_none()
            })
            .ok_or_else(|| {
                ApiError::invalid_request("password change session expired or unknown")
            })?;
        entry.email_normalized.clone()
    };

    let password_file: Vec<u8> =
        sqlx::query_scalar("SELECT opaque_password_file FROM accounts WHERE id = $1")
            .bind(user.account_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(ApiError::unauthorized)?;

    let (server_login_state, current_response) = server_login_start(
        &state.opaque_setup,
        Some(&password_file),
        &email,
        &current_request,
    )
    .map_err(|_| ApiError::invalid_request("invalid OPAQUE credential request"))?;
    let new_response = server_register_start(&state.opaque_setup, &email, &new_request)
        .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration request"))?;

    {
        let mut pending = lock(&state.pending_password_changes);
        let entry = pending
            .get_mut(&req.password_change_id)
            .filter(|p| {
                p.account_id == user.account_id
                    && p.expires_at > now
                    && p.current_server_login.is_none()
            })
            .ok_or_else(|| {
                ApiError::invalid_request("password change session expired or unknown")
            })?;
        entry.current_server_login = Some(server_login_state);
    }

    Ok(Json(PasswordChangeStartResponse {
        current_credential_response_b64: encode_b64(&current_response),
        new_registration_response_b64: encode_b64(&new_response),
    }))
}

pub(crate) async fn password_finish(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<PasswordChangeFinishRequest>,
) -> Result<Json<PasswordChangeFinishResponse>, ApiError> {
    let current_finalization = decode_b64(
        "current_credential_finalization_b64",
        &req.current_credential_finalization_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let new_upload = decode_b64(
        "new_registration_upload_b64",
        &req.new_registration_upload_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let wrapped_account_key = decode_b64(
        "wrapped_account_key_b64",
        &req.wrapped_account_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let wrapped_identity_priv = decode_b64(
        "wrapped_identity_priv_b64",
        &req.wrapped_identity_priv_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let new_key_version_i32 = validate_key_version(req.account_key_version)?;
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    // One-time consumption bound to the calling account.
    let pending = lock(&state.pending_password_changes)
        .remove(&req.password_change_id)
        .filter(|p| p.account_id == user.account_id && p.expires_at > now)
        .ok_or_else(|| ApiError::invalid_request("password change session expired or unknown"))?;
    let current_server_login = pending
        .current_server_login
        .ok_or_else(|| ApiError::invalid_request("password/start must be called before finish"))?;

    // Verify knowledge of the current master password + secret key via OPAQUE.
    let _session_key = current_server_login
        .finish(&current_finalization)
        .map_err(|_| ApiError::invalid_credentials())?;

    let new_password_file = server_register_finish(&new_upload)
        .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration upload"))?;
    let argon2_memory =
        i32::try_from(pending.new_argon2.memory_kib).map_err(|_| ApiError::internal())?;
    let argon2_iterations =
        i32::try_from(pending.new_argon2.iterations).map_err(|_| ApiError::internal())?;
    let argon2_parallelism =
        i32::try_from(pending.new_argon2.parallelism).map_err(|_| ApiError::internal())?;

    let mut tx = pool.begin().await?;
    let current_version_i32: i32 =
        sqlx::query_scalar("SELECT account_key_version FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(user.account_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
    let current_version = u32::try_from(current_version_i32).unwrap_or_default();
    let expected_next = current_version
        .checked_add(1)
        .ok_or_else(|| ApiError::invalid_request("account_key_version overflow"))?;
    if req.account_key_version != expected_next {
        return Err(ApiError::invalid_request(format!(
            "account_key_version must equal {expected_next}"
        )));
    }

    let new_kdf_version: Option<i16> = match req.new_kdf_version {
        None => None,
        Some(1) => Some(1),
        Some(2) => Some(2),
        Some(_) => return Err(ApiError::invalid_request("new_kdf_version must be 1 or 2")),
    };
    let (wrapped_recovery, recovery_verifier) = match (
        &req.wrapped_account_key_recovery_b64,
        &req.recovery_key_verifier_b64,
    ) {
        (Some(w), Some(v)) => (
            Some(decode_b64(
                "wrapped_account_key_recovery_b64",
                w,
                MAX_WRAPPED_KEY_LEN,
            )?),
            Some(decode_b64_exact("recovery_key_verifier_b64", v, 32)?),
        ),
        (None, None) => (None, None),
        _ => {
            return Err(ApiError::invalid_request(
                "wrapped_account_key_recovery_b64 and recovery_key_verifier_b64 must be provided together",
            ));
        }
    };
    let recovery_updated_at = wrapped_recovery.as_ref().map(|_| now);

    sqlx::query(
        "UPDATE accounts
         SET account_salt = $2,
             argon2_memory_kib = $3,
             argon2_iterations = $4,
             argon2_parallelism = $5,
             opaque_password_file = $6,
             wrapped_account_key = $7,
             wrapped_identity_priv = $8,
             account_key_version = $9,
             kdf_version = COALESCE($11, kdf_version),
             wrapped_account_key_recovery = COALESCE($12, wrapped_account_key_recovery),
             recovery_key_verifier = COALESCE($13, recovery_key_verifier),
             recovery_key_updated_at = COALESCE($14, recovery_key_updated_at),
             updated_at = $10
         WHERE id = $1",
    )
    .bind(user.account_id)
    .bind(pending.new_account_salt.as_slice())
    .bind(argon2_memory)
    .bind(argon2_iterations)
    .bind(argon2_parallelism)
    .bind(&new_password_file)
    .bind(&wrapped_account_key)
    .bind(&wrapped_identity_priv)
    .bind(new_key_version_i32)
    .bind(now)
    .bind(new_kdf_version)
    .bind(wrapped_recovery.as_deref())
    .bind(recovery_verifier.as_deref())
    .bind(recovery_updated_at)
    .execute(&mut *tx)
    .await?;

    let revoked = sqlx::query(
        "UPDATE sessions
         SET revoked_at = $3
         WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL",
    )
    .bind(user.account_id)
    .bind(user.session_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // Drop any in-flight login handshakes / 2FA challenges created before the
    // password change so they cannot complete with stale credentials or keys.
    lock(&state.pending_logins).retain(|_, l| l.account_id != Some(user.account_id));
    lock(&state.pending_2fa_challenges).retain(|_, c| c.account_id != user.account_id);

    Ok(Json(PasswordChangeFinishResponse {
        account_key_version: req.account_key_version,
        revoked_sessions: usize::try_from(revoked.rows_affected()).unwrap_or_default(),
    }))
}

// ---------------------------------------------------------------------------
// Device / Session management
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct SessionListRow {
    id: Uuid,
    device_name: String,
    created_at: OffsetDateTime,
    last_used_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

pub(crate) async fn list_sessions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<SessionsListResponse>, ApiError> {
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();
    let rows: Vec<SessionListRow> = sqlx::query_as(
        "SELECT id, device_name, created_at, last_used_at, expires_at
         FROM sessions
         WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > $2
         ORDER BY last_used_at DESC",
    )
    .bind(user.account_id)
    .bind(now)
    .fetch_all(pool)
    .await?;

    let sessions = rows
        .into_iter()
        .map(|row| SessionInfo {
            is_current: row.id == user.session_id,
            id: row.id,
            device_name: row.device_name,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
            expires_at: row.expires_at,
        })
        .collect();
    Ok(Json(SessionsListResponse { sessions }))
}

pub(crate) async fn revoke_session(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(session_id_raw): Path<String>,
) -> Result<StatusCode, ApiError> {
    let target_id = parse_path_uuid(&session_id_raw, "session_id")?;
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = $3
         WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(target_id)
    .bind(user.account_id)
    .bind(now)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn revoke_other_sessions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<RevokeSessionsResponse>, ApiError> {
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = $3
         WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL",
    )
    .bind(user.account_id)
    .bind(user.session_id)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(Json(RevokeSessionsResponse {
        revoked_sessions: usize::try_from(result.rows_affected()).unwrap_or_default(),
    }))
}

// ---------------------------------------------------------------------------
// Recovery Key management (Bearer required)
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct RecoveryKeyStatusRow {
    account_key_version: i32,
    wrapped_account_key_recovery: Option<Vec<u8>>,
    recovery_key_updated_at: Option<OffsetDateTime>,
}

pub(crate) async fn recovery_key_status(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<RecoveryKeyStatusResponse>, ApiError> {
    let pool = state.require_db()?;
    let row: RecoveryKeyStatusRow = sqlx::query_as(
        "SELECT account_key_version, wrapped_account_key_recovery, recovery_key_updated_at
         FROM accounts WHERE id = $1",
    )
    .bind(user.account_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(ApiError::unauthorized)?;

    Ok(Json(RecoveryKeyStatusResponse {
        configured: row.wrapped_account_key_recovery.is_some(),
        account_key_version: u32::try_from(row.account_key_version).unwrap_or(1),
        updated_at: row.recovery_key_updated_at,
    }))
}

pub(crate) async fn set_recovery_key(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<SetRecoveryKeyRequest>,
) -> Result<Json<RecoveryKeyStatusResponse>, ApiError> {
    let wrapped_recovery = decode_b64(
        "wrapped_account_key_recovery_b64",
        &req.wrapped_account_key_recovery_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let recovery_verifier = decode_b64_exact(
        "recovery_key_verifier_b64",
        &req.recovery_key_verifier_b64,
        32,
    )?;
    let requested_version = validate_key_version(req.account_key_version)?;
    let pool = state.require_db()?;

    let current_version: i32 =
        sqlx::query_scalar("SELECT account_key_version FROM accounts WHERE id = $1")
            .bind(user.account_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(ApiError::unauthorized)?;

    if requested_version != current_version {
        return Err(ApiError::invalid_request(
            "account_key_version does not match current account version",
        ));
    }

    let now = OffsetDateTime::now_utc();
    sqlx::query(
        "UPDATE accounts
         SET wrapped_account_key_recovery = $2,
             recovery_key_verifier = $3,
             recovery_key_updated_at = $4,
             updated_at = $4
         WHERE id = $1",
    )
    .bind(user.account_id)
    .bind(&wrapped_recovery)
    .bind(&recovery_verifier)
    .bind(now)
    .execute(pool)
    .await?;

    Ok(Json(RecoveryKeyStatusResponse {
        configured: true,
        account_key_version: req.account_key_version,
        updated_at: Some(now),
    }))
}
