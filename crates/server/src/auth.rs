//! Authentication endpoints: OPAQUE registration/login, refresh-token
//! rotation with reuse detection, logout, and the Bearer auth extractor.
//!
//! Enumeration resistance: `login/prepare` for an unknown email returns a
//! deterministic fake salt (HMAC of the normalized email) with the server's
//! default Argon2 parameters, and `login/start` runs OPAQUE against a fake
//! password file (`None`), so response shapes match the known-email path
//! and `login/finish` fails with the same `401 invalid_credentials`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Json,
    extract::{ConnectInfo, FromRequestParts, Request, State},
    http::{StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use passwowld_core_crypto::{
    Argon2Params, normalize_email, server_login_start, server_register_finish,
    server_register_start,
};
use passwowld_core_sync::{
    Argon2ParamsDto, AuthenticatedLoginResponse, DevicePairClaimRequest, DevicePairClaimResponse,
    DevicePairCreateRequest, DevicePairCreateResponse, Login2faRequest, LoginFinishRequest,
    LoginFinishResponse, LoginPrepareRequest, LoginPrepareResponse, LoginStartRequest,
    LoginStartResponse, LogoutRequest, RecoverFinishRequest, RecoverFinishResponse,
    RecoverPrepareRequest, RecoverPrepareResponse, RecoverStartRequest, RecoverStartResponse,
    RefreshRequest, RefreshResponse, RegisterFinishRequest, RegisterFinishResponse,
    RegisterPrepareRequest, RegisterPrepareResponse, RegisterStartRequest, RegisterStartResponse,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{
    ApiError, ApiJson, MAX_CIPHERTEXT_LEN, MAX_OPAQUE_MESSAGE_LEN, MAX_WRAPPED_KEY_LEN, decode_b64,
    decode_b64_exact, encode_b64, is_unique_violation, validate_email, validate_key_version,
};
use crate::jwt;
use crate::state::{
    AppState, MAX_PENDING_ENTRIES, Pending2faChallenge, PendingDevicePair, PendingLogin,
    PendingRecovery, PendingRegistration, ensure_pending_capacity, lock,
};
use crate::totp::{ct_eq, decrypt_totp_secret, hash_recovery_code, verify_totp_code};

const REGISTER_TTL: Duration = Duration::minutes(10);
const LOGIN_TTL: Duration = Duration::minutes(5);
const TWO_FA_CHALLENGE_TTL: Duration = Duration::minutes(5);
pub(crate) const MAX_2FA_ATTEMPTS: u8 = 5;
const REFRESH_TOKEN_TTL: Duration = Duration::days(30);
const FAKE_SALT_DOMAIN: &[u8] = b"passwowld:v1:fake-account-salt";

pub(crate) fn argon2_dto(params: Argon2Params) -> Argon2ParamsDto {
    Argon2ParamsDto {
        memory_kib: params.memory_kib,
        iterations: params.iterations,
        parallelism: params.parallelism,
    }
}

/// Deterministic fake account salt for unknown emails:
/// `HMAC-SHA256(jwt_secret, "passwowld:v1:fake-account-salt" || email)[..16]`.
/// Stable across calls (so repeated probes see the same salt, like a real
/// account) but unguessable without the server secret.
pub(crate) fn fake_account_salt(jwt_secret: &[u8], email_normalized: &str) -> [u8; 16] {
    let mut salt = [0u8; 16];
    if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(jwt_secret) {
        mac.update(FAKE_SALT_DOMAIN);
        mac.update(email_normalized.as_bytes());
        let tag = mac.finalize().into_bytes();
        salt.copy_from_slice(&tag[..16]);
    }
    salt
}

fn check_email_rate_limit(state: &AppState, email_normalized: &str) -> Result<(), ApiError> {
    if state.rate_limiter.check(
        &format!("email:{email_normalized}"),
        state.auth_rate_limit_per_minute,
    ) {
        Ok(())
    } else {
        Err(ApiError::rate_limited())
    }
}

/// IP fixed-window rate limiting for the whole `/v1/auth/*` subtree.
/// The client IP comes from `ConnectInfo` (set by
/// `into_make_service_with_connect_info` in `main`); `X-Forwarded-For` is
/// deliberately not trusted. Without connect info (e.g. in-process tests)
/// all requests share the `unknown` bucket.
pub(crate) async fn ip_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    if state
        .rate_limiter
        .check(&format!("ip:{ip}"), state.auth_rate_limit_per_minute)
    {
        next.run(req).await
    } else {
        ApiError::rate_limited().into_response()
    }
}

/// Authenticated caller, extracted from `Authorization: Bearer <jwt>`.
///
/// Beyond JWT signature/expiry, the session row must still exist, belong to
/// the token subject, and be neither revoked nor expired — so logout and
/// refresh-reuse family revocation invalidate access tokens immediately.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuthUser {
    pub account_id: Uuid,
    pub session_id: Uuid,
}

#[derive(sqlx::FromRow)]
struct SessionAuthRow {
    account_id: Uuid,
    revoked_at: Option<OffsetDateTime>,
    expires_at: OffsetDateTime,
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(ApiError::unauthorized)?;
        let now = OffsetDateTime::now_utc();
        let claims = jwt::verify_access_token(&state.jwt_secret, token.trim(), now)?;
        let pool = state.require_db()?;
        let session: Option<SessionAuthRow> =
            sqlx::query_as("SELECT account_id, revoked_at, expires_at FROM sessions WHERE id = $1")
                .bind(claims.session_id)
                .fetch_optional(pool)
                .await?;
        let session = session.ok_or_else(ApiError::unauthorized)?;
        if session.account_id != claims.account_id
            || session.revoked_at.is_some()
            || session.expires_at <= now
        {
            return Err(ApiError::unauthorized());
        }
        Ok(AuthUser {
            account_id: claims.account_id,
            session_id: claims.session_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

pub(crate) async fn register_prepare(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RegisterPrepareRequest>,
) -> Result<Json<RegisterPrepareResponse>, ApiError> {
    if !state.registration_enabled {
        return Err(ApiError::registration_disabled());
    }
    let email = normalize_email(&req.email);
    validate_email(&email)?;
    check_email_rate_limit(&state, &email)?;
    let pool = state.require_db()?;

    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE email_normalized = $1")
            .bind(&email)
            .fetch_optional(pool)
            .await?;
    if existing.is_some() {
        return Err(ApiError::email_already_registered());
    }

    let now = OffsetDateTime::now_utc();
    state.prune_pending(now);
    let registration_id = Uuid::now_v7();
    let account_id = Uuid::now_v7();
    let mut account_salt = [0u8; 16];
    OsRng.fill_bytes(&mut account_salt);
    {
        let mut pending = lock(&state.pending_registrations);
        ensure_pending_capacity(&pending, MAX_PENDING_ENTRIES)?;
        pending.insert(
            registration_id,
            PendingRegistration {
                email_normalized: email,
                account_id,
                account_salt,
                argon2: state.argon2_params,
                started: false,
                expires_at: now + REGISTER_TTL,
            },
        );
    }
    Ok(Json(RegisterPrepareResponse {
        registration_id,
        account_id,
        account_salt_b64: encode_b64(&account_salt),
        argon2: argon2_dto(state.argon2_params),
        kdf_version: 2,
    }))
}

pub(crate) async fn register_start(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>, ApiError> {
    if !state.registration_enabled {
        return Err(ApiError::registration_disabled());
    }
    let registration_request = decode_b64(
        "registration_request_b64",
        &req.registration_request_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let now = OffsetDateTime::now_utc();
    let email = {
        let mut pending = lock(&state.pending_registrations);
        let entry = pending
            .get_mut(&req.registration_id)
            .filter(|p| p.expires_at > now)
            .ok_or_else(|| ApiError::invalid_request("registration session expired or unknown"))?;
        entry.started = true;
        entry.email_normalized.clone()
    };
    let response = server_register_start(&state.opaque_setup, &email, &registration_request)
        .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration request"))?;
    Ok(Json(RegisterStartResponse {
        registration_response_b64: encode_b64(&response),
    }))
}

pub(crate) async fn register_finish(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RegisterFinishRequest>,
) -> Result<(StatusCode, Json<RegisterFinishResponse>), ApiError> {
    if !state.registration_enabled {
        return Err(ApiError::registration_disabled());
    }
    // Validate every field before consuming the one-time pending entry.
    let registration_upload = decode_b64(
        "registration_upload_b64",
        &req.registration_upload_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let wrapped_account_key = decode_b64(
        "wrapped_account_key_b64",
        &req.wrapped_account_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let account_key_version = validate_key_version(req.account_key_version)?;
    let identity_x25519_pub =
        decode_b64_exact("identity_x25519_pub_b64", &req.identity_x25519_pub_b64, 32)?;
    let identity_ed25519_pub = decode_b64_exact(
        "identity_ed25519_pub_b64",
        &req.identity_ed25519_pub_b64,
        32,
    )?;
    let wrapped_identity_priv = decode_b64(
        "wrapped_identity_priv_b64",
        &req.wrapped_identity_priv_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let vault_key_version = validate_key_version(req.initial_vault.key_version)?;
    let wrapped_vault_key = decode_b64(
        "initial_vault.wrapped_vault_key_b64",
        &req.initial_vault.wrapped_vault_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let vault_ciphertext = decode_b64(
        "initial_vault.ciphertext_b64",
        &req.initial_vault.ciphertext_b64,
        MAX_CIPHERTEXT_LEN,
    )?;
    let kdf_version: i16 = match req.kdf_version.unwrap_or(1) {
        1 => 1,
        2 => 2,
        _ => return Err(ApiError::invalid_request("kdf_version must be 1 or 2")),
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
    let pool = state.require_db()?;

    let now = OffsetDateTime::now_utc();
    let pending = lock(&state.pending_registrations)
        .remove(&req.registration_id)
        .filter(|p| p.expires_at > now)
        .ok_or_else(|| ApiError::invalid_request("registration session expired or unknown"))?;
    if !pending.started {
        return Err(ApiError::invalid_request(
            "registration/start must be called before finish",
        ));
    }
    let password_file = server_register_finish(&registration_upload)
        .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration upload"))?;

    let argon2_memory =
        i32::try_from(pending.argon2.memory_kib).map_err(|_| ApiError::internal())?;
    let argon2_iterations =
        i32::try_from(pending.argon2.iterations).map_err(|_| ApiError::internal())?;
    let argon2_parallelism =
        i32::try_from(pending.argon2.parallelism).map_err(|_| ApiError::internal())?;

    let mut tx = pool.begin().await?;
    let recovery_updated_at = wrapped_recovery.as_ref().map(|_| now);
    let account_insert = sqlx::query(
        "INSERT INTO accounts (
            id, email_normalized, account_salt,
            argon2_memory_kib, argon2_iterations, argon2_parallelism,
            opaque_password_file, wrapped_account_key, account_key_version,
            identity_x25519_pub, identity_ed25519_pub, wrapped_identity_priv,
            kdf_version, wrapped_account_key_recovery, recovery_key_verifier, recovery_key_updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(pending.account_id)
    .bind(&pending.email_normalized)
    .bind(pending.account_salt.as_slice())
    .bind(argon2_memory)
    .bind(argon2_iterations)
    .bind(argon2_parallelism)
    .bind(&password_file)
    .bind(&wrapped_account_key)
    .bind(account_key_version)
    .bind(&identity_x25519_pub)
    .bind(&identity_ed25519_pub)
    .bind(&wrapped_identity_priv)
    .bind(kdf_version)
    .bind(wrapped_recovery.as_deref())
    .bind(recovery_verifier.as_deref())
    .bind(recovery_updated_at)
    .execute(&mut *tx)
    .await;
    if let Err(err) = account_insert {
        if is_unique_violation(&err) {
            return Err(ApiError::email_already_registered());
        }
        return Err(ApiError::from(err));
    }

    let vault_seq: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO vaults (id, owner_account_id, key_version, ciphertext, revision)
         VALUES ($1, $2, $3, $4, 1) RETURNING sync_seq",
    )
    .bind(req.initial_vault.id)
    .bind(pending.account_id)
    .bind(vault_key_version)
    .bind(&vault_ciphertext)
    .fetch_one(&mut *tx)
    .await;
    let vault_seq = match vault_seq {
        Ok(seq) => seq,
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::already_exists("vault id already exists"));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let member_seq: i64 = sqlx::query_scalar(
        "INSERT INTO vault_members (vault_id, account_id, role, wrapped_vault_key, key_version)
         VALUES ($1, $2, 'owner', $3, $4) RETURNING sync_seq",
    )
    .bind(req.initial_vault.id)
    .bind(pending.account_id)
    .bind(&wrapped_vault_key)
    .bind(vault_key_version)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    state.notify_sync(vault_seq.max(member_seq), vec![pending.account_id]);
    Ok((
        StatusCode::CREATED,
        Json(RegisterFinishResponse {
            account_id: pending.account_id,
            vault_id: req.initial_vault.id,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct LoginPrepareRow {
    account_salt: Vec<u8>,
    argon2_memory_kib: i32,
    argon2_iterations: i32,
    argon2_parallelism: i32,
    kdf_version: i16,
}

pub(crate) async fn login_prepare(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<LoginPrepareRequest>,
) -> Result<Json<LoginPrepareResponse>, ApiError> {
    let email = normalize_email(&req.email);
    validate_email(&email)?;
    check_email_rate_limit(&state, &email)?;
    let pool = state.require_db()?;

    let row: Option<LoginPrepareRow> = sqlx::query_as(
        "SELECT account_salt, argon2_memory_kib, argon2_iterations, argon2_parallelism, kdf_version
         FROM accounts WHERE email_normalized = $1",
    )
    .bind(&email)
    .fetch_optional(pool)
    .await?;

    // Unknown email: same response shape with a deterministic fake salt and
    // the server-default Argon2 parameters.
    let (account_salt, argon2, kdf_version) = match row {
        Some(row) => (
            row.account_salt,
            Argon2ParamsDto {
                memory_kib: u32::try_from(row.argon2_memory_kib).unwrap_or_default(),
                iterations: u32::try_from(row.argon2_iterations).unwrap_or_default(),
                parallelism: u32::try_from(row.argon2_parallelism).unwrap_or_default(),
            },
            u8::try_from(row.kdf_version).unwrap_or(1),
        ),
        None => (
            fake_account_salt(&state.jwt_secret, &email).to_vec(),
            argon2_dto(state.argon2_params),
            2,
        ),
    };
    Ok(Json(LoginPrepareResponse {
        account_salt_b64: encode_b64(&account_salt),
        argon2,
        kdf_version,
    }))
}

#[derive(sqlx::FromRow)]
struct LoginStartRow {
    id: Uuid,
    opaque_password_file: Vec<u8>,
}

pub(crate) async fn login_start(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, ApiError> {
    let email = normalize_email(&req.email);
    validate_email(&email)?;
    check_email_rate_limit(&state, &email)?;
    let credential_request = decode_b64(
        "credential_request_b64",
        &req.credential_request_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let pool = state.require_db()?;

    let row: Option<LoginStartRow> =
        sqlx::query_as("SELECT id, opaque_password_file FROM accounts WHERE email_normalized = $1")
            .bind(&email)
            .fetch_optional(pool)
            .await?;
    let (account_id, password_file) = match row {
        Some(row) => (Some(row.id), Some(row.opaque_password_file)),
        None => (None, None),
    };

    // Unknown email runs OPAQUE against a fake password file (None); the
    // exchange is indistinguishable in shape and finish always fails.
    let (server_state, credential_response) = server_login_start(
        &state.opaque_setup,
        password_file.as_deref(),
        &email,
        &credential_request,
    )
    .map_err(|_| ApiError::invalid_request("invalid OPAQUE credential request"))?;

    let now = OffsetDateTime::now_utc();
    state.prune_pending(now);
    let login_id = Uuid::now_v7();
    {
        let mut pending = lock(&state.pending_logins);
        ensure_pending_capacity(&pending, MAX_PENDING_ENTRIES)?;
        pending.insert(
            login_id,
            PendingLogin {
                account_id,
                server_state,
                expires_at: now + LOGIN_TTL,
            },
        );
    }
    Ok(Json(LoginStartResponse {
        login_id,
        credential_response_b64: encode_b64(&credential_response),
    }))
}

#[derive(sqlx::FromRow)]
struct AccountBundleRow {
    wrapped_account_key: Vec<u8>,
    account_key_version: i32,
    wrapped_identity_priv: Vec<u8>,
    identity_x25519_pub: Vec<u8>,
    identity_ed25519_pub: Vec<u8>,
    totp_2fa_enabled: bool,
}

struct IssuedSession {
    session_id: Uuid,
    refresh_token: String,
    refresh_expires_at: OffsetDateTime,
}

/// Generates a 256-bit refresh token; only its SHA-256 hash is stored.
fn generate_refresh_token() -> (String, Vec<u8>) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let hash = Sha256::digest(raw).to_vec();
    (URL_SAFE_NO_PAD.encode(raw), hash)
}

async fn insert_session(
    pool: &PgPool,
    account_id: Uuid,
    token_family_id: Uuid,
    device_name: &str,
    now: OffsetDateTime,
) -> Result<IssuedSession, ApiError> {
    let session_id = Uuid::now_v7();
    let (refresh_token, refresh_token_hash) = generate_refresh_token();
    let refresh_expires_at = now + REFRESH_TOKEN_TTL;
    sqlx::query(
        "INSERT INTO sessions (
            id, account_id, device_name, refresh_token_hash,
            token_family_id, expires_at, last_used_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(session_id)
    .bind(account_id)
    .bind(device_name)
    .bind(&refresh_token_hash)
    .bind(token_family_id)
    .bind(refresh_expires_at)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(IssuedSession {
        session_id,
        refresh_token,
        refresh_expires_at,
    })
}

fn sanitize_device_name(device_name: &str) -> Result<String, ApiError> {
    let trimmed = device_name.trim();
    if trimmed.chars().count() > 128 {
        return Err(ApiError::invalid_request("device_name is too long"));
    }
    if trimmed.is_empty() {
        Ok("unknown device".to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

pub(crate) async fn login_finish(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>, ApiError> {
    let credential_finalization = decode_b64(
        "credential_finalization_b64",
        &req.credential_finalization_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let device_name = sanitize_device_name(&req.device_name)?;
    let pool = state.require_db()?;

    // One-time consumption: the pending login is removed whatever happens.
    let now = OffsetDateTime::now_utc();
    let pending = lock(&state.pending_logins)
        .remove(&req.login_id)
        .filter(|p| p.expires_at > now)
        .ok_or_else(ApiError::invalid_credentials)?;
    let _session_key = pending
        .server_state
        .finish(&credential_finalization)
        .map_err(|_| ApiError::invalid_credentials())?;
    // Unknown-email logins can never produce a session.
    let account_id = pending
        .account_id
        .ok_or_else(ApiError::invalid_credentials)?;

    let bundle: Option<AccountBundleRow> = sqlx::query_as(
        "SELECT wrapped_account_key, account_key_version, wrapped_identity_priv,
                identity_x25519_pub, identity_ed25519_pub, totp_2fa_enabled
         FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;
    let bundle = bundle.ok_or_else(ApiError::invalid_credentials)?;

    if bundle.totp_2fa_enabled {
        state.prune_pending(now);
        let challenge_id = Uuid::now_v7();
        {
            let mut challenges = lock(&state.pending_2fa_challenges);
            ensure_pending_capacity(&challenges, MAX_PENDING_ENTRIES)?;
            challenges.insert(
                challenge_id,
                Pending2faChallenge {
                    account_id,
                    device_name,
                    wrapped_account_key: bundle.wrapped_account_key,
                    account_key_version: bundle.account_key_version,
                    wrapped_identity_priv: bundle.wrapped_identity_priv,
                    identity_x25519_pub: bundle.identity_x25519_pub,
                    identity_ed25519_pub: bundle.identity_ed25519_pub,
                    attempts: 0,
                    expires_at: now + TWO_FA_CHALLENGE_TTL,
                },
            );
        }
        return Ok(Json(LoginFinishResponse::Requires2fa {
            challenge_id,
            methods: vec!["totp".to_owned(), "recovery_code".to_owned()],
        }));
    }

    let issued = insert_session(pool, account_id, Uuid::now_v7(), &device_name, now).await?;
    let (access_token, access_expires_at) =
        jwt::issue_access_token(&state.jwt_secret, account_id, issued.session_id, now)?;

    Ok(Json(LoginFinishResponse::Authenticated(
        AuthenticatedLoginResponse {
            account_id,
            access_token,
            refresh_token: issued.refresh_token,
            access_token_expires_at: access_expires_at,
            refresh_token_expires_at: issued.refresh_expires_at,
            wrapped_account_key_b64: encode_b64(&bundle.wrapped_account_key),
            account_key_version: u32::try_from(bundle.account_key_version).unwrap_or_default(),
            wrapped_identity_priv_b64: encode_b64(&bundle.wrapped_identity_priv),
            identity_x25519_pub_b64: encode_b64(&bundle.identity_x25519_pub),
            identity_ed25519_pub_b64: encode_b64(&bundle.identity_ed25519_pub),
        },
    )))
}

#[derive(sqlx::FromRow)]
struct Account2faVerifyRow {
    totp_2fa_enabled: bool,
    totp_2fa_secret_enc: Option<Vec<u8>>,
    totp_2fa_last_step: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct RecoveryCodeRow {
    id: Uuid,
    code_hash: Vec<u8>,
}

/// Verifies `code` as either a valid non-replayed TOTP code (atomically
/// advancing `totp_2fa_last_step`) or a valid unused recovery code (atomically
/// marking `used_at`). Returns `Ok(true)` on match, `Ok(false)` on mismatch.
pub(crate) async fn verify_and_consume_2fa_code(
    state: &AppState,
    pool: &PgPool,
    account_id: Uuid,
    code: &str,
    now: OffsetDateTime,
) -> Result<bool, ApiError> {
    let row: Option<Account2faVerifyRow> = sqlx::query_as(
        "SELECT totp_2fa_enabled, totp_2fa_secret_enc, totp_2fa_last_step
         FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row.filter(|r| r.totp_2fa_enabled) else {
        return Ok(false);
    };

    // 1. Try TOTP if secret is present.
    if let Some(secret_enc) = row.totp_2fa_secret_enc.as_deref() {
        let secret = decrypt_totp_secret(&state.kms_key, account_id, secret_enc)?;
        if let Some(matched_step) =
            verify_totp_code(&secret, code, now.unix_timestamp(), row.totp_2fa_last_step)
        {
            let updated = sqlx::query(
                "UPDATE accounts
                 SET totp_2fa_last_step = $2, updated_at = $3
                 WHERE id = $1 AND (totp_2fa_last_step IS NULL OR totp_2fa_last_step < $2)",
            )
            .bind(account_id)
            .bind(matched_step)
            .bind(now)
            .execute(pool)
            .await?;
            if updated.rows_affected() == 1 {
                return Ok(true);
            }
            // Concurrent replay of the same step.
            return Ok(false);
        }
    }

    // 2. Fallback: single-use recovery code (constant-time scan over all unused rows).
    let candidate_hash = hash_recovery_code(account_id, code);
    let unused_codes: Vec<RecoveryCodeRow> = sqlx::query_as(
        "SELECT id, code_hash FROM account_recovery_codes
         WHERE account_id = $1 AND used_at IS NULL",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;

    let mut matched_id: Option<Uuid> = None;
    for rc in unused_codes {
        if ct_eq(&rc.code_hash, &candidate_hash) {
            matched_id = Some(rc.id);
        }
    }
    if let Some(code_id) = matched_id {
        let updated = sqlx::query(
            "UPDATE account_recovery_codes
             SET used_at = $2
             WHERE id = $1 AND used_at IS NULL",
        )
        .bind(code_id)
        .bind(now)
        .execute(pool)
        .await?;
        if updated.rows_affected() == 1 {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn login_2fa(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<Login2faRequest>,
) -> Result<Json<AuthenticatedLoginResponse>, ApiError> {
    if req.code.trim().is_empty() || req.code.len() > 64 {
        return Err(ApiError::invalid_2fa_code());
    }
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    // Reserve an attempt slot under the mutex so concurrent guesses cannot
    // exceed MAX_2FA_ATTEMPTS.
    let account_id = {
        let mut challenges = lock(&state.pending_2fa_challenges);
        let Some(entry) = challenges.get_mut(&req.challenge_id) else {
            return Err(ApiError::invalid_2fa_code());
        };
        if entry.expires_at <= now || entry.attempts >= MAX_2FA_ATTEMPTS {
            challenges.remove(&req.challenge_id);
            return Err(ApiError::invalid_2fa_code());
        }
        entry.attempts += 1;
        entry.account_id
    };

    if !state.rate_limiter.check(
        &format!("2fa:{account_id}"),
        state.auth_rate_limit_per_minute,
    ) {
        return Err(ApiError::rate_limited());
    }

    let ok = verify_and_consume_2fa_code(&state, pool, account_id, &req.code, now).await?;
    if !ok {
        let mut challenges = lock(&state.pending_2fa_challenges);
        if challenges
            .get(&req.challenge_id)
            .is_some_and(|e| e.attempts >= MAX_2FA_ATTEMPTS)
        {
            challenges.remove(&req.challenge_id);
        }
        return Err(ApiError::invalid_2fa_code());
    }

    // Consume the challenge once on success; if a concurrent valid call won,
    // fail closed.
    let challenge = lock(&state.pending_2fa_challenges)
        .remove(&req.challenge_id)
        .filter(|e| e.expires_at > now)
        .ok_or_else(ApiError::invalid_2fa_code)?;

    let issued = insert_session(
        pool,
        challenge.account_id,
        Uuid::now_v7(),
        &challenge.device_name,
        now,
    )
    .await?;
    let (access_token, access_expires_at) = jwt::issue_access_token(
        &state.jwt_secret,
        challenge.account_id,
        issued.session_id,
        now,
    )?;

    Ok(Json(AuthenticatedLoginResponse {
        account_id: challenge.account_id,
        access_token,
        refresh_token: issued.refresh_token,
        access_token_expires_at: access_expires_at,
        refresh_token_expires_at: issued.refresh_expires_at,
        wrapped_account_key_b64: encode_b64(&challenge.wrapped_account_key),
        account_key_version: u32::try_from(challenge.account_key_version).unwrap_or_default(),
        wrapped_identity_priv_b64: encode_b64(&challenge.wrapped_identity_priv),
        identity_x25519_pub_b64: encode_b64(&challenge.identity_x25519_pub),
        identity_ed25519_pub_b64: encode_b64(&challenge.identity_ed25519_pub),
    }))
}

// ---------------------------------------------------------------------------
// Refresh / logout
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct RefreshSessionRow {
    id: Uuid,
    account_id: Uuid,
    device_name: String,
    token_family_id: Uuid,
    revoked_at: Option<OffsetDateTime>,
    rotated_at: Option<OffsetDateTime>,
    expires_at: OffsetDateTime,
}

fn decode_refresh_token(token: &str) -> Result<Vec<u8>, ApiError> {
    let raw = URL_SAFE_NO_PAD
        .decode(token.trim())
        .map_err(|_| ApiError::invalid_refresh_token())?;
    if raw.len() != 32 {
        return Err(ApiError::invalid_refresh_token());
    }
    Ok(Sha256::digest(&raw).to_vec())
}

async fn revoke_family(pool: &PgPool, token_family_id: Uuid, now: OffsetDateTime) {
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = $2
         WHERE token_family_id = $1 AND revoked_at IS NULL",
    )
    .bind(token_family_id)
    .bind(now)
    .execute(pool)
    .await;
    if let Err(err) = result {
        tracing::error!(error = %err, "failed to revoke refresh token family");
    }
}

pub(crate) async fn refresh(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RefreshRequest>,
) -> Result<Json<RefreshResponse>, ApiError> {
    let token_hash = decode_refresh_token(&req.refresh_token)?;
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    let session: Option<RefreshSessionRow> = sqlx::query_as(
        "SELECT id, account_id, device_name, token_family_id,
                revoked_at, rotated_at, expires_at
         FROM sessions WHERE refresh_token_hash = $1",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;
    let session = session.ok_or_else(ApiError::invalid_refresh_token)?;

    // A token that was already rotated being presented again is reuse
    // (possible theft): revoke the entire family, including the successor.
    if session.rotated_at.is_some() {
        revoke_family(pool, session.token_family_id, now).await;
        return Err(ApiError::refresh_token_reuse_detected());
    }
    if session.revoked_at.is_some() || session.expires_at <= now {
        return Err(ApiError::invalid_refresh_token());
    }

    // Rotate atomically: claim the old session, then insert its successor
    // in the same family with a fresh 30-day refresh expiry (sliding).
    let mut tx = pool.begin().await?;
    let claimed = sqlx::query(
        "UPDATE sessions
         SET rotated_at = $2, revoked_at = $2, last_used_at = $2
         WHERE id = $1 AND rotated_at IS NULL AND revoked_at IS NULL",
    )
    .bind(session.id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if claimed.rows_affected() != 1 {
        // Lost a race with a concurrent rotation of the same token: that
        // is indistinguishable from reuse, so revoke the family.
        drop(tx);
        revoke_family(pool, session.token_family_id, now).await;
        return Err(ApiError::refresh_token_reuse_detected());
    }
    let new_session_id = Uuid::now_v7();
    let (refresh_token, refresh_token_hash) = generate_refresh_token();
    let refresh_expires_at = now + REFRESH_TOKEN_TTL;
    sqlx::query(
        "INSERT INTO sessions (
            id, account_id, device_name, refresh_token_hash,
            token_family_id, expires_at, last_used_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(new_session_id)
    .bind(session.account_id)
    .bind(&session.device_name)
    .bind(&refresh_token_hash)
    .bind(session.token_family_id)
    .bind(refresh_expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let (access_token, access_expires_at) =
        jwt::issue_access_token(&state.jwt_secret, session.account_id, new_session_id, now)?;
    Ok(Json(RefreshResponse {
        access_token,
        refresh_token,
        access_token_expires_at: access_expires_at,
        refresh_token_expires_at: refresh_expires_at,
    }))
}

pub(crate) async fn logout(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let pool = state.require_db()?;
    let now = OffsetDateTime::now_utc();

    // Body is optional: empty means "revoke the Bearer session only".
    let req: LogoutRequest = if body.is_empty() {
        LogoutRequest {
            refresh_token: None,
        }
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::invalid_request("request body is not valid JSON"))?
    };

    sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL")
        .bind(user.session_id)
        .bind(now)
        .execute(pool)
        .await?;

    if let Some(refresh_token) = req.refresh_token.as_deref()
        && let Ok(token_hash) = decode_refresh_token(refresh_token)
    {
        // Only ever revoke sessions belonging to the caller.
        sqlx::query(
            "UPDATE sessions SET revoked_at = $3
             WHERE refresh_token_hash = $1 AND account_id = $2 AND revoked_at IS NULL",
        )
        .bind(&token_hash)
        .bind(user.account_id)
        .bind(now)
        .execute(pool)
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Zero-Knowledge Password Recovery via PW1 Recovery Key (v2)
// ---------------------------------------------------------------------------

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(sqlx::FromRow)]
struct RecoverPrepareRow {
    id: Uuid,
    account_salt: Vec<u8>,
    argon2_memory_kib: i32,
    argon2_iterations: i32,
    argon2_parallelism: i32,
    kdf_version: i16,
}

pub(crate) async fn recover_prepare(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RecoverPrepareRequest>,
) -> Result<Json<RecoverPrepareResponse>, ApiError> {
    let email = normalize_email(&req.email);
    validate_email(&email)?;
    check_email_rate_limit(&state, &email)?;
    let pool = state.require_db()?;

    let row: Option<RecoverPrepareRow> = sqlx::query_as(
        "SELECT id, account_salt, argon2_memory_kib, argon2_iterations, argon2_parallelism, kdf_version
         FROM accounts WHERE email_normalized = $1",
    )
    .bind(&email)
    .fetch_optional(pool)
    .await?;

    let (account_id, account_salt, argon2, kdf_version) = match row {
        Some(row) => (
            row.id,
            row.account_salt,
            Argon2ParamsDto {
                memory_kib: u32::try_from(row.argon2_memory_kib).unwrap_or_default(),
                iterations: u32::try_from(row.argon2_iterations).unwrap_or_default(),
                parallelism: u32::try_from(row.argon2_parallelism).unwrap_or_default(),
            },
            u8::try_from(row.kdf_version).unwrap_or(2),
        ),
        None => {
            let fake_salt = fake_account_salt(&state.jwt_secret, &email);
            let mut fake_id_bytes = [0u8; 16];
            fake_id_bytes.copy_from_slice(&fake_salt);
            (
                Uuid::from_bytes(fake_id_bytes),
                fake_salt.to_vec(),
                argon2_dto(state.argon2_params),
                2,
            )
        }
    };

    Ok(Json(RecoverPrepareResponse {
        account_id,
        account_salt_b64: encode_b64(&account_salt),
        argon2,
        kdf_version,
    }))
}

#[derive(sqlx::FromRow)]
struct RecoverStartRow {
    id: Uuid,
    account_salt: Vec<u8>,
    argon2_memory_kib: i32,
    argon2_iterations: i32,
    argon2_parallelism: i32,
    account_key_version: i32,
    wrapped_identity_priv: Vec<u8>,
    wrapped_account_key_recovery: Option<Vec<u8>>,
    recovery_key_verifier: Option<Vec<u8>>,
}

pub(crate) async fn recover_start(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RecoverStartRequest>,
) -> Result<Json<RecoverStartResponse>, ApiError> {
    let email = normalize_email(&req.email);
    validate_email(&email)?;
    check_email_rate_limit(&state, &email)?;
    let verifier = decode_b64_exact(
        "recovery_key_verifier_b64",
        &req.recovery_key_verifier_b64,
        32,
    )?;
    let registration_request = decode_b64(
        "registration_request_b64",
        &req.registration_request_b64,
        MAX_OPAQUE_MESSAGE_LEN,
    )?;
    let pool = state.require_db()?;

    let row: Option<RecoverStartRow> = sqlx::query_as(
        "SELECT id, account_salt, argon2_memory_kib, argon2_iterations, argon2_parallelism,
                account_key_version, wrapped_identity_priv, wrapped_account_key_recovery, recovery_key_verifier
         FROM accounts WHERE email_normalized = $1",
    )
    .bind(&email)
    .fetch_optional(pool)
    .await?;

    let row = row.ok_or_else(ApiError::invalid_credentials)?;
    let (Some(wrapped_recovery), Some(stored_verifier)) =
        (row.wrapped_account_key_recovery, row.recovery_key_verifier)
    else {
        return Err(ApiError::invalid_credentials());
    };
    if !ct_eq_bytes(&verifier, &stored_verifier) {
        return Err(ApiError::invalid_credentials());
    }

    let registration_response =
        server_register_start(&state.opaque_setup, &email, &registration_request)
            .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration request"))?;

    let now = OffsetDateTime::now_utc();
    state.prune_pending(now);
    let recovery_session_id = Uuid::now_v7();
    {
        let mut pending = lock(&state.pending_recoveries);
        ensure_pending_capacity(&pending, MAX_PENDING_ENTRIES)?;
        pending.insert(
            recovery_session_id,
            PendingRecovery {
                account_id: row.id,
                email_normalized: email,
                current_account_key_version: row.account_key_version,
                expires_at: now + REGISTER_TTL,
            },
        );
    }

    Ok(Json(RecoverStartResponse {
        recovery_session_id,
        account_id: row.id,
        new_account_salt_b64: encode_b64(&row.account_salt),
        new_argon2: Argon2ParamsDto {
            memory_kib: u32::try_from(row.argon2_memory_kib).unwrap_or_default(),
            iterations: u32::try_from(row.argon2_iterations).unwrap_or_default(),
            parallelism: u32::try_from(row.argon2_parallelism).unwrap_or_default(),
        },
        registration_response_b64: encode_b64(&registration_response),
        wrapped_account_key_recovery_b64: encode_b64(&wrapped_recovery),
        wrapped_identity_priv_b64: encode_b64(&row.wrapped_identity_priv),
        account_key_version: u32::try_from(row.account_key_version).unwrap_or(1),
    }))
}

pub(crate) async fn recover_finish(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<RecoverFinishRequest>,
) -> Result<Json<RecoverFinishResponse>, ApiError> {
    let registration_upload = decode_b64(
        "registration_upload_b64",
        &req.registration_upload_b64,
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
    let new_account_key_version = validate_key_version(req.account_key_version)?;
    let pool = state.require_db()?;

    let now = OffsetDateTime::now_utc();
    let pending = lock(&state.pending_recoveries)
        .remove(&req.recovery_session_id)
        .filter(|p| p.expires_at > now)
        .ok_or_else(|| ApiError::invalid_request("recovery session expired or unknown"))?;

    if new_account_key_version <= pending.current_account_key_version {
        return Err(ApiError::invalid_request(
            "account_key_version must strictly increment on recovery",
        ));
    }

    let password_file = server_register_finish(&registration_upload)
        .map_err(|_| ApiError::invalid_request("invalid OPAQUE registration upload"))?;

    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE accounts
         SET opaque_password_file = $1,
             wrapped_account_key = $2,
             wrapped_identity_priv = $3,
             account_key_version = $4,
             kdf_version = 2,
             wrapped_account_key_recovery = $5,
             recovery_key_verifier = $6,
             recovery_key_updated_at = $7,
             updated_at = $7
         WHERE id = $8 AND email_normalized = $9",
    )
    .bind(&password_file)
    .bind(&wrapped_account_key)
    .bind(&wrapped_identity_priv)
    .bind(new_account_key_version)
    .bind(&wrapped_recovery)
    .bind(&recovery_verifier)
    .bind(now)
    .bind(pending.account_id)
    .bind(&pending.email_normalized)
    .execute(&mut *tx)
    .await?;

    let revoked = sqlx::query(
        "UPDATE sessions SET revoked_at = $1 WHERE account_id = $2 AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(pending.account_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    tx.commit().await?;

    Ok(Json(RecoverFinishResponse {
        account_key_version: req.account_key_version,
        revoked_sessions: usize::try_from(revoked).unwrap_or(usize::MAX),
    }))
}

// ---------------------------------------------------------------------------
// Zero-Knowledge One-Time Device Pairing (Web QR -> Browser Extension / Mobile)
// ---------------------------------------------------------------------------

const DEVICE_PAIR_TTL: Duration = Duration::seconds(120);
const MAX_PAIR_ENVELOPE_LEN: usize = 16 * 1024;

#[derive(sqlx::FromRow)]
struct AccountPairInfoRow {
    email_normalized: String,
    account_salt: Vec<u8>,
    kdf_version: i16,
    account_key_version: i32,
}

/// Authenticated endpoint: stores a short-lived, single-use encrypted
/// `SessionEnvelope` for QR-based device pairing. The server never sees the
/// ephemeral 32-byte pairing key (which stays strictly in the client QR code).
pub(crate) async fn pair_create(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    ApiJson(req): ApiJson<DevicePairCreateRequest>,
) -> Result<Json<DevicePairCreateResponse>, ApiError> {
    let envelope_json = req.envelope_json.trim().to_owned();
    if envelope_json.is_empty() || envelope_json.len() > MAX_PAIR_ENVELOPE_LEN {
        return Err(ApiError::invalid_request(
            "envelope_json must be non-empty and at most 16 KiB",
        ));
    }

    let pool = state.require_db()?;
    let row: AccountPairInfoRow = sqlx::query_as(
        "SELECT email_normalized, account_salt, kdf_version, account_key_version
         FROM accounts WHERE id = $1",
    )
    .bind(auth.account_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(ApiError::unauthorized)?;

    let mut raw_id = [0u8; 32];
    OsRng.fill_bytes(&mut raw_id);
    let pair_id = URL_SAFE_NO_PAD.encode(raw_id);

    let now = OffsetDateTime::now_utc();
    let expires_at = now + DEVICE_PAIR_TTL;
    let kdf_version = u8::try_from(row.kdf_version).unwrap_or(2);
    let account_key_version = u32::try_from(row.account_key_version).unwrap_or(1);

    {
        let mut pending = lock(&state.pending_pairs);
        pending.retain(|_, v| v.expires_at > now);
        ensure_pending_capacity(&pending, MAX_PENDING_ENTRIES)?;
        pending.insert(
            pair_id.clone(),
            PendingDevicePair {
                account_id: auth.account_id,
                email: row.email_normalized,
                account_salt_b64: encode_b64(&row.account_salt),
                kdf_version,
                account_key_version,
                envelope_json,
                expires_at,
            },
        );
    }

    Ok(Json(DevicePairCreateResponse {
        pair_id,
        expires_in_seconds: u64::try_from(DEVICE_PAIR_TTL.whole_seconds()).unwrap_or(120),
    }))
}

/// Single-use claim endpoint: exchanges an unguessable 256-bit `pair_id` for
/// the sealed `SessionEnvelope` and a newly minted device session (JWT +
/// refresh token). Always consumes `pair_id` on first lookup.
pub(crate) async fn pair_claim(
    State(state): State<Arc<AppState>>,
    ApiJson(req): ApiJson<DevicePairClaimRequest>,
) -> Result<Json<DevicePairClaimResponse>, ApiError> {
    let pair_id = req.pair_id.trim();
    if pair_id.len() < 16 || pair_id.len() > 128 {
        return Err(ApiError::invalid_credentials());
    }
    let device_name = sanitize_device_name(&req.device_name)?;

    let now = OffsetDateTime::now_utc();
    let entry = {
        let mut pending = lock(&state.pending_pairs);
        pending.retain(|_, v| v.expires_at > now);
        pending.remove(pair_id)
    }
    .ok_or_else(ApiError::invalid_credentials)?;

    if entry.expires_at <= now {
        return Err(ApiError::invalid_credentials());
    }

    let pool = state.require_db()?;
    let issued = insert_session(pool, entry.account_id, Uuid::now_v7(), &device_name, now).await?;
    let (access_token, access_expires_at) =
        jwt::issue_access_token(&state.jwt_secret, entry.account_id, issued.session_id, now)?;

    Ok(Json(DevicePairClaimResponse {
        account_id: entry.account_id,
        email: entry.email,
        account_salt_b64: entry.account_salt_b64,
        kdf_version: entry.kdf_version,
        account_key_version: entry.account_key_version,
        envelope_json: entry.envelope_json,
        access_token,
        refresh_token: issued.refresh_token,
        access_token_expires_at: access_expires_at,
        refresh_token_expires_at: issued.refresh_expires_at,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fake_salt_is_deterministic_and_email_bound() {
        let secret = b"test-secret-at-least-32-bytes-long!!";
        let a1 = fake_account_salt(secret, "alice@example.com");
        let a2 = fake_account_salt(secret, "alice@example.com");
        let b = fake_account_salt(secret, "bob@example.com");
        let other_secret = fake_account_salt(b"other-secret", "alice@example.com");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_ne!(a1, other_secret);
        assert_ne!(a1, [0u8; 16]);
    }

    #[test]
    fn refresh_token_hashing_rejects_malformed_tokens() {
        let (token, hash) = generate_refresh_token();
        assert_eq!(decode_refresh_token(&token).unwrap(), hash);
        assert!(decode_refresh_token("not-a-token!!").is_err());
        assert!(decode_refresh_token(&URL_SAFE_NO_PAD.encode([0u8; 16])).is_err());
    }
}
