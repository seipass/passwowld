//! Shared server state ([`AppState`]) and in-memory pending-auth sessions.
//!
//! Pending registration/login state lives in memory with a short TTL and
//! one-time consumption at the finish step. This matches the single-instance
//! self-hosted deployment Phase 1A targets; a restart simply forces clients
//! to restart the (seconds-long) auth handshake.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use passwowld_core_crypto::{Argon2Params, OpaqueServerSetup, ServerLoginState, SymmetricKey};
use rand_core::{OsRng, RngCore};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::error::ApiError;
use crate::rate_limit::RateLimiter;
use crate::totp::TotpSecret;

/// Default `/v1/auth/*` budget per IP and per email, per minute.
pub(crate) const DEFAULT_AUTH_RATE_LIMIT_PER_MINUTE: u32 = 60;

/// Default maximum decoded encrypted attachment size (10 MiB).
pub(crate) const DEFAULT_ATTACHMENT_MAX_BYTES: usize = 10 * 1024 * 1024;

/// Maximum number of live entries retained in each in-memory pending map
/// after pruning expired entries. Exceeding this cap returns `429 rate_limited`.
pub(crate) const MAX_PENDING_ENTRIES: usize = 10_000;

/// Guards an in-memory pending handshake map against unbounded growth.
pub(crate) fn ensure_pending_capacity<K, V>(
    map: &HashMap<K, V>,
    max_entries: usize,
) -> Result<(), ApiError> {
    if map.len() >= max_entries {
        return Err(ApiError::rate_limited());
    }
    Ok(())
}

/// Locks a mutex, recovering the guard if a previous holder panicked.
/// Production code must not panic on a poisoned lock.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A registration handshake between `prepare` and `finish` (10-minute TTL).
pub(crate) struct PendingRegistration {
    pub email_normalized: String,
    pub account_id: Uuid,
    pub account_salt: [u8; 16],
    pub argon2: Argon2Params,
    /// Set once `register/start` has produced an OPAQUE response.
    pub started: bool,
    pub expires_at: OffsetDateTime,
}

/// A login handshake between `start` and `finish` (5-minute TTL).
/// `account_id` is `None` for unknown emails (enumeration resistance: the
/// OPAQUE exchange runs against a fake password file and finish fails).
pub(crate) struct PendingLogin {
    pub account_id: Option<Uuid>,
    pub server_state: ServerLoginState,
    pub expires_at: OffsetDateTime,
}

/// Pending TOTP 2FA enrollment between `totp/setup` and `totp/confirm` (10-minute TTL).
pub(crate) struct Pending2faSetup {
    pub account_id: Uuid,
    pub secret: TotpSecret,
    pub attempts: u8,
    pub expires_at: OffsetDateTime,
}

/// Pending login 2FA challenge between `login/finish` and `login/2fa` (5-minute TTL,
/// max 5 failed attempts). Stores only already-encrypted wrapped keys.
pub(crate) struct Pending2faChallenge {
    pub account_id: Uuid,
    pub device_name: String,
    pub wrapped_account_key: Vec<u8>,
    pub account_key_version: i32,
    pub wrapped_identity_priv: Vec<u8>,
    pub identity_x25519_pub: Vec<u8>,
    pub identity_ed25519_pub: Vec<u8>,
    pub attempts: u8,
    pub expires_at: OffsetDateTime,
}

/// Pending zero-knowledge account recovery via PW1 Recovery Key
/// between `recover/start` and `recover/finish` (10-minute TTL).
/// In-flight zero-knowledge device pairing (short-lived, single-use).
pub(crate) struct PendingDevicePair {
    pub account_id: Uuid,
    pub email: String,
    pub account_salt_b64: String,
    pub kdf_version: u8,
    pub account_key_version: u32,
    pub envelope_json: String,
    pub expires_at: OffsetDateTime,
}

pub(crate) struct PendingRecovery {
    pub account_id: Uuid,
    pub email_normalized: String,
    pub current_account_key_version: i32,
    pub expires_at: OffsetDateTime,
}

/// Pending zero-knowledge master password change between `prepare` and `finish`
/// (10-minute TTL, bound to the initiating account).
pub(crate) struct PendingPasswordChange {
    pub account_id: Uuid,
    pub email_normalized: String,
    pub new_account_salt: [u8; 16],
    pub new_argon2: Argon2Params,
    pub current_server_login: Option<ServerLoginState>,
    pub expires_at: OffsetDateTime,
}

/// One committed change, addressed to the accounts allowed to see it.
#[derive(Debug, Clone)]
pub(crate) struct SyncEvent {
    pub sync_seq: i64,
    /// `vault_members.account_id` list of the changed vault (creator only
    /// for a freshly created vault).
    pub account_ids: Vec<Uuid>,
}

/// Shared application state, passed to the router as `Arc<AppState>`.
///
/// Configurable after construction (before wrapping in `Arc`) via the
/// public fields [`AppState::argon2_params`] and
/// [`AppState::auth_rate_limit_per_minute`]; `main` sets them from the
/// environment. Secrets (`jwt_secret`, OPAQUE setup) are crate-private.
pub struct AppState {
    pub db: Option<PgPool>,
    pub registration_enabled: bool,
    /// Argon2id parameters advertised to registering / unknown-email
    /// clients. Existing accounts keep the parameters stored on their row.
    pub argon2_params: Argon2Params,
    /// `/v1/auth/*` fixed-window budget per IP and per email, per minute.
    /// `0` disables rate limiting.
    pub auth_rate_limit_per_minute: u32,
    /// Optional explicit CORS allowed origins. Empty falls back to permissive
    /// CORS with a warning (local dev only).
    pub cors_allowed_origins: Vec<String>,
    /// Maximum accepted decoded encrypted attachment size in bytes.
    pub attachment_max_bytes: usize,

    pub(crate) jwt_secret: Vec<u8>,
    pub(crate) opaque_setup: OpaqueServerSetup,
    pub(crate) kms_key: SymmetricKey,
    pub(crate) pending_registrations: Mutex<HashMap<Uuid, PendingRegistration>>,
    pub(crate) pending_logins: Mutex<HashMap<Uuid, PendingLogin>>,
    pub(crate) pending_2fa_setups: Mutex<HashMap<Uuid, Pending2faSetup>>,
    pub(crate) pending_2fa_challenges: Mutex<HashMap<Uuid, Pending2faChallenge>>,
    pub(crate) pending_password_changes: Mutex<HashMap<Uuid, PendingPasswordChange>>,
    pub(crate) pending_recoveries: Mutex<HashMap<Uuid, PendingRecovery>>,
    pub(crate) pending_pairs: Mutex<HashMap<String, PendingDevicePair>>,
    pub(crate) rate_limiter: RateLimiter,
    /// Broadcast of committed sync notifications for SSE. Carries the
    /// `sync_seq` and the account ids allowed to see it (vault members)
    /// only — never ciphertext.
    pub(crate) sync_events: broadcast::Sender<SyncEvent>,
}

impl AppState {
    /// Production constructor: default Argon2 parameters and rate limit;
    /// override via the public fields before wrapping in `Arc`.
    pub fn new(
        db: Option<PgPool>,
        registration_enabled: bool,
        jwt_secret: Vec<u8>,
        opaque_setup: OpaqueServerSetup,
    ) -> Self {
        Self::with_kms_key(
            db,
            registration_enabled,
            jwt_secret,
            opaque_setup,
            SymmetricKey::generate(),
        )
    }

    /// Production constructor accepting an explicit server KMS key (used to
    /// encrypt `accounts.totp_2fa_secret_enc` only).
    pub fn with_kms_key(
        db: Option<PgPool>,
        registration_enabled: bool,
        jwt_secret: Vec<u8>,
        opaque_setup: OpaqueServerSetup,
        kms_key: SymmetricKey,
    ) -> Self {
        let (sync_events, _) = broadcast::channel(256);
        Self {
            db,
            registration_enabled,
            argon2_params: Argon2Params::default(),
            auth_rate_limit_per_minute: DEFAULT_AUTH_RATE_LIMIT_PER_MINUTE,
            cors_allowed_origins: Vec::new(),
            attachment_max_bytes: DEFAULT_ATTACHMENT_MAX_BYTES,
            jwt_secret,
            opaque_setup,
            kms_key,
            pending_registrations: Mutex::new(HashMap::new()),
            pending_logins: Mutex::new(HashMap::new()),
            pending_2fa_setups: Mutex::new(HashMap::new()),
            pending_2fa_challenges: Mutex::new(HashMap::new()),
            pending_password_changes: Mutex::new(HashMap::new()),
            pending_recoveries: Mutex::new(HashMap::new()),
            pending_pairs: Mutex::new(HashMap::new()),
            rate_limiter: RateLimiter::new(),
            sync_events,
        }
    }

    /// Test constructor: registration enabled, random JWT secret, freshly
    /// generated OPAQUE setup, fast Argon2 parameters
    /// (memory_kib=1024, iterations=1, parallelism=1) so client-side 2SKD
    /// in integration tests is cheap, and a generous rate limit.
    pub fn for_test(db: Option<PgPool>) -> Self {
        let mut jwt_secret = vec![0u8; 32];
        OsRng.fill_bytes(&mut jwt_secret);
        let mut state = Self::new(db, true, jwt_secret, OpaqueServerSetup::generate());
        state.argon2_params = Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        state.auth_rate_limit_per_minute = 100_000;
        state
    }

    /// The database pool, or `503 database_unavailable` when unconfigured.
    pub(crate) fn require_db(&self) -> Result<&PgPool, ApiError> {
        self.db.as_ref().ok_or_else(ApiError::database_unavailable)
    }

    /// Notifies SSE subscribers in `account_ids` (the target vault's
    /// members) that `sync_seq` is available to pull. Other accounts'
    /// streams must not learn that a change happened at all.
    pub(crate) fn notify_sync(&self, sync_seq: i64, account_ids: Vec<Uuid>) {
        // No subscribers is fine; the error only means nobody is listening.
        let _ = self.sync_events.send(SyncEvent {
            sync_seq,
            account_ids,
        });
    }

    /// Drops expired pending handshakes. Called on each new handshake so
    /// the maps stay bounded without a background task.
    pub(crate) fn prune_pending(&self, now: OffsetDateTime) {
        lock(&self.pending_registrations).retain(|_, p| p.expires_at > now);
        lock(&self.pending_logins).retain(|_, p| p.expires_at > now);
        lock(&self.pending_2fa_setups).retain(|_, p| p.expires_at > now);
        lock(&self.pending_2fa_challenges).retain(|_, p| p.expires_at > now);
        lock(&self.pending_password_changes).retain(|_, p| p.expires_at > now);
        lock(&self.pending_recoveries).retain(|_, p| p.expires_at > now);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ensure_pending_capacity_rejects_at_cap() {
        let mut map: HashMap<u32, u32> = HashMap::new();
        map.insert(1, 10);
        map.insert(2, 20);
        assert!(ensure_pending_capacity(&map, 3).is_ok());
        let err = ensure_pending_capacity(&map, 2).unwrap_err();
        assert_eq!(err.code(), "rate_limited");
        assert_eq!(err.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    }
}
