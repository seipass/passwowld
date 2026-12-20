//! Unified API errors (`ApiErrorResponse`) plus request validation helpers.
//!
//! Every error response from the server is JSON `{code, message}` with a
//! stable machine-readable `code` from `passwowld_core_sync::error_codes`.
//! Internal details (SQL errors, crypto failures) are logged via `tracing`
//! and never leaked to the client.

use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Query, Request},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use passwowld_core_sync::{ApiErrorResponse, error_codes};
use serde::de::DeserializeOwned;

/// Maximum accepted size of a decoded `ciphertext_b64` field (1 MiB).
pub(crate) const MAX_CIPHERTEXT_LEN: usize = 1024 * 1024;
/// Maximum accepted size of a decoded wrapped-key field. A wrapped 32-byte
/// key envelope is ~73 bytes; 4 KiB leaves generous headroom.
pub(crate) const MAX_WRAPPED_KEY_LEN: usize = 4 * 1024;
/// Maximum accepted size of a decoded OPAQUE protocol message.
pub(crate) const MAX_OPAQUE_MESSAGE_LEN: usize = 64 * 1024;

/// An error that renders as `ApiErrorResponse` JSON with an HTTP status.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            error_codes::INVALID_REQUEST,
            message,
        )
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            error_codes::UNAUTHORIZED,
            "missing, expired, or revoked access token",
        )
    }

    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            error_codes::INVALID_CREDENTIALS,
            "invalid credentials",
        )
    }

    pub fn invalid_2fa_code() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            error_codes::INVALID_2FA_CODE,
            "invalid or expired two-factor code",
        )
    }

    pub fn invalid_refresh_token() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            error_codes::INVALID_REFRESH_TOKEN,
            "invalid or expired refresh token",
        )
    }

    pub fn refresh_token_reuse_detected() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            error_codes::REFRESH_TOKEN_REUSE_DETECTED,
            "refresh token reuse detected; session family revoked",
        )
    }

    pub fn registration_disabled() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            error_codes::REGISTRATION_DISABLED,
            "registration is disabled on this server",
        )
    }

    pub fn email_already_registered() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            error_codes::EMAIL_ALREADY_REGISTERED,
            "email is already registered",
        )
    }

    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, error_codes::ALREADY_EXISTS, message)
    }

    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            error_codes::RATE_LIMITED,
            "too many authentication attempts; try again later",
        )
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, error_codes::NOT_FOUND, "not found")
    }

    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            error_codes::FORBIDDEN,
            "insufficient role for this operation",
        )
    }

    pub fn database_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::DATABASE_UNAVAILABLE,
            "database is not configured",
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error_codes::INTERNAL_ERROR,
            "internal server error",
        )
    }

    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorResponse {
                code: self.code.to_owned(),
                message: self.message,
            }),
        )
            .into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        // Log the detail server-side; return an opaque 500 to the client.
        tracing::error!(error = %err, "database operation failed");
        Self::internal()
    }
}

/// True when `err` is a PostgreSQL unique-violation (SQLSTATE 23505).
pub(crate) fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err.as_database_error() {
        Some(db_err) => db_err.is_unique_violation() || db_err.code().as_deref() == Some("23505"),
        None => false,
    }
}

/// JSON body extractor that maps any rejection (malformed JSON, missing or
/// mistyped fields, wrong content type) to `400 invalid_request` instead of
/// axum's default plain-text 400/415/422.
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(value)| ApiJson(value))
            .map_err(|_| {
                ApiError::invalid_request("request body is not valid JSON for this endpoint")
            })
    }
}

/// Query-string extractor with the same unified error mapping as [`ApiJson`].
pub struct ApiQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| ApiQuery(value))
            .map_err(|_| ApiError::invalid_request("invalid query parameters"))
    }
}

/// Encodes bytes as standard base64 for `*_b64` response fields.
pub(crate) fn encode_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes a `*_b64` request field, enforcing a decoded-size cap.
///
/// Standard base64 is the wire format; URL-safe variants are also accepted
/// on input for client robustness. Invalid input is `400 invalid_request`.
pub(crate) fn decode_b64(field: &str, value: &str, max_len: usize) -> Result<Vec<u8>, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_request(format!(
            "{field} must not be empty"
        )));
    }
    // Reject oversized encodings before allocating the decoded buffer.
    if trimmed.len() > max_len.saturating_mul(2).saturating_add(8) {
        return Err(ApiError::invalid_request(format!("{field} is too large")));
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|_| ApiError::invalid_request(format!("{field} is not valid base64")))?;
    if decoded.len() > max_len {
        return Err(ApiError::invalid_request(format!("{field} is too large")));
    }
    Ok(decoded)
}

/// Decodes a `*_b64` field that must have an exact decoded length
/// (e.g. 32-byte identity public keys).
pub(crate) fn decode_b64_exact(
    field: &str,
    value: &str,
    expected_len: usize,
) -> Result<Vec<u8>, ApiError> {
    let decoded = decode_b64(field, value, expected_len)?;
    if decoded.len() != expected_len {
        return Err(ApiError::invalid_request(format!(
            "{field} must decode to {expected_len} bytes"
        )));
    }
    Ok(decoded)
}

/// Validates a `key_version` and converts it to the `INTEGER` column type.
pub(crate) fn validate_key_version(key_version: u32) -> Result<i32, ApiError> {
    if key_version == 0 {
        return Err(ApiError::invalid_request("key_version must be at least 1"));
    }
    i32::try_from(key_version).map_err(|_| ApiError::invalid_request("key_version is too large"))
}

/// Converts a client `expected_revision` to the `BIGINT` column type.
pub(crate) fn revision_to_i64(revision: u64) -> Result<i64, ApiError> {
    i64::try_from(revision).map_err(|_| ApiError::invalid_request("revision is too large"))
}

/// Minimal shape validation for an already-normalized email address.
/// Deliberately permissive: exactly the checks needed to reject garbage
/// before it becomes an account identifier / rate-limit key.
pub(crate) fn validate_email(email_normalized: &str) -> Result<(), ApiError> {
    let invalid = || ApiError::invalid_request("email is not a valid address");
    if email_normalized.len() > 320
        || email_normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid());
    }
    let mut parts = email_normalized.splitn(2, '@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().ok_or_else(invalid)?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_b64_accepts_standard_and_url_safe_and_enforces_cap() {
        assert_eq!(decode_b64("f", "aGVsbG8=", 16).unwrap(), b"hello");
        assert_eq!(decode_b64("f", "aGVsbG8", 16).unwrap(), b"hello");
        assert!(decode_b64("f", "!!!not-base64!!!", 16).is_err());
        assert!(decode_b64("f", "", 16).is_err());
        assert!(decode_b64("f", "aGVsbG8=", 4).is_err());
        assert_eq!(decode_b64_exact("f", "aGVsbG8=", 5).unwrap(), b"hello");
        assert!(decode_b64_exact("f", "aGVsbG8=", 32).is_err());
    }

    #[test]
    fn validate_email_rejects_garbage() {
        assert!(validate_email("alice@example.com").is_ok());
        assert!(validate_email("alice").is_err());
        assert!(validate_email("@example.com").is_err());
        assert!(validate_email("alice@").is_err());
        assert!(validate_email("a b@example.com").is_err());
        assert!(validate_email("a@b@c").is_err());
    }
}
