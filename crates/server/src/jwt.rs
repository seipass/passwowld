//! HS256 access tokens, implemented directly on `hmac` + `sha2` +
//! base64url (no `jsonwebtoken` dependency).
//!
//! Claims: `sub` (account id), `sid` (session id), `iat`, `exp`.
//! Lifetime is 15 minutes. Signature verification is constant-time via
//! `Mac::verify_slice`. The auth extractor additionally checks the session
//! row, so revocation takes effect immediately despite the JWT lifetime.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::ApiError;

/// Access-token lifetime.
pub(crate) const ACCESS_TOKEN_TTL: Duration = Duration::minutes(15);

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    alg: String,
    typ: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    sid: String,
    iat: i64,
    exp: i64,
}

/// Verified access-token claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // iat/exp retained for logging/future checks; read in tests
pub(crate) struct AccessClaims {
    pub account_id: Uuid,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub expires_at: i64,
}

fn hmac_sha256(secret: &[u8], data: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| ApiError::internal())?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Issues a signed access token; returns `(token, expires_at)`.
pub(crate) fn issue_access_token(
    secret: &[u8],
    account_id: Uuid,
    session_id: Uuid,
    now: OffsetDateTime,
) -> Result<(String, OffsetDateTime), ApiError> {
    let expires_at = now + ACCESS_TOKEN_TTL;
    let header = Header {
        alg: "HS256".to_owned(),
        typ: "JWT".to_owned(),
    };
    let claims = Claims {
        sub: account_id.to_string(),
        sid: session_id.to_string(),
        iat: now.unix_timestamp(),
        exp: expires_at.unix_timestamp(),
    };
    let header_json = serde_json::to_vec(&header).map_err(|_| ApiError::internal())?;
    let claims_json = serde_json::to_vec(&claims).map_err(|_| ApiError::internal())?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let signature = hmac_sha256(secret, signing_input.as_bytes())?;
    Ok((
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
        expires_at,
    ))
}

/// Verifies signature, algorithm, and expiry. Every failure is the same
/// `401 unauthorized` so token probing learns nothing.
pub(crate) fn verify_access_token(
    secret: &[u8],
    token: &str,
    now: OffsetDateTime,
) -> Result<AccessClaims, ApiError> {
    let unauthorized = ApiError::unauthorized;
    let mut segments = token.split('.');
    let header_b64 = segments.next().ok_or_else(unauthorized)?;
    let claims_b64 = segments.next().ok_or_else(unauthorized)?;
    let signature_b64 = segments.next().ok_or_else(unauthorized)?;
    if segments.next().is_some() {
        return Err(unauthorized());
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| unauthorized())?;
    let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| unauthorized())?;
    if header.alg != "HS256" {
        return Err(unauthorized());
    }

    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| unauthorized())?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| ApiError::internal())?;
    mac.update(format!("{header_b64}.{claims_b64}").as_bytes());
    mac.verify_slice(&signature).map_err(|_| unauthorized())?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| unauthorized())?;
    let claims: Claims = serde_json::from_slice(&claims_bytes).map_err(|_| unauthorized())?;

    let now_unix = now.unix_timestamp();
    // Allow small clock skew on iat; exp is strict.
    if claims.exp <= now_unix || claims.iat > now_unix + 60 || claims.exp <= claims.iat {
        return Err(unauthorized());
    }
    let account_id = Uuid::parse_str(&claims.sub).map_err(|_| unauthorized())?;
    let session_id = Uuid::parse_str(&claims.sid).map_err(|_| unauthorized())?;
    Ok(AccessClaims {
        account_id,
        session_id,
        issued_at: claims.iat,
        expires_at: claims.exp,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"test-secret-at-least-32-bytes-long!!";

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        let account_id = Uuid::now_v7();
        let session_id = Uuid::now_v7();
        let (token, expires_at) =
            issue_access_token(SECRET, account_id, session_id, now()).unwrap();
        assert_eq!(expires_at, now() + ACCESS_TOKEN_TTL);
        let claims = verify_access_token(SECRET, &token, now()).unwrap();
        assert_eq!(claims.account_id, account_id);
        assert_eq!(claims.session_id, session_id);
        assert_eq!(claims.expires_at - claims.issued_at, 15 * 60);
    }

    #[test]
    fn tampered_payload_or_signature_is_rejected() {
        let (token, _) = issue_access_token(SECRET, Uuid::now_v7(), Uuid::now_v7(), now()).unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        // Flip a character in the payload segment.
        let mut payload = parts[1].to_owned();
        let first = payload.remove(0);
        payload.insert(0, if first == 'A' { 'B' } else { 'A' });
        parts[1] = &payload;
        let tampered = parts.join(".");
        assert!(verify_access_token(SECRET, &tampered, now()).is_err());

        // Flip a character in the signature segment.
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut signature = parts[2].to_owned();
        let last = signature.pop().unwrap();
        signature.push(if last == 'A' { 'B' } else { 'A' });
        parts[2] = &signature;
        let tampered = parts.join(".");
        assert!(verify_access_token(SECRET, &tampered, now()).is_err());
    }

    #[test]
    fn wrong_secret_expired_and_malformed_are_rejected() {
        let (token, _) = issue_access_token(SECRET, Uuid::now_v7(), Uuid::now_v7(), now()).unwrap();
        assert!(verify_access_token(b"other-secret", &token, now()).is_err());
        let after_expiry = now() + Duration::minutes(16);
        assert!(verify_access_token(SECRET, &token, after_expiry).is_err());
        assert!(verify_access_token(SECRET, "not-a-jwt", now()).is_err());
        assert!(verify_access_token(SECRET, "a.b.c.d", now()).is_err());
        assert!(verify_access_token(SECRET, "", now()).is_err());
    }

    #[test]
    fn alg_none_is_rejected() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let claims = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"sub":"{}","sid":"{}","iat":{},"exp":{}}}"#,
                Uuid::now_v7(),
                Uuid::now_v7(),
                now().unix_timestamp(),
                now().unix_timestamp() + 900
            )
            .as_bytes(),
        );
        let token = format!("{header}.{claims}.");
        assert!(verify_access_token(SECRET, &token, now()).is_err());
    }
}
