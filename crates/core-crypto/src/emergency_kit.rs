//! Emergency Kit payload (`SPEC/CRYPTO_SPEC.md` §7).
//!
//! Generated locally on the client at account creation for printing /
//! QR-code transfer to a new device. It contains the server URL, the
//! account email, and the 128-bit Secret Key — and **never** the Master
//! Password, which is not even a parameter of [`build_emergency_kit`].

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::kdf::normalize_email;
use crate::secret_key::SecretKey;

/// Everything printed on an Emergency Kit, including the setup URI
/// encoded into its QR code.
///
/// Holds secret material: zeroizes on drop, and `Debug` redacts the
/// Secret Key and the setup URI (which embeds it). No `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EmergencyKitPayload {
    pub server_url: String,
    pub email: String,
    pub secret_key: String,
    pub setup_uri: String,
}

impl fmt::Debug for EmergencyKitPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyKitPayload")
            .field("server_url", &self.server_url)
            .field("email", &self.email)
            .field("secret_key", &"[REDACTED]")
            .field("setup_uri", &"[REDACTED]")
            .finish()
    }
}

/// Builds an Emergency Kit payload from the server URL, account email,
/// and Secret Key. The email is stored normalized (see
/// [`normalize_email`]); the Secret Key is stored in its formatted
/// `PW1-...` representation.
///
/// `setup_uri` is
/// `passwowld://setup?v=1&server=<pct>&email=<pct>&secret_key=<pct>`
/// where `<pct>` percent-encodes everything except RFC 3986 unreserved
/// characters (`A-Za-z0-9-._~`), with uppercase hex digits.
pub fn build_emergency_kit(
    server_url: &str,
    email: &str,
    secret_key: &SecretKey,
) -> Result<EmergencyKitPayload> {
    validate_server_url(server_url)?;
    let email_norm = normalize_email(email);
    validate_email(&email_norm)?;

    let formatted = secret_key.to_formatted_string();
    let setup_uri = format!(
        "passwowld://setup?v=1&server={}&email={}&secret_key={}",
        percent_encode(server_url),
        percent_encode(&email_norm),
        percent_encode(&formatted),
    );

    Ok(EmergencyKitPayload {
        server_url: server_url.to_owned(),
        email: email_norm,
        secret_key: formatted,
        setup_uri,
    })
}

fn validate_server_url(server_url: &str) -> Result<()> {
    let invalid = |reason: &str| {
        Err(CryptoError::InvalidEmergencyKitInput(format!(
            "server_url: {reason}"
        )))
    };
    if server_url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return invalid("must not contain whitespace or control characters");
    }
    let rest = match server_url
        .strip_prefix("https://")
        .or_else(|| server_url.strip_prefix("http://"))
    {
        Some(rest) => rest,
        None => return invalid("must start with http:// or https://"),
    };
    // Host is everything up to the first path/query/fragment/port delimiter.
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
    if host.is_empty() {
        return invalid("host must not be empty");
    }
    Ok(())
}

fn validate_email(email_norm: &str) -> Result<()> {
    let invalid = |reason: &str| {
        Err(CryptoError::InvalidEmergencyKitInput(format!(
            "email: {reason}"
        )))
    };
    if email_norm
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return invalid("must not contain whitespace or control characters");
    }
    let mut parts = email_norm.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() || parts.next().is_some() {
        return invalid("must contain exactly one '@' with non-empty local and domain parts");
    }
    Ok(())
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(byte >> 4)]));
                out.push(char::from(HEX[usize::from(byte & 0x0F)]));
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::build_emergency_kit;
    use crate::secret_key::SecretKey;

    #[test]
    fn deterministic_setup_uri_exact() {
        let secret_key = SecretKey::from_bytes([0u8; 16]);
        let payload = build_emergency_kit(
            "https://vault.example.com:8443/passwowld",
            "  Alice@Example.COM ",
            &secret_key,
        )
        .unwrap();

        assert_eq!(
            payload.server_url,
            "https://vault.example.com:8443/passwowld"
        );
        assert_eq!(payload.email, "alice@example.com");
        assert!(payload.secret_key.starts_with("PW1-"));
        assert_eq!(payload.secret_key, secret_key.to_formatted_string());
        // Hyphens are unreserved, so the formatted key passes through as-is.
        assert_eq!(
            payload.setup_uri,
            format!(
                "passwowld://setup?v=1&server=https%3A%2F%2Fvault.example.com%3A8443%2Fpasswowld\
                 &email=alice%40example.com&secret_key={}",
                secret_key.to_formatted_string()
            )
        );
    }

    #[test]
    fn percent_encoding_escapes_reserved_and_non_ascii() {
        let secret_key = SecretKey::from_bytes([0x42u8; 16]);
        let payload = build_emergency_kit(
            "http://localhost:3000/a b",
            "alice@example.com",
            &secret_key,
        );
        // Whitespace in the URL is rejected outright.
        assert!(payload.is_err());

        let payload = build_emergency_kit(
            "https://example.com/p?q=1&r=2",
            "alice+tag@example.com",
            &secret_key,
        )
        .unwrap();
        assert!(
            payload
                .setup_uri
                .contains("server=https%3A%2F%2Fexample.com%2Fp%3Fq%3D1%26r%3D2")
        );
        assert!(
            payload
                .setup_uri
                .contains("email=alice%2Btag%40example.com")
        );
    }

    #[test]
    fn invalid_server_url_rejected() {
        let secret_key = SecretKey::from_bytes([0u8; 16]);
        for url in [
            "",
            "vault.example.com",
            "ftp://vault.example.com",
            "https://",
            "https:///path-only",
            "https://exa mple.com",
            "passwowld://setup",
        ] {
            assert!(
                build_emergency_kit(url, "alice@example.com", &secret_key).is_err(),
                "url should be rejected: {url:?}"
            );
        }
    }

    #[test]
    fn invalid_email_rejected() {
        let secret_key = SecretKey::from_bytes([0u8; 16]);
        for email in [
            "",
            "not-an-email",
            "@example.com",
            "alice@",
            "alice@@example.com",
            "alice @example.com",
            "alice@exam ple.com",
        ] {
            assert!(
                build_emergency_kit("https://vault.example.com", email, &secret_key).is_err(),
                "email should be rejected: {email:?}"
            );
        }
    }

    #[test]
    fn debug_does_not_leak_secret_key() {
        let secret_key = SecretKey::from_bytes([0x42u8; 16]);
        let payload = build_emergency_kit(
            "https://vault.example.com",
            "alice@example.com",
            &secret_key,
        )
        .unwrap();
        let debug = format!("{payload:?}");
        assert!(!debug.contains(&payload.secret_key));
        assert!(!debug.contains("PW1-"));
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("alice@example.com"));
    }
}
