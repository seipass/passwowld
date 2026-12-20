//! Server-side 2FA helpers: RFC 6238 TOTP (SHA-1, 6 digits, 30 s), RFC 4648
//! Base32 encoding, KMS encryption of TOTP secrets (`XChaCha20-Poly1305` with
//! canonical `WrapAad`), and single-use recovery codes.
//!
//! All secret material implements `Zeroize` + `ZeroizeOnDrop` and redacts
//! itself in `Debug`.

use std::fmt;

use hmac::{Hmac, Mac};
use passwowld_core_crypto::{SymmetricKey, WrapAad, decrypt, encrypt};
use rand_core::{OsRng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ApiError;

/// TOTP time step in seconds (RFC 6238 default).
pub(crate) const TOTP_PERIOD_SECS: i64 = 30;
/// Length of generated TOTP secrets (160 bits, RFC 4226 recommended).
pub(crate) const TOTP_SECRET_LEN: usize = 20;
/// Allowed clock skew in 30-second steps on each side of the current step.
const TOTP_SKEW_STEPS: i64 = 1;
/// Number of single-use recovery codes issued when enabling 2FA.
pub(crate) const RECOVERY_CODE_COUNT: usize = 10;
/// Canonical `WrapAad` purpose for server-side KMS encryption of 2FA secrets.
const KMS_TOTP_AAD_PURPOSE: &str = "totp_2fa_secret";
/// Fixed AAD key version for KMS encryption (v1).
const KMS_TOTP_KEY_VERSION: u32 = 1;
/// Domain separation prefix for recovery-code hashing.
const RECOVERY_HASH_DOMAIN: &[u8] = b"passwowld:v1:recovery:";
/// RFC 4648 Base32 alphabet (uppercase, unpadded).
const BASE32_RFC4648: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Unambiguous uppercase Crockford alphabet (32 chars => power of 2, no bias).
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

type HmacSha1 = Hmac<Sha1>;

/// A 20-byte TOTP shared secret that zeroizes on drop and redacts in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct TotpSecret([u8; TOTP_SECRET_LEN]);

impl TotpSecret {
    pub(crate) fn generate() -> Self {
        let mut bytes = [0u8; TOTP_SECRET_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub(crate) fn try_from_slice(slice: &[u8]) -> Result<Self, ApiError> {
        let arr: [u8; TOTP_SECRET_LEN] = slice.try_into().map_err(|_| ApiError::internal())?;
        Ok(Self(arr))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; TOTP_SECRET_LEN] {
        &self.0
    }

    pub(crate) fn to_base32(&self) -> String {
        encode_base32_rfc4648(&self.0)
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret([REDACTED])")
    }
}

/// Constant-time equality comparison for equal-length byte slices.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Encodes raw bytes as uppercase unpadded RFC 4648 Base32.
pub(crate) fn encode_base32_rfc4648(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(char::from(BASE32_RFC4648[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(char::from(BASE32_RFC4648[idx]));
    }
    out
}

/// Percent-encodes bytes outside RFC 3986 unreserved (`A-Za-z0-9-._~`).
fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
        }
    }
    out
}

/// Builds the `otpauth://` provisioning URI for authenticator apps.
pub(crate) fn build_otpauth_uri(email_normalized: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/Passwowld:{}?secret={secret_base32}&issuer=Passwowld&algorithm=SHA1&digits=6&period=30",
        percent_encode_unreserved(email_normalized)
    )
}

/// Computes the 6-digit RFC 4226 / RFC 6238 SHA-1 code for a given time step.
pub(crate) fn compute_totp_code(secret: &[u8], step: i64) -> Result<[u8; 6], ApiError> {
    let counter = u64::try_from(step).map_err(|_| ApiError::invalid_2fa_code())?;
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| ApiError::internal())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0F) as usize;
    let bin_code = (u32::from(digest[offset] & 0x7F) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let value = bin_code % 1_000_000;
    let mut buf = [0u8; 6];
    let mut rem = value;
    for i in (0..6).rev() {
        buf[i] = b'0' + (rem % 10) as u8;
        rem /= 10;
    }
    Ok(buf)
}

/// Verifies a user-supplied 6-digit TOTP code against `secret` at `now_unix`,
/// accepting ±1 step skew and rejecting steps `<= last_step` (replay defense).
///
/// Always evaluates all candidate steps in the skew window using constant-time
/// comparison before returning the accepted step.
pub(crate) fn verify_totp_code(
    secret: &TotpSecret,
    code: &str,
    now_unix: i64,
    last_step: Option<i64>,
) -> Option<i64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let input = trimmed.as_bytes();
    let current_step = now_unix.div_euclid(TOTP_PERIOD_SECS);
    let mut matched_step: Option<i64> = None;

    for offset in -TOTP_SKEW_STEPS..=TOTP_SKEW_STEPS {
        let Some(step) = current_step.checked_add(offset) else {
            continue;
        };
        if step < 0 {
            continue;
        }
        let Ok(expected) = compute_totp_code(secret.as_bytes(), step) else {
            continue;
        };
        if ct_eq(&expected, input) {
            let not_replayed = last_step.is_none_or(|prev| step > prev);
            if not_replayed {
                matched_step = Some(step);
            }
        }
    }
    matched_step
}

fn kms_aad(account_id: Uuid) -> Result<Vec<u8>, ApiError> {
    WrapAad {
        purpose: KMS_TOTP_AAD_PURPOSE,
        entity_id: account_id,
        key_version: KMS_TOTP_KEY_VERSION,
    }
    .to_bytes()
    .map_err(|_| ApiError::internal())
}

/// Encrypts a TOTP secret for storage in `accounts.totp_2fa_secret_enc`.
pub(crate) fn encrypt_totp_secret(
    kms_key: &SymmetricKey,
    account_id: Uuid,
    secret: &TotpSecret,
) -> Result<Vec<u8>, ApiError> {
    let aad = kms_aad(account_id)?;
    encrypt(kms_key, secret.as_bytes(), &aad).map_err(|_| ApiError::internal())
}

/// Decrypts a TOTP secret from `accounts.totp_2fa_secret_enc`, enforcing
/// `WrapAad { purpose: "totp_2fa_secret", entity_id: account_id, key_version: 1 }`.
pub(crate) fn decrypt_totp_secret(
    kms_key: &SymmetricKey,
    account_id: Uuid,
    ciphertext: &[u8],
) -> Result<TotpSecret, ApiError> {
    let aad = kms_aad(account_id)?;
    let mut raw = decrypt(kms_key, ciphertext, &aad).map_err(|_| ApiError::internal())?;
    let secret = TotpSecret::try_from_slice(&raw);
    raw.zeroize();
    secret
}

/// Normalizes a recovery code (uppercase, strip hyphens and ASCII whitespace).
pub(crate) fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Computes `SHA-256("passwowld:v1:recovery:" || account_id (16B) || normalized_code)`.
pub(crate) fn hash_recovery_code(account_id: Uuid, code: &str) -> [u8; 32] {
    let normalized = normalize_recovery_code(code);
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_HASH_DOMAIN);
    hasher.update(account_id.as_bytes());
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Generates a single `XXXX-XXXX-XXXX` recovery code (12 chars × 5 bits = 60 bits).
fn generate_recovery_code() -> String {
    let mut random = [0u8; 12];
    OsRng.fill_bytes(&mut random);
    let mut out = String::with_capacity(14);
    for (idx, &byte) in random.iter().enumerate() {
        if idx == 4 || idx == 8 {
            out.push('-');
        }
        out.push(char::from(RECOVERY_ALPHABET[(byte & 0x1F) as usize]));
    }
    random.zeroize();
    out
}

/// Generates `RECOVERY_CODE_COUNT` fresh recovery codes and their SHA-256 hashes.
pub(crate) fn generate_recovery_codes(account_id: Uuid) -> Vec<(String, [u8; 32])> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let code = generate_recovery_code();
            let hash = hash_recovery_code(account_id, &code);
            (code, hash)
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_matches_spec_vectors() {
        assert_eq!(encode_base32_rfc4648(b""), "");
        assert_eq!(encode_base32_rfc4648(b"f"), "MY");
        assert_eq!(encode_base32_rfc4648(b"fo"), "MZXQ");
        assert_eq!(encode_base32_rfc4648(b"foo"), "MZXW6");
        assert_eq!(encode_base32_rfc4648(b"foob"), "MZXW6YQ");
        assert_eq!(encode_base32_rfc4648(b"fooba"), "MZXW6YTB");
        assert_eq!(encode_base32_rfc4648(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn totp_matches_rfc6238_sha1_vectors() {
        let secret = TotpSecret::try_from_slice(b"12345678901234567890").unwrap();
        let vectors = [
            (59i64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (timestamp, expected_code) in vectors {
            let step = timestamp.div_euclid(TOTP_PERIOD_SECS);
            let computed = compute_totp_code(secret.as_bytes(), step).unwrap();
            assert_eq!(
                std::str::from_utf8(&computed).unwrap(),
                expected_code,
                "timestamp {timestamp}"
            );
            assert_eq!(
                verify_totp_code(&secret, expected_code, timestamp, None),
                Some(step)
            );
        }
    }

    #[test]
    fn totp_accepts_skew_and_blocks_replay_and_bad_codes() {
        let secret = TotpSecret::try_from_slice(b"12345678901234567890").unwrap();
        let t = 1_234_567_890i64;
        let step = t.div_euclid(TOTP_PERIOD_SECS);
        let prev = String::from_utf8(
            compute_totp_code(secret.as_bytes(), step - 1)
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let curr = String::from_utf8(compute_totp_code(secret.as_bytes(), step).unwrap().to_vec())
            .unwrap();
        let next = String::from_utf8(
            compute_totp_code(secret.as_bytes(), step + 1)
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let too_old = String::from_utf8(
            compute_totp_code(secret.as_bytes(), step - 2)
                .unwrap()
                .to_vec(),
        )
        .unwrap();

        assert_eq!(verify_totp_code(&secret, &prev, t, None), Some(step - 1));
        assert_eq!(verify_totp_code(&secret, &curr, t, None), Some(step));
        assert_eq!(verify_totp_code(&secret, &next, t, None), Some(step + 1));
        assert_eq!(verify_totp_code(&secret, &too_old, t, None), None);

        // Replay protection: step <= last_step is rejected, newer step allowed.
        assert_eq!(verify_totp_code(&secret, &curr, t, Some(step)), None);
        assert_eq!(verify_totp_code(&secret, &prev, t, Some(step)), None);
        assert_eq!(
            verify_totp_code(&secret, &next, t, Some(step)),
            Some(step + 1)
        );

        // Malformed codes rejected.
        assert_eq!(verify_totp_code(&secret, "12345", t, None), None);
        assert_eq!(verify_totp_code(&secret, "1234567", t, None), None);
        assert_eq!(verify_totp_code(&secret, "abcdef", t, None), None);
    }

    #[test]
    fn totp_secret_debug_is_redacted_and_otpauth_uri_is_valid() {
        let secret = TotpSecret::generate();
        assert_eq!(format!("{secret:?}"), "TotpSecret([REDACTED])");
        let b32 = secret.to_base32();
        let uri = build_otpauth_uri("alice+test@example.com", &b32);
        assert!(uri.starts_with("otpauth://totp/Passwowld:alice%2Btest%40example.com?secret="));
        assert!(uri.contains("&issuer=Passwowld&algorithm=SHA1&digits=6&period=30"));
    }

    #[test]
    fn kms_encrypt_decrypt_roundtrip_and_aad_tamper_fails() {
        let kms_key = SymmetricKey::generate();
        let other_key = SymmetricKey::generate();
        let account_a = Uuid::now_v7();
        let account_b = Uuid::now_v7();
        let secret = TotpSecret::generate();

        let enc = encrypt_totp_secret(&kms_key, account_a, &secret).unwrap();
        let dec = decrypt_totp_secret(&kms_key, account_a, &enc).unwrap();
        assert_eq!(dec.as_bytes(), secret.as_bytes());

        // Cross-account substitution must fail due to entity_id in WrapAad.
        assert!(decrypt_totp_secret(&kms_key, account_b, &enc).is_err());
        // Wrong KMS key must fail.
        assert!(decrypt_totp_secret(&other_key, account_a, &enc).is_err());
        // Tampered ciphertext must fail.
        let mut tampered = enc;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decrypt_totp_secret(&kms_key, account_a, &tampered).is_err());
    }

    #[test]
    fn recovery_codes_format_and_account_bound_hashing() {
        let account_a = Uuid::now_v7();
        let account_b = Uuid::now_v7();
        let codes = generate_recovery_codes(account_a);
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);

        for (code, hash) in &codes {
            assert_eq!(code.len(), 14);
            assert_eq!(code.as_bytes()[4], b'-');
            assert_eq!(code.as_bytes()[9], b'-');
            let lower_spaced = format!("  {}  ", code.to_lowercase().replace('-', " "));
            assert!(ct_eq(&hash_recovery_code(account_a, &lower_spaced), hash));
            assert!(!ct_eq(&hash_recovery_code(account_b, code), hash));
        }
    }
}
