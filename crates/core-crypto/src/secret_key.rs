use std::fmt;

use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};

pub const SECRET_KEY_BYTES: usize = 16;
const VERSION_PREFIX: &str = "PW1";
const BASE32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ENCODED_LEN: usize = 26; // ceil(128 / 5) = 26 chars (130 bits, last 2 bits must be 0)

/// 1Password-style 128-bit client-side Secret Key.
///
/// Human-readable representation: `PW1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXX-C`
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_BYTES]);

impl SecretKey {
    /// Generates a new 128-bit Secret Key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; SECRET_KEY_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; SECRET_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }

    /// Formats the Secret Key as `PW1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXX-C`.
    #[must_use]
    pub fn to_formatted_string(&self) -> String {
        let mut chars = [0u8; ENCODED_LEN];
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut out_idx = 0;

        for &byte in &self.0 {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((acc >> bits) & 0x1F) as usize;
                chars[out_idx] = BASE32_ALPHABET[idx];
                out_idx += 1;
            }
        }
        if bits > 0 {
            let idx = ((acc << (5 - bits)) & 0x1F) as usize;
            chars[out_idx] = BASE32_ALPHABET[idx];
        }

        let s = std::str::from_utf8(&chars).unwrap_or("");
        format!(
            "{}-{}-{}-{}-{}-{}-{}",
            VERSION_PREFIX,
            &s[0..6],
            &s[6..12],
            &s[12..17],
            &s[17..22],
            &s[22..26],
            checksum_char(&self.0),
        )
    }

    /// Parses a formatted Secret Key (tolerating whitespace, lowercase, and missing hyphens).
    pub fn parse(input: &str) -> Result<Self> {
        let normalized: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();

        let body = normalized
            .strip_prefix(VERSION_PREFIX)
            .ok_or(CryptoError::InvalidSecretKeyFormat)?;

        if body.len() != ENCODED_LEN + 1 {
            return Err(CryptoError::InvalidSecretKeyFormat);
        }

        let (payload, check_str) = body.split_at(ENCODED_LEN);
        let expected_check = check_str
            .as_bytes()
            .first()
            .copied()
            .ok_or(CryptoError::InvalidSecretKeyFormat)?;

        let mut out = [0u8; SECRET_KEY_BYTES];
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut out_idx = 0;

        for &ch in payload.as_bytes() {
            let val = decode_base32_char(ch).ok_or(CryptoError::InvalidSecretKeyFormat)?;
            acc = (acc << 5) | u32::from(val);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                if out_idx < SECRET_KEY_BYTES {
                    out[out_idx] = ((acc >> bits) & 0xFF) as u8;
                    out_idx += 1;
                }
            }
        }

        // Remaining 2 padding bits must be zero.
        if bits != 2 || (acc & 0x03) != 0 || out_idx != SECRET_KEY_BYTES {
            return Err(CryptoError::InvalidSecretKeyFormat);
        }

        if checksum_char(&out) as u8 != expected_check {
            return Err(CryptoError::InvalidSecretKeyFormat);
        }

        Ok(Self(out))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

fn decode_base32_char(ch: u8) -> Option<u8> {
    BASE32_ALPHABET
        .iter()
        .position(|&c| c == ch)
        .and_then(|pos| u8::try_from(pos).ok())
}

fn checksum_char(bytes: &[u8; SECRET_KEY_BYTES]) -> char {
    let mut sum: u32 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        sum = sum.wrapping_add(u32::from(b).wrapping_mul((i as u32) + 1));
    }
    BASE32_ALPHABET[(sum % 32) as usize] as char
}
