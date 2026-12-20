use std::fmt;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::model::{TotpAlgorithm, TotpConfig};

/// Output of TOTP generation. The OTP code is zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u32,
    pub period: u32,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("remaining_seconds", &self.remaining_seconds)
            .field("period", &self.period)
            .finish()
    }
}

/// Result of parsing an `otpauth://totp/...` URI. Secret is zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedOtpAuth {
    pub config: TotpConfig,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub label: String,
}

impl Zeroize for ParsedOtpAuth {
    fn zeroize(&mut self) {
        self.config.secret.zeroize();
    }
}

impl Drop for ParsedOtpAuth {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ParsedOtpAuth {}

impl fmt::Debug for ParsedOtpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedOtpAuth")
            .field("algorithm", &self.config.algorithm)
            .field("digits", &self.config.digits)
            .field("period", &self.config.period)
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("label", &self.label)
            .finish()
    }
}

/// Decodes a Base32-encoded TOTP secret, stripping whitespace, hyphens, and trailing `=` padding.
pub fn decode_totp_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut normalized = Zeroizing::new(String::with_capacity(secret.len()));
    for ch in secret.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        normalized.push(ch.to_ascii_uppercase());
    }
    if normalized.is_empty() {
        return Err(VaultError::InvalidTotpSecret(
            "secret must not be empty".to_owned(),
        ));
    }
    let decoded = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| VaultError::InvalidTotpSecret(format!("invalid base32: {e}")))?;
    if decoded.is_empty() {
        return Err(VaultError::InvalidTotpSecret(
            "decoded secret must not be empty".to_owned(),
        ));
    }
    Ok(Zeroizing::new(decoded))
}

fn validate_config(config: &TotpConfig) -> Result<(), VaultError> {
    if config.digits != 6 && config.digits != 8 {
        return Err(VaultError::InvalidTotpConfig(format!(
            "unsupported digit count {} (expected 6 or 8)",
            config.digits
        )));
    }
    if config.period == 0 {
        return Err(VaultError::InvalidTotpConfig(
            "period must be greater than 0".to_owned(),
        ));
    }
    Ok(())
}

fn compute_hotp_bytes(
    key: &[u8],
    counter: u64,
    algorithm: TotpAlgorithm,
    digits: u8,
) -> Result<Zeroizing<String>, VaultError> {
    let counter_bytes = counter.to_be_bytes();
    let code_num = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key)
                .map_err(|e| VaultError::InvalidTotpSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            let mut bytes = mac.finalize().into_bytes();
            let val = dynamic_truncate(&bytes);
            bytes.zeroize();
            val
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key)
                .map_err(|e| VaultError::InvalidTotpSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            let mut bytes = mac.finalize().into_bytes();
            let val = dynamic_truncate(&bytes);
            bytes.zeroize();
            val
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key)
                .map_err(|e| VaultError::InvalidTotpSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            let mut bytes = mac.finalize().into_bytes();
            let val = dynamic_truncate(&bytes);
            bytes.zeroize();
            val
        }
    };

    let modulus = 10_u32.pow(u32::from(digits));
    let otp = code_num % modulus;
    let width = usize::from(digits);
    Ok(Zeroizing::new(format!("{otp:0width$}")))
}

fn dynamic_truncate(digest: &[u8]) -> u32 {
    let offset = usize::from(digest.last().copied().unwrap_or(0) & 0x0f);
    let b0 = u32::from(digest.get(offset).copied().unwrap_or(0) & 0x7f);
    let b1 = u32::from(digest.get(offset + 1).copied().unwrap_or(0));
    let b2 = u32::from(digest.get(offset + 2).copied().unwrap_or(0));
    let b3 = u32::from(digest.get(offset + 3).copied().unwrap_or(0));
    (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

/// Generates an RFC 6238 TOTP code for the given configuration and UNIX timestamp in seconds.
pub fn generate_totp(config: &TotpConfig, unix_seconds: u64) -> Result<TotpCode, VaultError> {
    validate_config(config)?;
    let key = decode_totp_secret(&config.secret)?;
    let period_u64 = u64::from(config.period);
    let counter = unix_seconds / period_u64;
    let elapsed = (unix_seconds % period_u64) as u32;
    let remaining_seconds = config.period - elapsed;
    let code = compute_hotp_bytes(&key, counter, config.algorithm, config.digits)?;
    Ok(TotpCode {
        code: code.as_str().to_owned(),
        remaining_seconds,
        period: config.period,
    })
}

/// Verifies a TOTP code in constant time across `[-skew_steps, +skew_steps]` time steps.
pub fn verify_totp(
    config: &TotpConfig,
    code: &str,
    unix_seconds: u64,
    skew_steps: u64,
) -> Result<bool, VaultError> {
    validate_config(config)?;
    let key = decode_totp_secret(&config.secret)?;

    let trimmed = code.trim();
    if trimmed.len() != usize::from(config.digits) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }

    let current_step = unix_seconds / u64::from(config.period);
    let start_step = current_step.saturating_sub(skew_steps);
    let end_step = current_step.saturating_add(skew_steps);

    let mut matched = 0u8;
    for step in start_step..=end_step {
        let candidate = compute_hotp_bytes(&key, step, config.algorithm, config.digits)?;
        matched |= candidate.as_bytes().ct_eq(trimmed.as_bytes()).unwrap_u8();
    }

    Ok(matched == 1)
}

fn percent_decode(input: &str) -> Result<String, VaultError> {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(VaultError::InvalidOtpAuthUri(
                    "truncated percent-encoding in label".to_owned(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                VaultError::InvalidOtpAuthUri("invalid percent-encoding in label".to_owned())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                VaultError::InvalidOtpAuthUri("invalid percent-encoding in label".to_owned())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| VaultError::InvalidOtpAuthUri("label is not valid UTF-8".to_owned()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_unreserved(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(nibble_to_upper_hex(hi));
            out.push(nibble_to_upper_hex(lo));
        }
    }
    out
}

fn nibble_to_upper_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

/// Parses an `otpauth://totp/...` URI into a [`ParsedOtpAuth`].
pub fn parse_otpauth_uri(uri: &str) -> Result<ParsedOtpAuth, VaultError> {
    let parsed = Url::parse(uri.trim())
        .map_err(|e| VaultError::InvalidOtpAuthUri(format!("URL parse failed: {e}")))?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(VaultError::InvalidOtpAuthUri(format!(
            "unsupported scheme '{}' (expected 'otpauth')",
            parsed.scheme()
        )));
    }

    match parsed.host_str() {
        Some(host) if host.eq_ignore_ascii_case("totp") => {}
        Some(host) => {
            return Err(VaultError::InvalidOtpAuthUri(format!(
                "unsupported OTP type '{host}' (expected 'totp')"
            )));
        }
        None => {
            return Err(VaultError::InvalidOtpAuthUri(
                "missing OTP type host".to_owned(),
            ));
        }
    }

    let raw_label = parsed.path().strip_prefix('/').unwrap_or(parsed.path());
    let label = percent_decode(raw_label)?;

    let (label_issuer, account_name) = match label.split_once(':') {
        Some((iss, acc)) => {
            let iss = iss.trim();
            let acc = acc.trim();
            (
                (!iss.is_empty()).then(|| iss.to_owned()),
                (!acc.is_empty()).then(|| acc.to_owned()),
            )
        }
        None => {
            let trimmed = label.trim();
            (None, (!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
    };

    let mut secret: Option<Zeroizing<String>> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u32 = 30;
    let mut param_issuer: Option<String> = None;

    for (key, value) in parsed.query_pairs() {
        if key.eq_ignore_ascii_case("secret") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                let mut clean = Zeroizing::new(String::with_capacity(trimmed.len()));
                for ch in trimmed.chars() {
                    if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
                        continue;
                    }
                    clean.push(ch.to_ascii_uppercase());
                }
                secret = Some(clean);
            }
        } else if key.eq_ignore_ascii_case("algorithm") {
            algorithm = match value.trim().to_ascii_uppercase().as_str() {
                "SHA1" | "SHA-1" => TotpAlgorithm::Sha1,
                "SHA256" | "SHA-256" => TotpAlgorithm::Sha256,
                "SHA512" | "SHA-512" => TotpAlgorithm::Sha512,
                other => {
                    return Err(VaultError::InvalidOtpAuthUri(format!(
                        "unsupported algorithm '{other}'"
                    )));
                }
            };
        } else if key.eq_ignore_ascii_case("digits") {
            digits = value.trim().parse::<u8>().map_err(|_| {
                VaultError::InvalidOtpAuthUri(format!("invalid digits value '{value}'"))
            })?;
        } else if key.eq_ignore_ascii_case("period") {
            period = value.trim().parse::<u32>().map_err(|_| {
                VaultError::InvalidOtpAuthUri(format!("invalid period value '{value}'"))
            })?;
        } else if key.eq_ignore_ascii_case("issuer") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                param_issuer = Some(trimmed.to_owned());
            }
        }
    }

    let secret = secret
        .ok_or_else(|| VaultError::InvalidOtpAuthUri("missing required 'secret'".to_owned()))?;

    let config = TotpConfig {
        secret: secret.as_str().to_owned(),
        algorithm,
        digits,
        period,
    };
    validate_config(&config)?;
    let _ = decode_totp_secret(&config.secret)?;

    let issuer = param_issuer.or(label_issuer);

    Ok(ParsedOtpAuth {
        config,
        issuer,
        account_name,
        label,
    })
}

/// Parses either an `otpauth://` URI or a raw Base32 secret into a [`TotpConfig`].
pub fn parse_totp_input(input: &str) -> Result<TotpConfig, VaultError> {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let mut parsed = parse_otpauth_uri(trimmed)?;
        let cfg = parsed.config.clone();
        parsed.zeroize();
        Ok(cfg)
    } else {
        let _ = decode_totp_secret(trimmed)?;
        let mut clean = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
                continue;
            }
            clean.push(ch.to_ascii_uppercase());
        }
        Ok(TotpConfig {
            secret: clean,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        })
    }
}

/// Formats a [`TotpConfig`] into a canonical `otpauth://totp/...` URI.
#[must_use]
pub fn format_otpauth_uri(
    config: &TotpConfig,
    issuer: Option<&str>,
    account_name: Option<&str>,
) -> String {
    let issuer_clean = issuer.map(str::trim).filter(|s| !s.is_empty());
    let account_clean = account_name.map(str::trim).filter(|s| !s.is_empty());

    let raw_label = match (issuer_clean, account_clean) {
        (Some(iss), Some(acc)) => format!("{iss}:{acc}"),
        (Some(iss), None) => iss.to_owned(),
        (None, Some(acc)) => acc.to_owned(),
        (None, None) => "account".to_owned(),
    };

    let secret_clean: String = config
        .secret
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let alg_str = match config.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };

    let mut uri = format!(
        "otpauth://totp/{}?secret={}",
        percent_encode_unreserved(&raw_label),
        percent_encode_unreserved(&secret_clean)
    );
    if let Some(iss) = issuer_clean {
        uri.push_str("&issuer=");
        uri.push_str(&percent_encode_unreserved(iss));
    }
    uri.push_str("&algorithm=");
    uri.push_str(alg_str);
    uri.push_str(&format!(
        "&digits={}&period={}",
        config.digits, config.period
    ));
    uri
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn encode_b32(bytes: &[u8]) -> String {
        BASE32_NOPAD.encode(bytes)
    }

    #[test]
    fn rfc6238_appendix_b_vectors() {
        // Official RFC 6238 Appendix B ASCII seeds:
        let seed_sha1 = b"12345678901234567890";
        let seed_sha256 = b"12345678901234567890123456789012";
        let seed_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

        let vectors: &[(u64, TotpAlgorithm, &[u8], &str)] = &[
            (59, TotpAlgorithm::Sha1, seed_sha1, "94287082"),
            (59, TotpAlgorithm::Sha256, seed_sha256, "46119246"),
            (59, TotpAlgorithm::Sha512, seed_sha512, "90693936"),
            (1_111_111_109, TotpAlgorithm::Sha1, seed_sha1, "07081804"),
            (
                1_111_111_109,
                TotpAlgorithm::Sha256,
                seed_sha256,
                "68084774",
            ),
            (
                1_111_111_109,
                TotpAlgorithm::Sha512,
                seed_sha512,
                "25091201",
            ),
            (1_111_111_111, TotpAlgorithm::Sha1, seed_sha1, "14050471"),
            (
                1_111_111_111,
                TotpAlgorithm::Sha256,
                seed_sha256,
                "67062674",
            ),
            (
                1_111_111_111,
                TotpAlgorithm::Sha512,
                seed_sha512,
                "99943326",
            ),
            (1_234_567_890, TotpAlgorithm::Sha1, seed_sha1, "89005924"),
            (
                1_234_567_890,
                TotpAlgorithm::Sha256,
                seed_sha256,
                "91819424",
            ),
            (
                1_234_567_890,
                TotpAlgorithm::Sha512,
                seed_sha512,
                "93441116",
            ),
            (2_000_000_000, TotpAlgorithm::Sha1, seed_sha1, "69279037"),
            (
                2_000_000_000,
                TotpAlgorithm::Sha256,
                seed_sha256,
                "90698825",
            ),
            (
                2_000_000_000,
                TotpAlgorithm::Sha512,
                seed_sha512,
                "38618901",
            ),
            (20_000_000_000, TotpAlgorithm::Sha1, seed_sha1, "65353130"),
            (
                20_000_000_000,
                TotpAlgorithm::Sha256,
                seed_sha256,
                "77737706",
            ),
            (
                20_000_000_000,
                TotpAlgorithm::Sha512,
                seed_sha512,
                "47863826",
            ),
        ];

        for &(time, alg, seed, expected) in vectors {
            let cfg = TotpConfig {
                secret: encode_b32(seed),
                algorithm: alg,
                digits: 8,
                period: 30,
            };
            let result = generate_totp(&cfg, time).unwrap();
            assert_eq!(result.code, expected, "mismatch at T={time}, alg={alg:?}");
            assert_eq!(result.period, 30);
            assert!(verify_totp(&cfg, expected, time, 0).unwrap());
        }
    }

    #[test]
    fn six_digit_and_remaining_seconds() {
        let cfg = TotpConfig {
            secret: "gezd gn bv-gy3t qojq gezd gn bv-gy3t qojq====".to_owned(), // "12345678901234567890"
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let code = generate_totp(&cfg, 59).unwrap();
        assert_eq!(code.code, "287082");
        assert_eq!(code.remaining_seconds, 1);

        let code_boundary = generate_totp(&cfg, 60).unwrap();
        assert_eq!(code_boundary.remaining_seconds, 30);

        let debug = format!("{code:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("287082"));
    }

    #[test]
    fn verify_totp_skew_window_and_invalid_inputs() {
        let cfg = TotpConfig {
            secret: encode_b32(b"12345678901234567890"),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let t0 = 1_234_567_890;
        let prev_code = generate_totp(&cfg, t0 - 30).unwrap();
        let next_code = generate_totp(&cfg, t0 + 30).unwrap();
        let far_code = generate_totp(&cfg, t0 + 90).unwrap();

        assert!(!verify_totp(&cfg, &prev_code.code, t0, 0).unwrap());
        assert!(verify_totp(&cfg, &prev_code.code, t0, 1).unwrap());
        assert!(verify_totp(&cfg, &next_code.code, t0, 1).unwrap());
        assert!(!verify_totp(&cfg, &far_code.code, t0, 1).unwrap());
        assert!(!verify_totp(&cfg, "12345", t0, 1).unwrap());
        assert!(!verify_totp(&cfg, "abcdef", t0, 1).unwrap());
        // Near unix epoch underflow safety
        let epoch_code = generate_totp(&cfg, 0).unwrap();
        assert!(verify_totp(&cfg, &epoch_code.code, 0, 2).unwrap());
    }

    #[test]
    fn otpauth_parse_and_format_roundtrip() {
        let uri = "otpauth://totp/Example%20Inc:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Inc&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("Example Inc"));
        assert_eq!(parsed.account_name.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.config.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(parsed.config.digits, 8);
        assert_eq!(parsed.config.period, 60);

        let formatted = format_otpauth_uri(
            &parsed.config,
            parsed.issuer.as_deref(),
            parsed.account_name.as_deref(),
        );
        let reparsed = parse_otpauth_uri(&formatted).unwrap();
        assert_eq!(reparsed.config, parsed.config);
        assert_eq!(reparsed.issuer, parsed.issuer);
        assert_eq!(reparsed.account_name, parsed.account_name);

        let dbg = format!("{parsed:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn otpauth_rejects_invalid_uris() {
        assert!(parse_otpauth_uri("https://example.com").is_err());
        assert!(parse_otpauth_uri("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/Test").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/Test?secret=!!!").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=7").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0").is_err());
        assert!(
            parse_otpauth_uri("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5").is_err()
        );
    }
}
