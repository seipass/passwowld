use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::keys::{KEY_LEN, MasterKey, OpaquePasswordKey};
use crate::secret_key::{SECRET_KEY_BYTES, SecretKey};

const ARGON_SALT_DOMAIN: &[u8] = b"passwowld:v1:argon-salt";
const MASTER_KEY_INFO: &[u8] = b"passwowld:v1:master-key";
const OPAQUE_AUTH_INFO: &[u8] = b"passwowld:v1:opaque-auth";

/// Argon2id parameters stored alongside the account metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

/// Output of 2-Secret Key Derivation (2SKD).
#[derive(Debug, ZeroizeOnDrop)]
pub struct DerivedRootSecrets {
    pub master_key: MasterKey,
    pub opaque_password_key: OpaquePasswordKey,
}

/// Normalizes an email address for use as an account identifier:
/// trim, Unicode NFKC, then ASCII lowercase (`SPEC/CRYPTO_SPEC.md` §4).
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().nfkc().collect::<String>().to_ascii_lowercase()
}

/// Derives `MasterKey` and `OpaquePasswordKey` using 1Password-style 2SKD:
/// Argon2id(NFKC(password), HKDF(account_salt, email)) combined with 128-bit `SecretKey`.
pub fn derive_root_secrets(
    email: &str,
    master_password: &str,
    secret_key: &SecretKey,
    account_salt: &[u8; 16],
    params: Argon2Params,
) -> Result<DerivedRootSecrets> {
    let email_norm = normalize_email(email);
    let mut password_norm: String = master_password.nfkc().collect();

    // Step 1: Domain-separated Argon2 salt bound to account_salt + normalized email.
    let salt_hkdf = Hkdf::<Sha256>::new(Some(ARGON_SALT_DOMAIN), account_salt);
    let mut argon_salt = [0u8; 32];
    salt_hkdf
        .expand(email_norm.as_bytes(), &mut argon_salt)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    // Step 2: Argon2id password stretch.
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut stretched = [0u8; KEY_LEN];
    let hash_res = argon2.hash_password_into(password_norm.as_bytes(), &argon_salt, &mut stretched);
    password_norm.zeroize();
    hash_res.map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    // Step 3: Combine stretched password (32B) || secret_key (16B) via HKDF-SHA256.
    let mut ikm = [0u8; KEY_LEN + SECRET_KEY_BYTES];
    ikm[..KEY_LEN].copy_from_slice(&stretched);
    ikm[KEY_LEN..].copy_from_slice(secret_key.as_bytes());
    stretched.zeroize();

    let root_hkdf = Hkdf::<Sha256>::new(Some(account_salt), &ikm);
    ikm.zeroize();

    let mut mk_bytes = [0u8; KEY_LEN];
    root_hkdf
        .expand(MASTER_KEY_INFO, &mut mk_bytes)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let mut opaque_bytes = [0u8; KEY_LEN];
    root_hkdf
        .expand(OPAQUE_AUTH_INFO, &mut opaque_bytes)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let master_key = MasterKey::from_bytes(mk_bytes);
    let opaque_password_key = OpaquePasswordKey::from_bytes(opaque_bytes);
    mk_bytes.zeroize();
    opaque_bytes.zeroize();

    Ok(DerivedRootSecrets {
        master_key,
        opaque_password_key,
    })
}
