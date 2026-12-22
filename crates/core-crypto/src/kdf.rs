use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::keys::{KEY_LEN, MasterKey, OpaquePasswordKey};
use crate::secret_key::{SECRET_KEY_BYTES, SecretKey};

const ARGON_SALT_DOMAIN: &[u8] = b"passwowld:v1:argon-salt";
const MASTER_KEY_INFO: &[u8] = b"passwowld:v1:master-key";
const OPAQUE_AUTH_INFO: &[u8] = b"passwowld:v1:opaque-auth";

const ARGON_SALT_DOMAIN_V2: &[u8] = b"passwowld:v2:argon-salt";
const MASTER_KEY_INFO_V2: &[u8] = b"passwowld:v2:master-key";
const OPAQUE_AUTH_INFO_V2: &[u8] = b"passwowld:v2:opaque-auth";
const RECOVERY_WRAP_DOMAIN_V2: &[u8] = b"passwowld:v2:recovery-wrap";
const RECOVERY_VERIFIER_DOMAIN_V2: &[u8] = b"passwowld:v2:recovery-verifier";

/// Canonical `WrapAad.purpose` for an Account Key wrapped under a Recovery Key.
pub const RECOVERY_ACCOUNT_KEY_PURPOSE: &str = "recovery_account_key";
/// Canonical `WrapAad.purpose` for an encrypted local session snapshot.
pub const SESSION_SNAPSHOT_PURPOSE: &str = "session_snapshot";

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

/// Output of root key derivation (v1 2SKD or v2 password-only KDF).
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

/// Derives `MasterKey` and `OpaquePasswordKey` using v1 2SKD:
/// Argon2id(NFKC(password), HKDF(account_salt, email)) combined with 128-bit `SecretKey`.
/// Preserved for backward compatibility with existing v1 accounts and frozen golden vectors.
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

/// Derives `MasterKey` and `OpaquePasswordKey` using v2 password-only KDF:
/// Argon2id(NFKC(password), HKDF(v2_domain, account_salt, email)) -> HKDF-SHA256.
///
/// Users log in on any device with Email + Master Password only (no Secret Key
/// required during daily authentication), while a 128-bit `PW1-...` Recovery Key
/// can optionally wrap the `AccountKey` for zero-knowledge password recovery.
pub fn derive_root_secrets_v2(
    email: &str,
    master_password: &str,
    account_salt: &[u8; 16],
    params: Argon2Params,
) -> Result<DerivedRootSecrets> {
    let email_norm = normalize_email(email);
    let mut password_norm: String = master_password.nfkc().collect();

    let salt_hkdf = Hkdf::<Sha256>::new(Some(ARGON_SALT_DOMAIN_V2), account_salt);
    let mut argon_salt = [0u8; 32];
    salt_hkdf
        .expand(email_norm.as_bytes(), &mut argon_salt)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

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

    let root_hkdf = Hkdf::<Sha256>::new(Some(account_salt), &stretched);
    stretched.zeroize();

    let mut mk_bytes = [0u8; KEY_LEN];
    root_hkdf
        .expand(MASTER_KEY_INFO_V2, &mut mk_bytes)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let mut opaque_bytes = [0u8; KEY_LEN];
    root_hkdf
        .expand(OPAQUE_AUTH_INFO_V2, &mut opaque_bytes)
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

/// Derives the 32-byte key used to wrap/unwrap `AccountKey` under a 128-bit
/// `PW1-...` Recovery Key (`SPEC/CRYPTO_SPEC.md` §4.2).
pub fn derive_recovery_wrapping_key(
    recovery_key: &SecretKey,
    account_id: Uuid,
    account_salt: &[u8; 16],
) -> Result<MasterKey> {
    let mut ikm = [0u8; SECRET_KEY_BYTES + 16];
    ikm[..SECRET_KEY_BYTES].copy_from_slice(recovery_key.as_bytes());
    ikm[SECRET_KEY_BYTES..].copy_from_slice(account_salt);

    let hkdf = Hkdf::<Sha256>::new(Some(RECOVERY_WRAP_DOMAIN_V2), &ikm);
    ikm.zeroize();

    let mut key_bytes = [0u8; KEY_LEN];
    hkdf.expand(account_id.as_bytes(), &mut key_bytes)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let wrapping_key = MasterKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    Ok(wrapping_key)
}

/// Computes a domain-separated 32-byte verifier stored server-side so
/// `/v1/auth/recover/start` proves possession of the Recovery Key without
/// exposing the Recovery Key or the recovery wrapping key.
#[must_use]
pub fn compute_recovery_key_verifier(
    recovery_key: &SecretKey,
    account_salt: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_VERIFIER_DOMAIN_V2);
    hasher.update(recovery_key.as_bytes());
    hasher.update(account_salt);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::aad::WrapAad;
    use crate::aead::{unwrap_key, wrap_key};
    use crate::keys::AccountKey;

    #[test]
    fn v2_kdf_is_deterministic_and_distinct_from_v1() {
        let salt = [0x42u8; 16];
        let params = Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        };
        let sk = SecretKey::generate();

        let v1 = derive_root_secrets("User@Example.COM", "correct horse", &sk, &salt, params)
            .expect("v1 kdf");
        let v2_a = derive_root_secrets_v2("  user@example.com ", "correct horse", &salt, params)
            .expect("v2 kdf a");
        let v2_b = derive_root_secrets_v2("USER@EXAMPLE.COM", "correct horse", &salt, params)
            .expect("v2 kdf b");

        assert_eq!(v2_a.master_key.as_bytes(), v2_b.master_key.as_bytes());
        assert_eq!(
            v2_a.opaque_password_key.as_bytes(),
            v2_b.opaque_password_key.as_bytes()
        );
        assert_ne!(v1.master_key.as_bytes(), v2_a.master_key.as_bytes());
        assert_ne!(
            v1.opaque_password_key.as_bytes(),
            v2_a.opaque_password_key.as_bytes()
        );
    }

    #[test]
    fn recovery_key_wraps_and_unwraps_account_key_and_verifies() {
        let account_id = Uuid::now_v7();
        let salt = [0x19u8; 16];
        let rk = SecretKey::generate();
        let wrong_rk = SecretKey::generate();
        let account_key = AccountKey::generate();

        let wrap_k = derive_recovery_wrapping_key(&rk, account_id, &salt).expect("wrap key");
        let aad = WrapAad {
            purpose: RECOVERY_ACCOUNT_KEY_PURPOSE,
            entity_id: account_id,
            key_version: 1,
        };
        let wrapped =
            wrap_key(wrap_k.as_symmetric(), account_key.as_symmetric(), &aad).expect("wrap");

        let unwrapped = unwrap_key(wrap_k.as_symmetric(), &wrapped, &aad).expect("unwrap");
        assert_eq!(unwrapped.as_bytes(), account_key.as_bytes());

        let wrong_k =
            derive_recovery_wrapping_key(&wrong_rk, account_id, &salt).expect("wrong wrap key");
        assert!(unwrap_key(wrong_k.as_symmetric(), &wrapped, &aad).is_err());

        let v1 = compute_recovery_key_verifier(&rk, &salt);
        let v2 = compute_recovery_key_verifier(&rk, &salt);
        let v_wrong = compute_recovery_key_verifier(&wrong_rk, &salt);
        assert_eq!(v1, v2);
        assert_ne!(v1, v_wrong);
    }
}
