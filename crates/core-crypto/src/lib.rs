//! Passwowld zero-knowledge cryptographic core.
//!
//! Strictly implements `SPEC/CRYPTO_SPEC.md` (v1):
//! - 1Password-style 2-Secret Key Derivation (Master Password + 128-bit Secret Key)
//! - Argon2id + HKDF-SHA256
//! - XChaCha20-Poly1305 AEAD with canonical length-prefixed AAD
//! - Automatic zeroization of secret material on drop

pub mod aad;
pub mod aead;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod secret_key;

pub use aad::{ItemAad, WrapAad};
pub use aead::{ENVELOPE_VERSION_V1, decrypt, encrypt, unwrap_key, wrap_key};
pub use error::{CryptoError, Result};
pub use kdf::{Argon2Params, DerivedRootSecrets, derive_root_secrets};
pub use keys::{AccountKey, ItemKey, MasterKey, OpaquePasswordKey, SymmetricKey, VaultKey};
pub use secret_key::SecretKey;

#[cfg(test)]
mod golden_tests;
