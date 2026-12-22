//! Passwowld zero-knowledge cryptographic core.
//!
//! Strictly implements `SPEC/CRYPTO_SPEC.md` (v1):
//! - 1Password-style 2-Secret Key Derivation (Master Password + 128-bit Secret Key)
//! - Argon2id + HKDF-SHA256
//! - XChaCha20-Poly1305 AEAD with canonical AAD
//! - OPAQUE zero-knowledge authentication (`opaque-ke`, Ristretto255)
//! - X25519 + Ed25519 identity keypairs for vault sharing and signatures
//! - Emergency Kit payloads (never containing the Master Password)
//! - Automatic zeroization of secret material on drop

pub mod aad;
pub mod aead;
pub mod emergency_kit;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod keys;
pub mod opaque;
pub mod secret_key;
pub mod sharing;

pub use aad::{ItemAad, VaultAad, WrapAad};
pub use aead::{
    AttachmentAad, ENVELOPE_VERSION_V1, decrypt, decrypt_attachment, encrypt, encrypt_attachment,
    sha256_digest, unwrap_key, wrap_key,
};
pub use emergency_kit::{EmergencyKitPayload, build_emergency_kit};
pub use error::{CryptoError, Result};
pub use identity::{
    IdentityKeypair, unwrap_identity_keypair, verify_ed25519, wrap_identity_keypair,
};
pub use kdf::{
    Argon2Params, DerivedRootSecrets, RECOVERY_ACCOUNT_KEY_PURPOSE, SESSION_SNAPSHOT_PURPOSE,
    compute_recovery_key_verifier, derive_recovery_wrapping_key, derive_root_secrets,
    derive_root_secrets_v2, normalize_email,
};
pub use keys::{AccountKey, ItemKey, MasterKey, OpaquePasswordKey, SymmetricKey, VaultKey};
pub use opaque::{
    ClientLoginState, ClientRegistrationState, OpaqueServerSetup, OpaqueSessionKey,
    ServerLoginState, client_login_start, client_register_start, server_login_start,
    server_register_finish, server_register_start,
};
pub use secret_key::SecretKey;
pub use sharing::{
    SHARE_ENVELOPE_VERSION_V1, SHARED_VAULT_KEY_PURPOSE, open_shared_vault_key,
    seal_vault_key_for_recipient,
};

#[cfg(test)]
mod golden_tests;
