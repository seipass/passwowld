//! Passwowld Vault & Item domain models, encrypted codec, TOTP, Passkey metadata, and import/export foundations.
//!
//! Strictly implements `SPEC/DATA_SCHEMA.md` (v1).
//! Note: Email Alias items are intentionally out of scope.

pub mod crypto_bridge;
pub mod model;

pub use crypto_bridge::{VaultCodecError, decrypt_item, encrypt_item};
pub use model::{
    ApiCredentialData, CardData, CustomField, CustomFieldKind, IdentityData, ImportFormat, Item,
    ItemKind, LoginData, PasskeyCredential, PasswordHistoryEntry, SCHEMA_VERSION_V1,
    SecureNoteData, SshKeyData, TotpAlgorithm, TotpConfig, UrlEntry, UrlMatchMode, VaultMetadata,
};
