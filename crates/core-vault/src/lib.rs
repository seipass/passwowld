//! Passwowld Vault & Item domain models, encrypted codec, TOTP, password generator,
//! PSL URL matcher, fuzzy search, Passkey metadata, and import/export engines.
//!
//! Strictly implements `SPEC/DATA_SCHEMA.md` (v1).
//! Note: Email Alias items are intentionally out of scope.

pub mod crypto_bridge;
pub mod error;
pub mod generator;
pub mod import_export;
pub mod model;
pub mod passkey;
pub mod search;
pub mod totp;
pub mod url_match;
pub mod watchtower;
mod wordlist;

pub use crypto_bridge::{
    VaultCodecError, decrypt_item, decrypt_vault_metadata, encrypt_item, encrypt_vault_metadata,
};
pub use error::VaultError;
pub use generator::{
    DEFAULT_SYMBOLS, EntropyReport, GeneratedSecret, PassphraseOptions, PasswordOptions,
    StrengthTier, estimate_entropy, generate_passphrase, generate_password,
};
pub use import_export::{
    ExportBundle, ImportResult, KdbxExportParams, PWLD_AAD, PWLD_FORMAT_VERSION, PWLD_MAGIC,
    PwldBackupParams, export_browser_csv, export_kdbx, export_kdbx_with_params,
    export_passwowld_json, export_pwld, import_bitwarden_json, import_browser_csv, import_bytes,
    import_kdbx, import_onepassword_1pux, import_passwowld_json, import_proton_pass, import_pwld,
};
pub use model::{
    ApiCredentialData, AttachmentRef, CardData, CustomField, CustomFieldKind, IdentityData,
    ImportFormat, Item, ItemKind, LoginData, PasskeyAlgorithm, PasskeyCredential,
    PasswordHistoryEntry, SCHEMA_VERSION_V1, SecureNoteData, SshKeyData, TotpAlgorithm, TotpConfig,
    UrlEntry, UrlMatchMode, VaultMetadata,
};
pub use passkey::{
    COSE_ALG_EDDSA, COSE_ALG_ES256, CosePublicKey, PASSWOWLD_AAGUID, PasskeyAssertionRequest,
    PasskeyAssertionResult, PasskeyCreateRequest, PasskeyCreateResult, cose_algorithm_id,
    create_passkey, decode_cose_public_key, extract_cose_key_from_attestation,
    is_origin_valid_for_rp_id, sign_assertion, verify_assertion,
};
pub use search::{MatchedField, SearchHit, SearchOptions, search_items};
pub use totp::{
    ParsedOtpAuth, TotpCode, decode_totp_secret, format_otpauth_uri, generate_totp,
    parse_otpauth_uri, parse_totp_input, verify_totp,
};
pub use url_match::{extract_base_domain, match_items_for_uri, match_url};
pub use watchtower::{
    BreachedItemFinding, CARD_EXPIRING_SOON_DAYS, CardExpiryFinding, HIBP_RANGE_API_PREFIX,
    ItemRef, ReusedPasswordGroup, WEAK_ENTROPY_THRESHOLD_BITS, WEAK_PASSWORD_MIN_LENGTH,
    WatchtowerReport, WatchtowerSummary, WeakPasswordFinding, analyze_vault_health,
    hibp_sha1_prefix_suffix, parse_hibp_range_response,
};
