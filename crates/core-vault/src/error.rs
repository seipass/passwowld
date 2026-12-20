use passwowld_core_crypto::CryptoError;
use thiserror::Error;

use crate::crypto_bridge::VaultCodecError;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid TOTP secret: {0}")]
    InvalidTotpSecret(String),

    #[error("invalid TOTP configuration: {0}")]
    InvalidTotpConfig(String),

    #[error("invalid otpauth URI: {0}")]
    InvalidOtpAuthUri(String),

    #[error("invalid generator options: {0}")]
    InvalidGeneratorOptions(String),

    #[error("invalid URL match pattern: {0}")]
    InvalidUrlPattern(String),

    #[error("invalid backup format: {0}")]
    InvalidBackupFormat(String),

    #[error("unsupported backup version: {0}")]
    UnsupportedBackupVersion(u32),

    #[error("failed to decrypt backup: wrong password or corrupted data")]
    WrongPassword,

    #[error("import error: {0}")]
    ImportError(String),

    #[error("CSV error: {0}")]
    Csv(String),

    #[error("ZIP error: {0}")]
    Zip(String),

    #[error("passkey error: {0}")]
    Passkey(String),

    #[error("passkey RP ID mismatch: expected '{expected}', got '{actual}'")]
    PasskeyRpIdMismatch { expected: String, actual: String },

    #[error("passkey verification failed: {0}")]
    PasskeyVerificationFailed(String),

    #[error("XML error: {0}")]
    Xml(String),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("codec error: {0}")]
    Codec(#[from] VaultCodecError),
}
