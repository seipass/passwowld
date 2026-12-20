use thiserror::Error;

pub type Result<T> = std::result::Result<T, CryptoError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid secret key format")]
    InvalidSecretKeyFormat,

    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid ciphertext envelope")]
    InvalidEnvelope,

    #[error("unsupported envelope version: {0}")]
    UnsupportedEnvelopeVersion(u8),

    #[error("aead encryption failed")]
    EncryptionFailed,

    #[error("aead decryption or authentication failed")]
    DecryptionFailed,

    #[error("key derivation failed: {0}")]
    KdfFailed(String),

    #[error("aad field too long")]
    AadFieldTooLong,

    #[error("opaque protocol failed")]
    OpaqueProtocolFailed,

    #[error("invalid emergency kit input: {0}")]
    InvalidEmergencyKitInput(String),

    #[error("invalid public key")]
    InvalidPublicKey,

    #[error("signature verification failed")]
    InvalidSignature,
}
