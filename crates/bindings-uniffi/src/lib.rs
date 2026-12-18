//! UniFFI bindings for Android (Kotlin + Jetpack Compose).

use passwowld_core_crypto::SecretKey;
use passwowld_core_sync::PROTOCOL_VERSION_V1;
use passwowld_core_vault::SCHEMA_VERSION_V1;

uniffi::setup_scaffolding!();

/// Returns the supported vault payload schema version.
#[uniffi::export]
#[must_use]
pub fn vault_schema_version() -> u32 {
    SCHEMA_VERSION_V1
}

/// Returns the supported sync protocol version.
#[uniffi::export]
#[must_use]
pub fn sync_protocol_version() -> u32 {
    PROTOCOL_VERSION_V1
}

/// Generates a new 1Password-style formatted 128-bit Secret Key (`PW1-...`).
#[uniffi::export]
#[must_use]
pub fn generate_secret_key() -> String {
    SecretKey::generate().to_formatted_string()
}

/// Validates a formatted Secret Key string.
#[uniffi::export]
#[must_use]
pub fn validate_secret_key(input: String) -> bool {
    SecretKey::parse(&input).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniffi_bindings_smoke() {
        assert_eq!(vault_schema_version(), 1);
        assert_eq!(sync_protocol_version(), 1);
        let sk = generate_secret_key();
        assert!(validate_secret_key(sk));
        assert!(!validate_secret_key("PW1-INVALID".to_owned()));
    }
}
