//! WebAssembly bindings for Web Vault and Browser Extension (Background/Offscreen only).

use passwowld_core_crypto::SecretKey;
use passwowld_core_sync::PROTOCOL_VERSION_V1;
use passwowld_core_vault::SCHEMA_VERSION_V1;
use wasm_bindgen::prelude::*;

/// Returns the supported vault payload schema version.
#[wasm_bindgen]
#[must_use]
pub fn vault_schema_version() -> u32 {
    SCHEMA_VERSION_V1
}

/// Returns the supported sync protocol version.
#[wasm_bindgen]
#[must_use]
pub fn sync_protocol_version() -> u32 {
    PROTOCOL_VERSION_V1
}

/// Generates a new 1Password-style formatted 128-bit Secret Key (`PW1-...`).
#[wasm_bindgen]
#[must_use]
pub fn generate_secret_key() -> String {
    SecretKey::generate().to_formatted_string()
}

/// Validates a formatted Secret Key string and returns `true` if checksum and format are valid.
#[wasm_bindgen]
#[must_use]
pub fn validate_secret_key(input: &str) -> bool {
    SecretKey::parse(input).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_bindings_smoke() {
        assert_eq!(vault_schema_version(), 1);
        assert_eq!(sync_protocol_version(), 1);
        let sk = generate_secret_key();
        assert!(validate_secret_key(&sk));
        assert!(!validate_secret_key("PW1-INVALID"));
    }
}
