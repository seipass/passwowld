use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use passwowld_core_crypto::{SymmetricKey, decrypt, encrypt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::import_export::{ExportBundle, ImportResult};
use crate::model::{Item, VaultMetadata};

pub const PWLD_MAGIC: &str = "PWLD";
pub const PWLD_FORMAT_VERSION: u32 = 1;
pub const PWLD_CIPHER: &str = "xchacha20-poly1305";
pub const PWLD_KDF_ALGORITHM: &str = "argon2id";
pub const PWLD_SALT_LEN: usize = 16;
pub const PWLD_AAD: &[u8] = b"passwowld:backup:v1";

pub const MAX_PWLD_MEMORY_KIB: u32 = 512 * 1024;
pub const MAX_PWLD_ITERATIONS: u32 = 20;
pub const MAX_PWLD_PARALLELISM: u32 = 16;

/// Argon2id parameters used when creating a `.pwld` encrypted backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwldBackupParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for PwldBackupParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

impl PwldBackupParams {
    /// Lower-cost parameters intended for unit tests.
    #[cfg(test)]
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 4_096,
            iterations: 2,
            parallelism: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PwldKdfMetadata {
    algorithm: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PwldEnvelope {
    magic: String,
    format_version: u32,
    kdf: PwldKdfMetadata,
    cipher: String,
    ciphertext_b64: String,
}

fn validate_kdf_params(params: PwldBackupParams) -> Result<(), VaultError> {
    if !(1..=MAX_PWLD_MEMORY_KIB).contains(&params.memory_kib) {
        return Err(VaultError::InvalidBackupFormat(format!(
            "Argon2id memory_kib {} out of allowed range (1..={MAX_PWLD_MEMORY_KIB})",
            params.memory_kib
        )));
    }
    if !(1..=MAX_PWLD_ITERATIONS).contains(&params.iterations) {
        return Err(VaultError::InvalidBackupFormat(format!(
            "Argon2id iterations {} out of allowed range (1..={MAX_PWLD_ITERATIONS})",
            params.iterations
        )));
    }
    if !(1..=MAX_PWLD_PARALLELISM).contains(&params.parallelism) {
        return Err(VaultError::InvalidBackupFormat(format!(
            "Argon2id parallelism {} out of allowed range (1..={MAX_PWLD_PARALLELISM})",
            params.parallelism
        )));
    }
    Ok(())
}

fn derive_backup_key(
    password: &str,
    salt: &[u8; PWLD_SALT_LEN],
    params: PwldBackupParams,
) -> Result<SymmetricKey, VaultError> {
    validate_kdf_params(params)?;
    let mut password_norm: String = password.nfkc().collect();
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| VaultError::InvalidBackupFormat(format!("invalid Argon2id params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key_bytes = [0u8; 32];
    let res = argon2.hash_password_into(password_norm.as_bytes(), salt, &mut key_bytes);
    password_norm.zeroize();
    res.map_err(|e| VaultError::InvalidBackupFormat(format!("Argon2id derivation failed: {e}")))?;

    let key = SymmetricKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    Ok(key)
}

/// Exports vaults and items to an unencrypted Passwowld `.json` bundle with full fidelity.
pub fn export_passwowld_json(
    vaults: &[VaultMetadata],
    items: &[Item],
) -> Result<Vec<u8>, VaultError> {
    let bundle = ExportBundle {
        format_version: PWLD_FORMAT_VERSION,
        exported_at: OffsetDateTime::now_utc(),
        vaults: vaults.to_vec(),
        items: items.to_vec(),
    };
    Ok(serde_json::to_vec_pretty(&bundle)?)
}

/// Imports an unencrypted Passwowld `.json` bundle with full fidelity.
pub fn import_passwowld_json(data: &[u8]) -> Result<ImportResult, VaultError> {
    let trimmed = strip_utf8_bom(data);
    let bundle: ExportBundle = serde_json::from_slice(trimmed)?;
    if bundle.format_version != PWLD_FORMAT_VERSION {
        return Err(VaultError::UnsupportedBackupVersion(bundle.format_version));
    }
    Ok(ImportResult {
        vaults: bundle.vaults,
        items: bundle.items,
        warnings: vec![],
        skipped: 0,
    })
}

/// Exports vaults and items to an encrypted Passwowld `.pwld` backup envelope.
pub fn export_pwld(
    vaults: &[VaultMetadata],
    items: &[Item],
    password: &str,
    params: PwldBackupParams,
) -> Result<Vec<u8>, VaultError> {
    if password.is_empty() {
        return Err(VaultError::InvalidBackupFormat(
            "backup password must not be empty".to_owned(),
        ));
    }

    let mut salt = [0u8; PWLD_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let key = derive_backup_key(password, &salt, params)?;

    let mut plaintext = Zeroizing::new(export_passwowld_json(vaults, items)?);
    let ciphertext = encrypt(&key, &plaintext, PWLD_AAD)?;
    plaintext.zeroize();

    let envelope = PwldEnvelope {
        magic: PWLD_MAGIC.to_owned(),
        format_version: PWLD_FORMAT_VERSION,
        kdf: PwldKdfMetadata {
            algorithm: PWLD_KDF_ALGORITHM.to_owned(),
            memory_kib: params.memory_kib,
            iterations: params.iterations,
            parallelism: params.parallelism,
            salt_b64: BASE64.encode(salt),
        },
        cipher: PWLD_CIPHER.to_owned(),
        ciphertext_b64: BASE64.encode(&ciphertext),
    };

    Ok(serde_json::to_vec_pretty(&envelope)?)
}

/// Decrypts and imports a Passwowld `.pwld` encrypted backup envelope.
pub fn import_pwld(data: &[u8], password: &str) -> Result<ImportResult, VaultError> {
    let trimmed = strip_utf8_bom(data);
    let envelope: PwldEnvelope = serde_json::from_slice(trimmed).map_err(|e| {
        VaultError::InvalidBackupFormat(format!("invalid .pwld envelope JSON: {e}"))
    })?;

    if envelope.magic != PWLD_MAGIC {
        return Err(VaultError::InvalidBackupFormat(format!(
            "invalid magic header '{}' (expected '{PWLD_MAGIC}')",
            envelope.magic
        )));
    }
    if envelope.format_version != PWLD_FORMAT_VERSION {
        return Err(VaultError::UnsupportedBackupVersion(
            envelope.format_version,
        ));
    }
    if envelope.cipher != PWLD_CIPHER {
        return Err(VaultError::InvalidBackupFormat(format!(
            "unsupported cipher '{}'",
            envelope.cipher
        )));
    }
    if envelope.kdf.algorithm != PWLD_KDF_ALGORITHM {
        return Err(VaultError::InvalidBackupFormat(format!(
            "unsupported KDF algorithm '{}'",
            envelope.kdf.algorithm
        )));
    }

    let salt_vec = BASE64
        .decode(&envelope.kdf.salt_b64)
        .map_err(|e| VaultError::InvalidBackupFormat(format!("invalid salt base64: {e}")))?;
    let salt: [u8; PWLD_SALT_LEN] = salt_vec.try_into().map_err(|_| {
        VaultError::InvalidBackupFormat(format!("salt must be exactly {PWLD_SALT_LEN} bytes"))
    })?;

    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| VaultError::InvalidBackupFormat(format!("invalid ciphertext base64: {e}")))?;

    let params = PwldBackupParams {
        memory_kib: envelope.kdf.memory_kib,
        iterations: envelope.kdf.iterations,
        parallelism: envelope.kdf.parallelism,
    };
    let key = derive_backup_key(password, &salt, params)?;
    let mut plaintext = Zeroizing::new(
        decrypt(&key, &ciphertext, PWLD_AAD).map_err(|_| VaultError::WrongPassword)?,
    );
    let result = import_passwowld_json(&plaintext)?;
    plaintext.zeroize();
    Ok(result)
}

pub(crate) fn strip_utf8_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::model::{
        CustomField, CustomFieldKind, ItemKind, LoginData, PasskeyAlgorithm, PasskeyCredential,
        PasswordHistoryEntry, SCHEMA_VERSION_V1, TotpAlgorithm, TotpConfig, UrlEntry, UrlMatchMode,
    };

    fn sample_data() -> (Vec<VaultMetadata>, Vec<Item>) {
        let now = OffsetDateTime::UNIX_EPOCH;
        let vault_id = Uuid::now_v7();
        let vault = VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: vault_id,
            name: "Personal".to_owned(),
            icon: Some("shield".to_owned()),
            color: Some("#3B82F6".to_owned()),
            created_at: now,
            updated_at: now,
        };
        let item = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id,
            title: "GitHub".to_owned(),
            favorite: true,
            tags: vec!["dev".to_owned()],
            notes: Some("Main account".to_owned()),
            custom_fields: vec![CustomField {
                id: Uuid::now_v7(),
                label: "Recovery".to_owned(),
                value: "ABCD-EFGH".to_owned(),
                kind: CustomFieldKind::Hidden,
            }],
            kind: ItemKind::Login(LoginData {
                username: Some("octocat".to_owned()),
                email: Some("octo@example.com".to_owned()),
                password: Some("S3cur3!Pass".to_owned()),
                urls: vec![UrlEntry {
                    uri: "https://github.com/login".to_owned(),
                    match_mode: UrlMatchMode::BaseDomain,
                }],
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_owned(),
                    algorithm: TotpAlgorithm::Sha1,
                    digits: 6,
                    period: 30,
                }),
                passkeys: vec![PasskeyCredential {
                    credential_id: "cred123".to_owned(),
                    rp_id: "github.com".to_owned(),
                    rp_name: Some("GitHub".to_owned()),
                    user_handle: "uh123".to_owned(),
                    user_name: Some("octocat".to_owned()),
                    algorithm: PasskeyAlgorithm::ES256,
                    private_key_pkcs8: "pk8data".to_owned(),
                    sign_count: 4,
                    created_at: now,
                }],
            }),
            password_history: vec![PasswordHistoryEntry {
                password: "OldPassword1!".to_owned(),
                changed_at: now,
            }],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        (vec![vault], vec![item])
    }

    #[test]
    fn json_roundtrip_preserves_full_fidelity() {
        let (vaults, items) = sample_data();
        let bytes = export_passwowld_json(&vaults, &items).unwrap();
        let imported = import_passwowld_json(&bytes).unwrap();
        assert_eq!(imported.vaults, vaults);
        assert_eq!(imported.items, items);
        assert!(imported.warnings.is_empty());
        assert_eq!(imported.skipped, 0);
    }

    #[test]
    fn pwld_roundtrip_wrong_password_and_tamper_detection() {
        let (vaults, items) = sample_data();
        let params = PwldBackupParams::fast_for_tests();
        let bytes = export_pwld(&vaults, &items, "CorrectHorseBatteryStaple!", params).unwrap();

        let imported = import_pwld(&bytes, "CorrectHorseBatteryStaple!").unwrap();
        assert_eq!(imported.vaults, vaults);
        assert_eq!(imported.items, items);

        let err = import_pwld(&bytes, "WrongPassword!").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword));

        // Tamper with ciphertext byte.
        let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let ct_b64 = envelope["ciphertext_b64"].as_str().unwrap().to_owned();
        let mut ct = BASE64.decode(ct_b64).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        envelope["ciphertext_b64"] = serde_json::Value::String(BASE64.encode(ct));
        let tampered = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            import_pwld(&tampered, "CorrectHorseBatteryStaple!").unwrap_err(),
            VaultError::WrongPassword
        ));

        // Reject empty password on export.
        assert!(export_pwld(&vaults, &items, "", params).is_err());
    }

    #[test]
    fn pwld_rejects_excessive_or_zero_kdf_params() {
        let (vaults, items) = sample_data();
        let bytes =
            export_pwld(&vaults, &items, "pass", PwldBackupParams::fast_for_tests()).unwrap();

        let bad_cases: &[(&str, u32)] = &[
            ("memory_kib", 0),
            ("memory_kib", MAX_PWLD_MEMORY_KIB + 1),
            ("iterations", 0),
            ("iterations", MAX_PWLD_ITERATIONS + 1),
            ("parallelism", 0),
            ("parallelism", MAX_PWLD_PARALLELISM + 1),
        ];

        for &(field, value) in bad_cases {
            let mut env: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            env["kdf"][field] = serde_json::Value::Number(value.into());
            let crafted = serde_json::to_vec(&env).unwrap();
            let err = import_pwld(&crafted, "pass").unwrap_err();
            assert!(
                matches!(err, VaultError::InvalidBackupFormat(_)),
                "expected InvalidBackupFormat for {field}={value}, got {err:?}"
            );
        }
    }
}
