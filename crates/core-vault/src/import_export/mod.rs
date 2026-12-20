pub mod bitwarden;
pub mod csv;
pub mod keepass;
pub mod onepassword;
pub mod protonpass;
pub mod pwld;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::VaultError;
use crate::model::{ImportFormat, Item, VaultMetadata};

pub use bitwarden::import_bitwarden_json;
pub use csv::{export_browser_csv, import_browser_csv};
pub use keepass::{KdbxExportParams, export_kdbx, export_kdbx_with_params, import_kdbx};
pub use onepassword::import_onepassword_1pux;
pub use protonpass::import_proton_pass;
pub use pwld::{
    PWLD_AAD, PWLD_FORMAT_VERSION, PWLD_MAGIC, PwldBackupParams, export_passwowld_json,
    export_pwld, import_passwowld_json, import_pwld,
};

/// Result of importing vaults and items from any supported format.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportResult {
    pub vaults: Vec<VaultMetadata>,
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
    pub skipped: usize,
}

/// Plaintext JSON bundle used by both `.json` exports and the decrypted payload inside `.pwld`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBundle {
    pub format_version: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    pub vaults: Vec<VaultMetadata>,
    pub items: Vec<Item>,
}

/// Unified import dispatcher across Phase 1B supported formats.
pub fn import_bytes(
    format: ImportFormat,
    data: &[u8],
    password: Option<&str>,
) -> Result<ImportResult, VaultError> {
    match format {
        ImportFormat::PasswowldEncrypted => {
            let pw = password.ok_or_else(|| {
                VaultError::InvalidBackupFormat(
                    "password is required to decrypt a .pwld backup".to_owned(),
                )
            })?;
            import_pwld(data, pw)
        }
        ImportFormat::PasswowldJson => import_passwowld_json(data),
        ImportFormat::BrowserCsv => import_browser_csv(data),
        ImportFormat::OnePassword1pux => import_onepassword_1pux(data),
        ImportFormat::BitwardenJson => import_bitwarden_json(data),
        ImportFormat::ProtonPassJson => import_proton_pass(data),
        ImportFormat::KeePassKdbx => {
            let pw = password.ok_or_else(|| {
                VaultError::InvalidBackupFormat(
                    "password is required to decrypt a KeePass .kdbx database".to_owned(),
                )
            })?;
            import_kdbx(data, pw)
        }
    }
}
