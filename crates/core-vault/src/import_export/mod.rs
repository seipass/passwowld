pub mod bitwarden;
pub mod csv;
pub mod onepassword;
pub mod pwld;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::VaultError;
use crate::model::{ImportFormat, Item, VaultMetadata};

pub use bitwarden::import_bitwarden_json;
pub use csv::{export_browser_csv, import_browser_csv};
pub use onepassword::import_onepassword_1pux;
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
        ImportFormat::ProtonPassJson => Err(VaultError::ImportError(
            "Proton Pass import is scheduled for Phase 2".to_owned(),
        )),
        ImportFormat::KeePassKdbx => Err(VaultError::ImportError(
            "KeePass KDBX import is scheduled for Phase 3".to_owned(),
        )),
    }
}
