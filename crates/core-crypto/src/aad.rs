use uuid::Uuid;

use crate::error::{CryptoError, Result};

const ITEM_AAD_DOMAIN: &[u8] = b"passwowld:aad:v1:item";
const VAULT_AAD_DOMAIN: &[u8] = b"passwowld:aad:v1:vault";
const WRAP_AAD_DOMAIN: &[u8] = b"passwowld:aad:v1:wrap";

/// Canonical AAD bound to an encrypted Vault item payload.
/// Format: `b"passwowld:aad:v1:item" || vault_id (16B) || item_id (16B) || key_version (u32 BE) || revision (u64 BE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemAad {
    pub vault_id: Uuid,
    pub item_id: Uuid,
    pub key_version: u32,
    pub revision: u64,
}

impl ItemAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(ITEM_AAD_DOMAIN.len() + 16 + 16 + 4 + 8);
        buf.extend_from_slice(ITEM_AAD_DOMAIN);
        buf.extend_from_slice(self.vault_id.as_bytes());
        buf.extend_from_slice(self.item_id.as_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        buf.extend_from_slice(&self.revision.to_be_bytes());
        buf
    }
}

/// Canonical AAD bound to an encrypted Vault metadata payload.
/// Format: `b"passwowld:aad:v1:vault" || vault_id (16B) || key_version (u32 BE) || revision (u64 BE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultAad {
    pub vault_id: Uuid,
    pub key_version: u32,
    pub revision: u64,
}

impl VaultAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(VAULT_AAD_DOMAIN.len() + 16 + 4 + 8);
        buf.extend_from_slice(VAULT_AAD_DOMAIN);
        buf.extend_from_slice(self.vault_id.as_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        buf.extend_from_slice(&self.revision.to_be_bytes());
        buf
    }
}

/// Canonical AAD bound to a wrapped cryptographic key.
/// Format: `b"passwowld:aad:v1:wrap" || purpose_len (u16 BE) || purpose_utf8 || entity_id (16B) || key_version (u32 BE)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapAad<'a> {
    pub purpose: &'a str,
    pub entity_id: Uuid,
    pub key_version: u32,
}

impl WrapAad<'_> {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let purpose_bytes = self.purpose.as_bytes();
        let purpose_len =
            u16::try_from(purpose_bytes.len()).map_err(|_| CryptoError::AadFieldTooLong)?;

        let mut buf = Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 2 + purpose_bytes.len() + 16 + 4);
        buf.extend_from_slice(WRAP_AAD_DOMAIN);
        buf.extend_from_slice(&purpose_len.to_be_bytes());
        buf.extend_from_slice(purpose_bytes);
        buf.extend_from_slice(self.entity_id.as_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        Ok(buf)
    }
}
