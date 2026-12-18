use passwowld_core_crypto::{CryptoError, ItemAad, ItemKey, VaultAad, VaultKey, decrypt, encrypt};
use thiserror::Error;
use zeroize::Zeroize;

use crate::model::{Item, VaultMetadata};

#[derive(Debug, Error)]
pub enum VaultCodecError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Serializes and encrypts [`VaultMetadata`] using its [`VaultKey`] and canonical [`VaultAad`].
pub fn encrypt_vault_metadata(
    vault: &VaultMetadata,
    vault_key: &VaultKey,
    key_version: u32,
    revision: u64,
) -> Result<Vec<u8>, VaultCodecError> {
    let mut plaintext = serde_json::to_vec(vault)?;
    let aad = VaultAad {
        vault_id: vault.id,
        key_version,
        revision,
    };
    let result = encrypt(vault_key.as_symmetric(), &plaintext, &aad.to_bytes());
    plaintext.zeroize();
    Ok(result?)
}

/// Decrypts and deserializes [`VaultMetadata`] verifying its canonical [`VaultAad`].
pub fn decrypt_vault_metadata(
    envelope: &[u8],
    vault_key: &VaultKey,
    aad: VaultAad,
) -> Result<VaultMetadata, VaultCodecError> {
    let mut plaintext = decrypt(vault_key.as_symmetric(), envelope, &aad.to_bytes())?;
    let parsed = serde_json::from_slice::<VaultMetadata>(&plaintext);
    plaintext.zeroize();
    Ok(parsed?)
}

/// Serializes and encrypts an [`Item`] using its [`ItemKey`] and canonical [`ItemAad`].
pub fn encrypt_item(
    item: &Item,
    item_key: &ItemKey,
    key_version: u32,
    revision: u64,
) -> Result<Vec<u8>, VaultCodecError> {
    let mut plaintext = serde_json::to_vec(item)?;
    let aad = ItemAad {
        vault_id: item.vault_id,
        item_id: item.id,
        key_version,
        revision,
    };
    let result = encrypt(item_key.as_symmetric(), &plaintext, &aad.to_bytes());
    plaintext.zeroize();
    Ok(result?)
}

/// Decrypts and deserializes an [`Item`] verifying its canonical [`ItemAad`].
pub fn decrypt_item(
    envelope: &[u8],
    item_key: &ItemKey,
    aad: ItemAad,
) -> Result<Item, VaultCodecError> {
    let mut plaintext = decrypt(item_key.as_symmetric(), envelope, &aad.to_bytes())?;
    let parsed = serde_json::from_slice::<Item>(&plaintext);
    plaintext.zeroize();
    Ok(parsed?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use passwowld_core_crypto::{ItemAad, ItemKey, VaultAad, VaultKey};
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::model::{ItemKind, LoginData, SCHEMA_VERSION_V1};

    #[test]
    fn vault_metadata_encrypt_decrypt_roundtrip_and_aad_binding() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let meta = VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            name: "Personal".to_owned(),
            icon: Some("shield".to_owned()),
            color: Some("#3B82F6".to_owned()),
            created_at: now,
            updated_at: now,
        };
        let key = VaultKey::generate();
        let envelope = encrypt_vault_metadata(&meta, &key, 1, 1).unwrap();
        let aad = VaultAad {
            vault_id: meta.id,
            key_version: 1,
            revision: 1,
        };
        assert_eq!(decrypt_vault_metadata(&envelope, &key, aad).unwrap(), meta);
        assert!(decrypt_vault_metadata(&envelope, &key, VaultAad { revision: 2, ..aad }).is_err());
    }

    #[test]
    fn item_encrypt_decrypt_roundtrip_and_aad_binding() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let item = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            title: "Production DB".to_owned(),
            favorite: false,
            tags: vec!["infra".to_owned()],
            notes: Some("PostgreSQL primary".to_owned()),
            custom_fields: vec![],
            kind: ItemKind::Login(LoginData {
                username: Some("admin".to_owned()),
                email: None,
                password: Some("super-secret-pass".to_owned()),
                urls: vec![],
                totp: None,
                passkeys: vec![],
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };

        let key = ItemKey::generate();
        let envelope = encrypt_item(&item, &key, 1, 3).unwrap();

        let aad = ItemAad {
            vault_id: item.vault_id,
            item_id: item.id,
            key_version: 1,
            revision: 3,
        };
        let restored = decrypt_item(&envelope, &key, aad).unwrap();
        assert_eq!(restored, item);

        let wrong_rev_aad = ItemAad { revision: 4, ..aad };
        assert!(decrypt_item(&envelope, &key, wrong_rev_aad).is_err());
    }
}
