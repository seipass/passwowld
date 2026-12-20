use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::aad::WrapAad;
use crate::error::{CryptoError, Result};
use crate::keys::{ItemKey, SymmetricKey};

pub const ENVELOPE_VERSION_V1: u8 = 0x01;
pub const NONCE_LEN: usize = 24;
const MIN_ENVELOPE_LEN: usize = 1 + NONCE_LEN + 16; // version + nonce + Poly1305 tag
const ATTACHMENT_AAD_DOMAIN: &[u8] = b"passwowld:v1:attachment";

/// Canonical AAD bound to an encrypted file attachment payload.
/// Format: `b"passwowld:v1:attachment" || vault_id (16B) || item_id (16B) || attachment_id (16B) || key_version (u32 BE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentAad {
    pub vault_id: Uuid,
    pub item_id: Uuid,
    pub attachment_id: Uuid,
    pub key_version: u32,
}

impl AttachmentAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(ATTACHMENT_AAD_DOMAIN.len() + 16 + 16 + 16 + 4);
        buf.extend_from_slice(ATTACHMENT_AAD_DOMAIN);
        buf.extend_from_slice(self.vault_id.as_bytes());
        buf.extend_from_slice(self.item_id.as_bytes());
        buf.extend_from_slice(self.attachment_id.as_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        buf
    }
}

/// Encrypts a file attachment with `item_key` and canonical [`AttachmentAad`].
pub fn encrypt_attachment(
    item_key: &ItemKey,
    aad: &AttachmentAad,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    encrypt(item_key.as_symmetric(), plaintext, &aad.to_bytes())
}

/// Decrypts a file attachment with `item_key` and canonical [`AttachmentAad`].
/// Returned plaintext is wrapped in [`Zeroizing`] so it is wiped on drop.
pub fn decrypt_attachment(
    item_key: &ItemKey,
    aad: &AttachmentAad,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let plaintext = decrypt(item_key.as_symmetric(), envelope, &aad.to_bytes())?;
    Ok(Zeroizing::new(plaintext))
}

/// Computes the SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305` using a fresh CSPRNG 192-bit nonce.
pub fn encrypt(key: &SymmetricKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    encrypt_with_nonce(key, &nonce, plaintext, aad)
}

pub(crate) fn encrypt_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut envelope = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    envelope.push(ENVELOPE_VERSION_V1);
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypts an envelope produced by [`encrypt`], verifying the version and AAD tag.
pub fn decrypt(key: &SymmetricKey, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(CryptoError::InvalidEnvelope);
    }

    let version = envelope[0];
    if version != ENVELOPE_VERSION_V1 {
        return Err(CryptoError::UnsupportedEnvelopeVersion(version));
    }

    let nonce = XNonce::from_slice(&envelope[1..=NONCE_LEN]);
    let ciphertext = &envelope[1 + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Wraps a child symmetric key using a parent key and canonical [`WrapAad`].
pub fn wrap_key(
    wrapping_key: &SymmetricKey,
    target_key: &SymmetricKey,
    aad: &WrapAad<'_>,
) -> Result<Vec<u8>> {
    let aad_bytes = aad.to_bytes()?;
    encrypt(wrapping_key, target_key.as_bytes(), &aad_bytes)
}

/// Unwraps a child symmetric key using a parent key and canonical [`WrapAad`].
pub fn unwrap_key(
    wrapping_key: &SymmetricKey,
    wrapped: &[u8],
    aad: &WrapAad<'_>,
) -> Result<SymmetricKey> {
    let aad_bytes = aad.to_bytes()?;
    let mut raw = decrypt(wrapping_key, wrapped, &aad_bytes)?;
    let key = SymmetricKey::try_from_slice(&raw);
    raw.zeroize();
    key
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use uuid::Uuid;

    use crate::{
        Argon2Params, ItemAad, SecretKey, SymmetricKey, WrapAad, aead::encrypt_with_nonce, decrypt,
        derive_root_secrets, encrypt, unwrap_key, wrap_key,
    };

    #[test]
    fn secret_key_format_and_parse_roundtrip() {
        let sk = SecretKey::generate();
        let formatted = sk.to_formatted_string();
        assert!(formatted.starts_with("PW1-"));

        let parsed = SecretKey::parse(&formatted).expect("valid formatted secret key");
        assert_eq!(sk.as_bytes(), parsed.as_bytes());

        // Case-insensitive and whitespace/hyphen tolerant
        let messy = formatted.to_lowercase().replace('-', "  ");
        let parsed_messy = SecretKey::parse(&messy).expect("messy secret key should parse");
        assert_eq!(sk.as_bytes(), parsed_messy.as_bytes());

        // Debug must redact secret material
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    }

    #[test]
    fn secret_key_rejects_corrupted_checksum() {
        let sk = SecretKey::from_bytes([0x42; 16]);
        let mut formatted = sk.to_formatted_string();
        let last = formatted.pop().unwrap();
        formatted.push(if last == '0' { '1' } else { '0' });
        assert!(SecretKey::parse(&formatted).is_err());
    }

    #[test]
    fn aead_roundtrip_and_aad_tamper_detection() {
        let key = SymmetricKey::generate();
        let aad = ItemAad {
            vault_id: Uuid::from_u128(1),
            item_id: Uuid::from_u128(2),
            key_version: 1,
            revision: 7,
        };
        let plaintext = br#"{"title":"GitHub","password":"correct-horse-battery-staple"}"#;

        let envelope = encrypt(&key, plaintext, &aad.to_bytes()).unwrap();
        let decrypted = decrypt(&key, &envelope, &aad.to_bytes()).unwrap();
        assert_eq!(decrypted, plaintext);

        // Tampering with revision in AAD must fail decryption (prevents swap/rollback attacks).
        let wrong_aad = ItemAad { revision: 8, ..aad };
        assert!(decrypt(&key, &envelope, &wrong_aad.to_bytes()).is_err());

        // Tampering with ciphertext byte must fail decryption.
        let mut tampered = envelope;
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(decrypt(&key, &tampered, &aad.to_bytes()).is_err());
    }

    #[test]
    fn key_hierarchy_wrap_unwrap() {
        let mk = SymmetricKey::generate();
        let ak = SymmetricKey::generate();
        let wrap_aad = WrapAad {
            purpose: "account_key",
            entity_id: Uuid::from_u128(99),
            key_version: 1,
        };

        let wrapped = wrap_key(&mk, &ak, &wrap_aad).unwrap();
        let unwrapped = unwrap_key(&mk, &wrapped, &wrap_aad).unwrap();
        assert_eq!(ak.as_bytes(), unwrapped.as_bytes());

        let wrong_purpose = WrapAad {
            purpose: "vault_key",
            ..wrap_aad
        };
        assert!(unwrap_key(&mk, &wrapped, &wrong_purpose).is_err());
    }

    #[test]
    fn two_secret_kdf_depends_on_both_password_and_secret_key() {
        // Fast params for unit tests only; production uses Argon2Params::default().
        let fast_params = Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let salt = [0x11; 16];
        let sk1 = SecretKey::from_bytes([0x22; 16]);
        let sk2 = SecretKey::from_bytes([0x23; 16]);

        let r1 = derive_root_secrets("Alice@Example.com", "my-password", &sk1, &salt, fast_params)
            .unwrap();
        let r1_norm = derive_root_secrets(
            "  alice@example.com ",
            "my-password",
            &sk1,
            &salt,
            fast_params,
        )
        .unwrap();
        let r2 = derive_root_secrets("alice@example.com", "my-password", &sk2, &salt, fast_params)
            .unwrap();

        assert_eq!(r1.master_key.as_bytes(), r1_norm.master_key.as_bytes());
        assert_ne!(r1.master_key.as_bytes(), r2.master_key.as_bytes());
        assert_ne!(r1.master_key.as_bytes(), r1.opaque_password_key.as_bytes());
    }

    #[test]
    fn golden_vector_v1_deterministic_envelope() {
        let key = SymmetricKey::from_bytes([0xA5; 32]);
        let nonce = [0x5A; 24];
        let aad = ItemAad {
            vault_id: Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
            item_id: Uuid::from_u128(0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20),
            key_version: 1,
            revision: 1,
        };

        let envelope =
            encrypt_with_nonce(&key, &nonce, b"passwowld-golden-v1", &aad.to_bytes()).unwrap();
        let decrypted = decrypt(&key, &envelope, &aad.to_bytes()).unwrap();
        assert_eq!(decrypted, b"passwowld-golden-v1");
        assert_eq!(envelope[0], 0x01);
        assert_eq!(envelope.len(), 1 + 24 + 19 + 16);
        // Ensure deterministic encoding stays non-empty base64
        assert!(!STANDARD.encode(&envelope).is_empty());
    }

    #[test]
    fn attachment_aead_roundtrip_and_tamper_detection() {
        use crate::{
            AttachmentAad, ItemKey, decrypt_attachment, encrypt_attachment, sha256_digest,
        };

        let item_key = ItemKey::generate();
        let aad = AttachmentAad {
            vault_id: Uuid::from_u128(10),
            item_id: Uuid::from_u128(20),
            attachment_id: Uuid::from_u128(30),
            key_version: 1,
        };
        let payload = b"secret-pdf-bytes-v1";
        let ct = encrypt_attachment(&item_key, &aad, payload).unwrap();
        let pt = decrypt_attachment(&item_key, &aad, &ct).unwrap();
        assert_eq!(pt.as_slice(), payload);

        let digest1 = sha256_digest(&ct);
        let digest2 = sha256_digest(&ct);
        assert_eq!(digest1, digest2);
        assert_ne!(digest1, [0u8; 32]);

        // Wrong attachment_id / item_id / vault_id / key_version rejected.
        assert!(
            decrypt_attachment(
                &item_key,
                &AttachmentAad {
                    attachment_id: Uuid::from_u128(31),
                    ..aad
                },
                &ct
            )
            .is_err()
        );
        assert!(
            decrypt_attachment(
                &item_key,
                &AttachmentAad {
                    item_id: Uuid::from_u128(21),
                    ..aad
                },
                &ct
            )
            .is_err()
        );
        assert!(
            decrypt_attachment(
                &item_key,
                &AttachmentAad {
                    vault_id: Uuid::from_u128(11),
                    ..aad
                },
                &ct
            )
            .is_err()
        );
        assert!(
            decrypt_attachment(
                &item_key,
                &AttachmentAad {
                    key_version: 2,
                    ..aad
                },
                &ct
            )
            .is_err()
        );
    }
}
