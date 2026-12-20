//! Authenticated X25519 vault key sharing envelopes (Phase 3).
//!
//! Strictly implements `SPEC/CRYPTO_SPEC.md` §8.1:
//! - Ephemeral X25519 ECDH with contributory (non-small-order) check
//! - HKDF-SHA256 KEK derivation bound to `ephemeral_pub`, `recipient_x25519_pub`,
//!   `vault_id`, and `key_version`
//! - XChaCha20-Poly1305 wrap with `WrapAad { purpose: "shared_vault_key", .. }`
//! - Strict Ed25519 sender signature over the full share context and ciphertext
//!
//! Envelope binary layout:
//! `[version: u8 (0x01)] || [ephemeral_pub: 32B] || [ed25519_sig: 64B] || [wrapped_ciphertext]`

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::aad::WrapAad;
use crate::aead::{NONCE_LEN, decrypt, encrypt};
use crate::error::{CryptoError, Result};
use crate::identity::{IdentityKeypair, verify_ed25519};
use crate::keys::{KEY_LEN, SymmetricKey, VaultKey};

pub const SHARE_ENVELOPE_VERSION_V1: u8 = 0x01;
pub const SHARED_VAULT_KEY_PURPOSE: &str = "shared_vault_key";

const SHARE_WRAP_INFO_DOMAIN: &[u8] = b"passwowld:v1:vault-share-wrap";
const SHARE_SIG_DOMAIN: &[u8] = b"passwowld:v1:vault-share-sig";

const HEADER_LEN: usize = 1 + 32 + 64; // version + ephemeral_pub + ed25519_sig
const MIN_WRAPPED_VAULT_KEY_LEN: usize = 1 + NONCE_LEN + KEY_LEN + 16; // aead envelope for 32B key
const MIN_SHARE_ENVELOPE_LEN: usize = HEADER_LEN + MIN_WRAPPED_VAULT_KEY_LEN;

fn derive_share_kek(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
    vault_id: Uuid,
    key_version: u32,
) -> Result<SymmetricKey> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_pub);
    salt[32..].copy_from_slice(recipient_x25519_pub);

    let mut info = Vec::with_capacity(SHARE_WRAP_INFO_DOMAIN.len() + 16 + 4);
    info.extend_from_slice(SHARE_WRAP_INFO_DOMAIN);
    info.extend_from_slice(vault_id.as_bytes());
    info.extend_from_slice(&key_version.to_be_bytes());

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut kek_bytes = [0u8; KEY_LEN];
    hkdf.expand(&info, &mut kek_bytes)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let kek = SymmetricKey::from_bytes(kek_bytes);
    kek_bytes.zeroize();
    Ok(kek)
}

fn build_signature_message(
    vault_id: Uuid,
    key_version: u32,
    recipient_x25519_pub: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    wrapped_ciphertext: &[u8],
) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(SHARE_SIG_DOMAIN.len() + 16 + 4 + 32 + 32 + wrapped_ciphertext.len());
    msg.extend_from_slice(SHARE_SIG_DOMAIN);
    msg.extend_from_slice(vault_id.as_bytes());
    msg.extend_from_slice(&key_version.to_be_bytes());
    msg.extend_from_slice(recipient_x25519_pub);
    msg.extend_from_slice(ephemeral_pub);
    msg.extend_from_slice(wrapped_ciphertext);
    msg
}

/// Seals `vault_key` for `recipient_x25519_pub` using an ephemeral X25519 key
/// and signs the envelope with `sender_identity`'s Ed25519 private key.
pub fn seal_vault_key_for_recipient(
    sender_identity: &IdentityKeypair,
    recipient_x25519_pub: &[u8; 32],
    vault_key: &VaultKey,
    vault_id: Uuid,
    key_version: u32,
) -> Result<Vec<u8>> {
    let mut ephemeral_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    ephemeral_bytes.zeroize();

    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret).to_bytes();
    let recipient_pub = X25519PublicKey::from(*recipient_x25519_pub);
    let shared = ephemeral_secret.diffie_hellman(&recipient_pub);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidPublicKey);
    }

    let kek = derive_share_kek(
        shared.as_bytes(),
        &ephemeral_pub,
        recipient_x25519_pub,
        vault_id,
        key_version,
    )?;

    let aad = WrapAad {
        purpose: SHARED_VAULT_KEY_PURPOSE,
        entity_id: vault_id,
        key_version,
    };
    let aad_bytes = aad.to_bytes()?;
    let wrapped_ciphertext = encrypt(&kek, vault_key.as_bytes(), &aad_bytes)?;

    let sig_msg = build_signature_message(
        vault_id,
        key_version,
        recipient_x25519_pub,
        &ephemeral_pub,
        &wrapped_ciphertext,
    );
    let signature = sender_identity.sign(&sig_msg);

    let mut envelope = Vec::with_capacity(HEADER_LEN + wrapped_ciphertext.len());
    envelope.push(SHARE_ENVELOPE_VERSION_V1);
    envelope.extend_from_slice(&ephemeral_pub);
    envelope.extend_from_slice(&signature);
    envelope.extend_from_slice(&wrapped_ciphertext);
    Ok(envelope)
}

/// Strictly verifies `sender_ed25519_pub`'s signature, computes the ephemeral
/// ECDH shared secret with `recipient_identity`, and decrypts the shared
/// [`VaultKey`].
pub fn open_shared_vault_key(
    recipient_identity: &IdentityKeypair,
    sender_ed25519_pub: &[u8; 32],
    envelope: &[u8],
    vault_id: Uuid,
    key_version: u32,
) -> Result<VaultKey> {
    if envelope.len() < MIN_SHARE_ENVELOPE_LEN {
        return Err(CryptoError::InvalidEnvelope);
    }

    let version = envelope[0];
    if version != SHARE_ENVELOPE_VERSION_V1 {
        return Err(CryptoError::UnsupportedEnvelopeVersion(version));
    }

    let mut ephemeral_pub = [0u8; 32];
    ephemeral_pub.copy_from_slice(&envelope[1..33]);

    let mut signature = [0u8; 64];
    signature.copy_from_slice(&envelope[33..HEADER_LEN]);

    let wrapped_ciphertext = &envelope[HEADER_LEN..];
    let recipient_x25519_pub = recipient_identity.x25519_public_key();

    let sig_msg = build_signature_message(
        vault_id,
        key_version,
        &recipient_x25519_pub,
        &ephemeral_pub,
        wrapped_ciphertext,
    );
    verify_ed25519(sender_ed25519_pub, &sig_msg, &signature)?;

    let shared = recipient_identity.raw_x25519_dh(&ephemeral_pub)?;
    let kek = derive_share_kek(
        &shared,
        &ephemeral_pub,
        &recipient_x25519_pub,
        vault_id,
        key_version,
    )?;

    let aad = WrapAad {
        purpose: SHARED_VAULT_KEY_PURPOSE,
        entity_id: vault_id,
        key_version,
    };
    let aad_bytes = aad.to_bytes()?;
    let mut raw = decrypt(&kek, wrapped_ciphertext, &aad_bytes)?;
    let vault_key = VaultKey::try_from_slice(&raw);
    raw.zeroize();
    vault_key
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use uuid::Uuid;

    use super::{
        HEADER_LEN, SHARE_ENVELOPE_VERSION_V1, open_shared_vault_key, seal_vault_key_for_recipient,
    };
    use crate::error::CryptoError;
    use crate::identity::IdentityKeypair;
    use crate::keys::VaultKey;

    #[test]
    fn seal_and_open_shared_vault_key_roundtrip() {
        let alice = IdentityKeypair::generate();
        let bob = IdentityKeypair::generate();
        let vault_id = Uuid::from_u128(0xDEAD_BEEF_1234_5678);
        let vault_key = VaultKey::generate();

        let envelope =
            seal_vault_key_for_recipient(&alice, &bob.x25519_public_key(), &vault_key, vault_id, 1)
                .unwrap();
        assert_eq!(envelope[0], SHARE_ENVELOPE_VERSION_V1);

        let opened =
            open_shared_vault_key(&bob, &alice.ed25519_public_key(), &envelope, vault_id, 1)
                .unwrap();
        assert_eq!(opened.as_bytes(), vault_key.as_bytes());
    }

    #[test]
    fn seal_rejects_low_order_recipient_public_key() {
        let alice = IdentityKeypair::generate();
        let vault_id = Uuid::from_u128(1);
        let vault_key = VaultKey::generate();

        let err =
            seal_vault_key_for_recipient(&alice, &[0u8; 32], &vault_key, vault_id, 1).unwrap_err();
        assert_eq!(err, CryptoError::InvalidPublicKey);
    }

    #[test]
    fn open_rejects_wrong_recipient_sender_tamper_and_context_mismatch() {
        let alice = IdentityKeypair::generate();
        let bob = IdentityKeypair::generate();
        let charlie = IdentityKeypair::generate();
        let vault_id = Uuid::from_u128(0x4242);
        let vault_key = VaultKey::generate();

        let envelope =
            seal_vault_key_for_recipient(&alice, &bob.x25519_public_key(), &vault_key, vault_id, 1)
                .unwrap();

        // Wrong recipient
        assert!(
            open_shared_vault_key(
                &charlie,
                &alice.ed25519_public_key(),
                &envelope,
                vault_id,
                1,
            )
            .is_err()
        );

        // Wrong sender Ed25519 pubkey
        assert!(
            open_shared_vault_key(&bob, &charlie.ed25519_public_key(), &envelope, vault_id, 1,)
                .is_err()
        );

        // Wrong vault_id
        assert!(
            open_shared_vault_key(
                &bob,
                &alice.ed25519_public_key(),
                &envelope,
                Uuid::from_u128(0x9999),
                1,
            )
            .is_err()
        );

        // Wrong key_version
        assert!(
            open_shared_vault_key(&bob, &alice.ed25519_public_key(), &envelope, vault_id, 2)
                .is_err()
        );

        // Tampered signature byte
        let mut tampered_sig = envelope.clone();
        tampered_sig[40] ^= 0x01;
        assert!(
            open_shared_vault_key(
                &bob,
                &alice.ed25519_public_key(),
                &tampered_sig,
                vault_id,
                1,
            )
            .is_err()
        );

        // Tampered ciphertext byte
        let mut tampered_ct = envelope.clone();
        let last = tampered_ct.len() - 1;
        assert!(last >= HEADER_LEN);
        tampered_ct[last] ^= 0x01;
        assert!(
            open_shared_vault_key(&bob, &alice.ed25519_public_key(), &tampered_ct, vault_id, 1,)
                .is_err()
        );

        // Tampered ephemeral pubkey byte
        let mut tampered_eph = envelope.clone();
        tampered_eph[5] ^= 0x01;
        assert!(
            open_shared_vault_key(
                &bob,
                &alice.ed25519_public_key(),
                &tampered_eph,
                vault_id,
                1,
            )
            .is_err()
        );

        // Unsupported version
        let mut bad_ver = envelope;
        bad_ver[0] = 0x02;
        assert_eq!(
            open_shared_vault_key(&bob, &alice.ed25519_public_key(), &bad_ver, vault_id, 1)
                .unwrap_err(),
            CryptoError::UnsupportedEnvelopeVersion(0x02)
        );

        // Truncated envelope
        assert_eq!(
            open_shared_vault_key(&bob, &alice.ed25519_public_key(), &[0x01; 10], vault_id, 1)
                .unwrap_err(),
            CryptoError::InvalidEnvelope
        );
    }
}
