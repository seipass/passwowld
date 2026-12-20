//! Per-account identity keypair: X25519 (vault sharing key exchange) +
//! Ed25519 (signatures).
//!
//! The private halves are stored on the server only wrapped under the
//! Account Key with `WrapAad { purpose: "identity_keypair", .. }`
//! (`SPEC/CRYPTO_SPEC.md` §5); the public halves are stored in the clear
//! so other accounts can share vaults to this identity.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aad::WrapAad;
use crate::aead::{decrypt, encrypt};
use crate::error::{CryptoError, Result};
use crate::keys::{AccountKey, KEY_LEN, SymmetricKey};

const IDENTITY_KEYPAIR_PURPOSE: &str = "identity_keypair";
const DH_SALT: &[u8] = b"passwowld:v1:x25519-dh";
const DH_INFO: &[u8] = b"passwowld:v1:vault-share-key";
const IDENTITY_PLAINTEXT_LEN: usize = 64; // x25519_secret || ed25519_secret

/// X25519 + Ed25519 private keypair for one account.
///
/// Zeroizes on drop; `Debug` is redacted. Public keys are derived on
/// demand from the private halves, so they can never disagree with them.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeypair {
    x25519_secret: [u8; 32],
    ed25519_secret: [u8; 32],
}

impl IdentityKeypair {
    /// Generates a fresh identity keypair from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut x25519_secret = [0u8; 32];
        let mut ed25519_secret = [0u8; 32];
        OsRng.fill_bytes(&mut x25519_secret);
        OsRng.fill_bytes(&mut ed25519_secret);
        Self {
            x25519_secret,
            ed25519_secret,
        }
    }

    /// Reconstructs a keypair from its private halves (e.g. after
    /// unwrapping). Any 32-byte strings are valid X25519/Ed25519 secrets.
    #[must_use]
    pub fn from_bytes(x25519_secret: [u8; 32], ed25519_secret: [u8; 32]) -> Self {
        Self {
            x25519_secret,
            ed25519_secret,
        }
    }

    #[must_use]
    pub fn x25519_public_key(&self) -> [u8; 32] {
        let secret = StaticSecret::from(self.x25519_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    #[must_use]
    pub fn ed25519_public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.ed25519_secret)
            .verifying_key()
            .to_bytes()
    }

    /// Signs `message` with the Ed25519 private key (RFC 8032, deterministic).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.ed25519_secret)
            .sign(message)
            .to_bytes()
    }

    /// Computes a raw contributory X25519 shared secret with `peer_x25519_public`.
    /// Rejects small-order (all-zero) peer public keys.
    pub(crate) fn raw_x25519_dh(
        &self,
        peer_x25519_public: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let secret = StaticSecret::from(self.x25519_secret);
        let peer = X25519PublicKey::from(*peer_x25519_public);
        let shared = secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }

    /// X25519 Diffie-Hellman with a peer's public key, expanded through
    /// HKDF-SHA256 (domain-separated salt/info) into a symmetric key
    /// suitable for wrapping a Vault Key to that peer.
    ///
    /// Rejects non-contributory (small-order) peer public keys, which
    /// would otherwise force a known all-zero shared secret.
    pub fn diffie_hellman(&self, peer_x25519_public: &[u8; 32]) -> Result<SymmetricKey> {
        let shared = self.raw_x25519_dh(peer_x25519_public)?;
        let hkdf = Hkdf::<Sha256>::new(Some(DH_SALT), shared.as_slice());
        let mut key_bytes = [0u8; KEY_LEN];
        hkdf.expand(DH_INFO, &mut key_bytes)
            .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        let key = SymmetricKey::from_bytes(key_bytes);
        key_bytes.zeroize();
        Ok(key)
    }
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKeypair([REDACTED])")
    }
}

/// Verifies an Ed25519 signature. Uses strict verification (rejects
/// small-order public keys and non-canonical signatures).
pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    let verifying_key =
        VerifyingKey::from_bytes(public).map_err(|_| CryptoError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Wraps the identity private halves (`x25519_secret || ed25519_secret`)
/// under the Account Key for server storage.
pub fn wrap_identity_keypair(
    account_key: &AccountKey,
    identity: &IdentityKeypair,
    account_id: Uuid,
    key_version: u32,
) -> Result<Vec<u8>> {
    let aad = WrapAad {
        purpose: IDENTITY_KEYPAIR_PURPOSE,
        entity_id: account_id,
        key_version,
    };
    let aad_bytes = aad.to_bytes()?;
    let mut plaintext = [0u8; IDENTITY_PLAINTEXT_LEN];
    plaintext[..32].copy_from_slice(&identity.x25519_secret);
    plaintext[32..].copy_from_slice(&identity.ed25519_secret);
    let wrapped = encrypt(account_key.as_symmetric(), &plaintext, &aad_bytes);
    plaintext.zeroize();
    wrapped
}

/// Unwraps identity private halves previously produced by
/// [`wrap_identity_keypair`]. Fails on wrong Account Key, account id, or
/// key version (all bound into the AEAD AAD), or on tampered ciphertext.
pub fn unwrap_identity_keypair(
    account_key: &AccountKey,
    wrapped: &[u8],
    account_id: Uuid,
    key_version: u32,
) -> Result<IdentityKeypair> {
    let aad = WrapAad {
        purpose: IDENTITY_KEYPAIR_PURPOSE,
        entity_id: account_id,
        key_version,
    };
    let aad_bytes = aad.to_bytes()?;
    let mut plaintext = decrypt(account_key.as_symmetric(), wrapped, &aad_bytes)?;
    if plaintext.len() != IDENTITY_PLAINTEXT_LEN {
        let actual = plaintext.len();
        plaintext.zeroize();
        return Err(CryptoError::InvalidKeyLength {
            expected: IDENTITY_PLAINTEXT_LEN,
            actual,
        });
    }
    let mut x25519_secret = [0u8; 32];
    let mut ed25519_secret = [0u8; 32];
    x25519_secret.copy_from_slice(&plaintext[..32]);
    ed25519_secret.copy_from_slice(&plaintext[32..]);
    plaintext.zeroize();
    Ok(IdentityKeypair::from_bytes(x25519_secret, ed25519_secret))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use uuid::Uuid;

    use super::{IdentityKeypair, unwrap_identity_keypair, verify_ed25519, wrap_identity_keypair};
    use crate::keys::AccountKey;

    #[test]
    fn generate_pubkeys_nonzero_and_distinct() {
        let identity = IdentityKeypair::generate();
        let x_pub = identity.x25519_public_key();
        let ed_pub = identity.ed25519_public_key();
        assert_ne!(x_pub, [0u8; 32]);
        assert_ne!(ed_pub, [0u8; 32]);
        assert_ne!(x_pub, ed_pub);

        let other = IdentityKeypair::generate();
        assert_ne!(x_pub, other.x25519_public_key());
        assert_ne!(ed_pub, other.ed25519_public_key());
    }

    #[test]
    fn deterministic_from_bytes_pubkeys_stable_sign_verify_dh() {
        let alice = IdentityKeypair::from_bytes([1u8; 32], [2u8; 32]);
        let alice_again = IdentityKeypair::from_bytes([1u8; 32], [2u8; 32]);
        assert_eq!(alice.x25519_public_key(), alice_again.x25519_public_key());
        assert_eq!(alice.ed25519_public_key(), alice_again.ed25519_public_key());
        assert_ne!(alice.x25519_public_key(), [0u8; 32]);
        assert_ne!(alice.ed25519_public_key(), [0u8; 32]);

        // Ed25519 is deterministic: same key + message => same signature.
        let signature = alice.sign(b"passwowld identity test");
        assert_eq!(signature, alice_again.sign(b"passwowld identity test"));
        verify_ed25519(
            &alice.ed25519_public_key(),
            b"passwowld identity test",
            &signature,
        )
        .unwrap();

        // Tampered message / signature / public key must fail.
        assert!(
            verify_ed25519(
                &alice.ed25519_public_key(),
                b"passwowld identity test!",
                &signature,
            )
            .is_err()
        );
        let mut bad_signature = signature;
        bad_signature[0] ^= 0x01;
        assert!(
            verify_ed25519(
                &alice.ed25519_public_key(),
                b"passwowld identity test",
                &bad_signature,
            )
            .is_err()
        );
        let bob = IdentityKeypair::from_bytes([3u8; 32], [4u8; 32]);
        assert!(
            verify_ed25519(
                &bob.ed25519_public_key(),
                b"passwowld identity test",
                &signature,
            )
            .is_err()
        );

        // DH symmetry: both sides derive the identical symmetric key.
        let alice_side = alice.diffie_hellman(&bob.x25519_public_key()).unwrap();
        let bob_side = bob.diffie_hellman(&alice.x25519_public_key()).unwrap();
        assert_eq!(alice_side.as_bytes(), bob_side.as_bytes());
        assert_ne!(alice_side.as_bytes(), &[0u8; 32]);

        // Small-order (all-zero) peer public key is rejected.
        assert!(alice.diffie_hellman(&[0u8; 32]).is_err());
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let account_key = AccountKey::generate();
        let identity = IdentityKeypair::generate();
        let account_id = Uuid::from_u128(0x1234);

        let wrapped = wrap_identity_keypair(&account_key, &identity, account_id, 1).unwrap();
        let unwrapped = unwrap_identity_keypair(&account_key, &wrapped, account_id, 1).unwrap();

        assert_eq!(identity.x25519_public_key(), unwrapped.x25519_public_key());
        assert_eq!(
            identity.ed25519_public_key(),
            unwrapped.ed25519_public_key()
        );
        assert_eq!(identity.sign(b"hello"), unwrapped.sign(b"hello"));
    }

    #[test]
    fn unwrap_rejects_wrong_key_entity_version_and_tamper() {
        let account_key = AccountKey::generate();
        let identity = IdentityKeypair::generate();
        let account_id = Uuid::from_u128(0x1234);
        let wrapped = wrap_identity_keypair(&account_key, &identity, account_id, 1).unwrap();

        // Wrong Account Key.
        let wrong_key = AccountKey::generate();
        assert!(unwrap_identity_keypair(&wrong_key, &wrapped, account_id, 1).is_err());

        // Wrong entity (account id) in AAD.
        assert!(
            unwrap_identity_keypair(&account_key, &wrapped, Uuid::from_u128(0x5678), 1).is_err()
        );

        // Wrong key version in AAD.
        assert!(unwrap_identity_keypair(&account_key, &wrapped, account_id, 2).is_err());

        // Tampered ciphertext byte.
        let mut tampered = wrapped;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(unwrap_identity_keypair(&account_key, &tampered, account_id, 1).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let identity = IdentityKeypair::from_bytes([0xAB; 32], [0xCD; 32]);
        assert_eq!(format!("{identity:?}"), "IdentityKeypair([REDACTED])");
    }
}
