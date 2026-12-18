#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Frozen v1 cryptographic golden test vectors & property tests.
//!
//! NEVER modify expected constants in this file to "make a test pass".
//! Any mismatch indicates a breaking change that would make existing user vaults undecryptable.
//! See `SPEC/CRYPTO_SPEC.md` Section 9.

use base64::{Engine, engine::general_purpose::STANDARD};
use proptest::prelude::*;
use uuid::Uuid;

use crate::{
    Argon2Params, ItemAad, SecretKey, SymmetricKey, VaultAad, WrapAad, aead::encrypt_with_nonce,
    decrypt, derive_root_secrets, encrypt, unwrap_key, wrap_key,
};

const GOLDEN_SECRET_KEY: &str = "PW1-008J4C-T4ANK7-F24SN-AXWSQ-FEZW-G";
const GOLDEN_MK_HEX: &str = "5dc3566d43f9e3a921b3781d50ec028385785f82e4bcc868ae0fc3a50bdd6cf0";
const GOLDEN_OPAQUE_HEX: &str = "88fa208b2b1ba4d422bb61777014ddc6630f2f8824e684c8d8dfc7c37bdf7529";
const GOLDEN_ITEM_AAD_HEX: &str = "70617373776f776c643a6161643a76313a6974656d0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000001000000000000002a";
const GOLDEN_VAULT_AAD_HEX: &str = "70617373776f776c643a6161643a76313a7661756c740102030405060708090a0b0c0d0e0f10000000010000000000000007";
const GOLDEN_WRAP_AAD_HEX: &str = "70617373776f776c643a6161643a76313a77726170000b6163636f756e745f6b65792122232425262728292a2b2c2d2e2f3000000001";
const GOLDEN_ENVELOPE_B64: &str =
    "AVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWo6TOGhzuwnFOm5NxOh3kX2LvcBKk4hSWwv8RhyrM2qY5ZwD";

#[test]
fn golden_vectors_v1_frozen() {
    let raw_sk = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let sk = SecretKey::from_bytes(raw_sk);
    assert_eq!(sk.to_formatted_string(), GOLDEN_SECRET_KEY);
    assert_eq!(
        SecretKey::parse(GOLDEN_SECRET_KEY).unwrap().as_bytes(),
        &raw_sk
    );

    let salt = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    let kdf_params = Argon2Params {
        memory_kib: 4096,
        iterations: 2,
        parallelism: 1,
    };
    let secrets = derive_root_secrets(
        "Alice@Example.COM",
        "correct-horse-battery-staple",
        &sk,
        &salt,
        kdf_params,
    )
    .unwrap();

    assert_eq!(hex::encode(secrets.master_key.as_bytes()), GOLDEN_MK_HEX);
    assert_eq!(
        hex::encode(secrets.opaque_password_key.as_bytes()),
        GOLDEN_OPAQUE_HEX
    );

    let item_aad = ItemAad {
        vault_id: Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
        item_id: Uuid::from_u128(0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20),
        key_version: 1,
        revision: 42,
    };
    let item_aad_bytes = item_aad.to_bytes();
    assert_eq!(hex::encode(&item_aad_bytes), GOLDEN_ITEM_AAD_HEX);

    let vault_aad = VaultAad {
        vault_id: Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
        key_version: 1,
        revision: 7,
    };
    assert_eq!(hex::encode(vault_aad.to_bytes()), GOLDEN_VAULT_AAD_HEX);

    let wrap_aad = WrapAad {
        purpose: "account_key",
        entity_id: Uuid::from_u128(0x2122_2324_2526_2728_292a_2b2c_2d2e_2f30),
        key_version: 1,
    };
    let wrap_aad_bytes = wrap_aad.to_bytes().unwrap();
    assert_eq!(hex::encode(&wrap_aad_bytes), GOLDEN_WRAP_AAD_HEX);

    let nonce = [0x5a; 24];
    let envelope = encrypt_with_nonce(
        secrets.master_key.as_symmetric(),
        &nonce,
        b"passwowld-golden-v1",
        &item_aad_bytes,
    )
    .unwrap();
    assert_eq!(STANDARD.encode(&envelope), GOLDEN_ENVELOPE_B64);

    // Must decrypt the frozen golden ciphertext as well.
    let frozen_bytes = STANDARD.decode(GOLDEN_ENVELOPE_B64).unwrap();
    let plaintext = decrypt(
        secrets.master_key.as_symmetric(),
        &frozen_bytes,
        &item_aad_bytes,
    )
    .unwrap();
    assert_eq!(plaintext, b"passwowld-golden-v1");
}

proptest! {
    #[test]
    fn prop_secret_key_roundtrip(bytes in any::<[u8; 16]>()) {
        let sk = SecretKey::from_bytes(bytes);
        let formatted = sk.to_formatted_string();
        let parsed = SecretKey::parse(&formatted).unwrap();
        prop_assert_eq!(sk.as_bytes(), parsed.as_bytes());
    }

    #[test]
    fn prop_aead_encrypt_decrypt_roundtrip(
        key_bytes in any::<[u8; 32]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
        aad in prop::collection::vec(any::<u8>(), 0..128),
    ) {
        let key = SymmetricKey::from_bytes(key_bytes);
        let env = encrypt(&key, &plaintext, &aad).unwrap();
        let out = decrypt(&key, &env, &aad).unwrap();
        prop_assert_eq!(out, plaintext);

        // Single-bit flip anywhere in envelope must always fail authentication or version check.
        let mut flipped = env.clone();
        let idx = flipped.len() / 2;
        flipped[idx] ^= 0x80;
        prop_assert!(decrypt(&key, &flipped, &aad).is_err());
    }

    #[test]
    fn prop_wrap_unwrap_key_roundtrip(
        parent_bytes in any::<[u8; 32]>(),
        child_bytes in any::<[u8; 32]>(),
        entity_raw in any::<u128>(),
        key_version in any::<u32>(),
    ) {
        let parent = SymmetricKey::from_bytes(parent_bytes);
        let child = SymmetricKey::from_bytes(child_bytes);
        let aad = WrapAad {
            purpose: "vault_key",
            entity_id: Uuid::from_u128(entity_raw),
            key_version,
        };
        let wrapped = wrap_key(&parent, &child, &aad).unwrap();
        let unwrapped = unwrap_key(&parent, &wrapped, &aad).unwrap();
        prop_assert_eq!(child.as_bytes(), unwrapped.as_bytes());
    }
}
