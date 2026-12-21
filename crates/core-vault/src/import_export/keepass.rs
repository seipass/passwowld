//! KeePass `.kdbx` (v3.1 & v4) importer and v4 exporter.
//!
//! Pure-Rust implementation using audited RustCrypto crates:
//! - Outer ciphers: ChaCha20 (RFC 7539 / IETF) & AES-256-CBC (PKCS#7)
//! - KDFs: Argon2id, Argon2d, and AES-KDF (v3.1 & v4)
//! - Inner random streams: ChaCha20 (v3/v4) & Salsa20 (v3/v4)
//! - Compression: GZip (`flate2` + `zlib-rs`) with 64 MiB cap
//! - Integrity: v4 header SHA-256 + HMAC-SHA256 + HMAC block stream;
//!   v3.1 StartBytes + SHA-256 hashed block stream

use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};

use aes::Aes256;
use aes::cipher::{
    BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit, StreamCipher, block_padding::Pkcs7,
    generic_array::GenericArray,
};
use argon2::{
    Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chacha20::ChaCha20;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hmac::{Hmac, Mac};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use rand_core::{OsRng, RngCore};
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::import_export::ImportResult;
use crate::model::{
    ApiCredentialData, CardData, CustomField, CustomFieldKind, IdentityData, Item, ItemKind,
    LoginData, SCHEMA_VERSION_V1, SecureNoteData, SshKeyData, TotpAlgorithm, TotpConfig, UrlEntry,
    UrlMatchMode, VaultMetadata,
};
use crate::totp::{format_otpauth_uri, parse_totp_input};

const KDBX_SIG1: u32 = 0x9AA2_D903;
const KDBX_SIG2: u32 = 0xB54B_FB67;
const KDBX_VERSION_4_0: u32 = 0x0004_0000;

const CIPHER_AES256_CBC_UUID: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CIPHER_CHACHA20_UUID: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];

const KDF_AES_UUID: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
const KDF_ARGON2D_UUID: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID_UUID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

const SALSA20_INNER_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

const INNER_STREAM_NONE: u32 = 0;
const INNER_STREAM_SALSA20: u32 = 2;
const INNER_STREAM_CHACHA20: u32 = 3;

const COMPRESSION_NONE: u32 = 0;
const COMPRESSION_GZIP: u32 = 1;

const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_KDF_MEMORY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
const MAX_KDF_ITERATIONS: u64 = 100;
const MAX_KDF_PARALLELISM: u32 = 16;
const MAX_AES_KDF_ROUNDS: u64 = 100_000_000;
const HMAC_BLOCK_SIZE: usize = 1024 * 1024; // 1 MiB

/// Seconds between `0001-01-01T00:00:00Z` (.NET epoch used by KDBX v4 XML) and Unix epoch.
const DOTNET_TO_UNIX_SECONDS: i64 = 62_135_596_800;

/// Argon2id parameters used when exporting a KeePass KDBX v4 database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdbxExportParams {
    pub memory_kib: u32,
    pub iterations: u64,
    pub parallelism: u32,
}

impl Default for KdbxExportParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536, // 64 MiB
            iterations: 3,
            parallelism: 4,
        }
    }
}

impl KdbxExportParams {
    /// Lower-cost parameters intended for fast unit tests.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OuterCipher {
    Aes256Cbc,
    ChaCha20,
}

enum InnerCipher {
    None,
    Salsa20(Salsa20),
    ChaCha20(ChaCha20),
}

impl InnerCipher {
    fn new(stream_id: u32, key: &[u8]) -> Result<Self, VaultError> {
        match stream_id {
            INNER_STREAM_NONE => Ok(Self::None),
            INNER_STREAM_SALSA20 => {
                let mut hash = Zeroizing::new(Sha256::digest(key));
                let cipher =
                    Salsa20::new_from_slices(hash.as_slice(), &SALSA20_INNER_IV).map_err(|e| {
                        VaultError::InvalidBackupFormat(format!("invalid Salsa20 key: {e}"))
                    })?;
                hash.zeroize();
                Ok(Self::Salsa20(cipher))
            }
            INNER_STREAM_CHACHA20 => {
                let mut hash = Zeroizing::new(Sha512::digest(key));
                let cipher =
                    ChaCha20::new_from_slices(&hash[0..32], &hash[32..44]).map_err(|e| {
                        VaultError::InvalidBackupFormat(format!("invalid ChaCha20 inner key: {e}"))
                    })?;
                hash.zeroize();
                Ok(Self::ChaCha20(cipher))
            }
            other => Err(VaultError::InvalidBackupFormat(format!(
                "unsupported KeePass inner random stream ID: {other}"
            ))),
        }
    }

    fn apply_keystream(&mut self, buf: &mut [u8]) {
        if buf.is_empty() {
            return;
        }
        match self {
            Self::None => {}
            Self::Salsa20(c) => c.apply_keystream(buf),
            Self::ChaCha20(c) => c.apply_keystream(buf),
        }
    }
}

#[derive(Debug, Clone)]
enum VariantValue {
    UInt32(u32),
    UInt64(u64),
    Bytes(Vec<u8>),
    Ignored,
}

fn read_u16_le(data: &[u8], pos: &mut usize) -> Result<u16, VaultError> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX header".to_owned()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX u16".to_owned()))?;
    *pos = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32, VaultError> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX header".to_owned()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX u32".to_owned()))?;
    *pos = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], VaultError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| VaultError::InvalidBackupFormat("KDBX length overflow".to_owned()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX data".to_owned()))?;
    *pos = end;
    Ok(slice)
}

fn parse_variant_dictionary(data: &[u8]) -> Result<BTreeMap<String, VariantValue>, VaultError> {
    let mut pos = 0usize;
    let version = read_u16_le(data, &mut pos)?;
    if (version & 0xFF00) > 0x0100 {
        return Err(VaultError::UnsupportedBackupVersion(u32::from(version)));
    }
    let mut map = BTreeMap::new();
    loop {
        let type_byte = *read_bytes(data, &mut pos, 1)?
            .first()
            .ok_or_else(|| VaultError::InvalidBackupFormat("empty VariantDictionary".to_owned()))?;
        if type_byte == 0 {
            break;
        }
        let key_len = read_u32_le(data, &mut pos)? as usize;
        let key_bytes = read_bytes(data, &mut pos, key_len)?;
        let key = std::str::from_utf8(key_bytes)
            .map_err(|e| {
                VaultError::InvalidBackupFormat(format!("invalid VariantDictionary key UTF-8: {e}"))
            })?
            .to_owned();
        let val_len = read_u32_le(data, &mut pos)? as usize;
        let val_bytes = read_bytes(data, &mut pos, val_len)?;
        let val = match type_byte {
            0x04 if val_bytes.len() == 4 => VariantValue::UInt32(u32::from_le_bytes([
                val_bytes[0],
                val_bytes[1],
                val_bytes[2],
                val_bytes[3],
            ])),
            0x05 if val_bytes.len() == 8 => {
                let arr: [u8; 8] = val_bytes
                    .try_into()
                    .map_err(|_| VaultError::InvalidBackupFormat("invalid UInt64".to_owned()))?;
                VariantValue::UInt64(u64::from_le_bytes(arr))
            }
            0x08 if val_bytes.len() == 1 => VariantValue::Ignored,
            0x0C if val_bytes.len() == 4 => VariantValue::Ignored,
            0x0D if val_bytes.len() == 8 => VariantValue::Ignored,
            0x18 => {
                std::str::from_utf8(val_bytes).map_err(|e| {
                    VaultError::InvalidBackupFormat(format!(
                        "invalid VariantDictionary string: {e}"
                    ))
                })?;
                VariantValue::Ignored
            }
            0x42 => VariantValue::Bytes(val_bytes.to_vec()),
            other => {
                return Err(VaultError::InvalidBackupFormat(format!(
                    "unsupported VariantDictionary type 0x{other:02X}"
                )));
            }
        };
        map.insert(key, val);
    }
    Ok(map)
}

fn vd_push(out: &mut Vec<u8>, type_byte: u8, key: &str, value: &[u8]) {
    out.push(type_byte);
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

fn build_argon2id_vd(salt: &[u8; 32], params: KdbxExportParams) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0100u16.to_le_bytes());
    vd_push(&mut out, 0x42, "$UUID", &KDF_ARGON2ID_UUID);
    vd_push(&mut out, 0x42, "S", salt);
    vd_push(&mut out, 0x04, "P", &params.parallelism.to_le_bytes());
    let memory_bytes = u64::from(params.memory_kib) * 1024;
    vd_push(&mut out, 0x05, "M", &memory_bytes.to_le_bytes());
    vd_push(&mut out, 0x05, "I", &params.iterations.to_le_bytes());
    vd_push(&mut out, 0x04, "V", &0x13u32.to_le_bytes());
    out.push(0x00);
    out
}

fn compute_composite_key(password: &str) -> Zeroizing<[u8; 32]> {
    let pw_hash = Zeroizing::new(Sha256::digest(password.as_bytes()));
    let composite = Sha256::digest(pw_hash.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&composite);
    out
}

fn transform_key_aes(
    composite_key: &[u8; 32],
    seed: &[u8],
    rounds: u64,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if seed.len() != 32 {
        return Err(VaultError::InvalidBackupFormat(
            "AES-KDF transform seed must be 32 bytes".to_owned(),
        ));
    }
    if rounds > MAX_AES_KDF_ROUNDS {
        return Err(VaultError::InvalidBackupFormat(format!(
            "AES-KDF rounds {rounds} exceeds safety limit {MAX_AES_KDF_ROUNDS}"
        )));
    }
    let cipher = Aes256::new_from_slice(seed)
        .map_err(|e| VaultError::InvalidBackupFormat(format!("invalid AES-KDF seed: {e}")))?;
    let mut left = Zeroizing::new([0u8; 16]);
    let mut right = Zeroizing::new([0u8; 16]);
    left.copy_from_slice(&composite_key[0..16]);
    right.copy_from_slice(&composite_key[16..32]);

    for _ in 0..rounds {
        cipher.encrypt_block(GenericArray::from_mut_slice(left.as_mut()));
        cipher.encrypt_block(GenericArray::from_mut_slice(right.as_mut()));
    }

    let mut hasher = Sha256::new();
    hasher.update(left.as_slice());
    hasher.update(right.as_slice());
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

fn transform_key_argon2(
    composite_key: &[u8; 32],
    algo: Argon2Algorithm,
    vd: &BTreeMap<String, VariantValue>,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let salt = match vd.get("S") {
        Some(VariantValue::Bytes(b)) if !b.is_empty() => b.as_slice(),
        _ => {
            return Err(VaultError::InvalidBackupFormat(
                "Argon2 KDF missing salt ('S')".to_owned(),
            ));
        }
    };
    let parallelism = match vd.get("P") {
        Some(VariantValue::UInt32(v)) if (1..=MAX_KDF_PARALLELISM).contains(v) => *v,
        _ => {
            return Err(VaultError::InvalidBackupFormat(
                "Argon2 KDF parallelism ('P') missing or out of range".to_owned(),
            ));
        }
    };
    let memory_bytes = match vd.get("M") {
        Some(VariantValue::UInt64(v)) if (8 * 1024..=MAX_KDF_MEMORY_BYTES).contains(v) => *v,
        _ => {
            return Err(VaultError::InvalidBackupFormat(
                "Argon2 KDF memory ('M') missing or out of range".to_owned(),
            ));
        }
    };
    let iterations = match vd.get("I") {
        Some(VariantValue::UInt64(v)) if (1..=MAX_KDF_ITERATIONS).contains(v) => *v,
        _ => {
            return Err(VaultError::InvalidBackupFormat(
                "Argon2 KDF iterations ('I') missing or out of range".to_owned(),
            ));
        }
    };
    let version = match vd.get("V") {
        Some(VariantValue::UInt32(0x10)) => Argon2Version::V0x10,
        Some(VariantValue::UInt32(0x13)) => Argon2Version::V0x13,
        Some(VariantValue::UInt32(v)) => {
            return Err(VaultError::UnsupportedBackupVersion(*v));
        }
        _ => Argon2Version::V0x13,
    };

    let memory_kib = (memory_bytes / 1024) as u32;
    let t_cost = iterations as u32;
    let params = Argon2Params::new(memory_kib, t_cost, parallelism, Some(32))
        .map_err(|e| VaultError::InvalidBackupFormat(format!("invalid Argon2 parameters: {e}")))?;
    let argon2 = Argon2::new(algo, version, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(composite_key, salt, out.as_mut())
        .map_err(|e| VaultError::InvalidBackupFormat(format!("Argon2 derivation failed: {e}")))?;
    Ok(out)
}

fn transform_key_v4(
    composite_key: &[u8; 32],
    vd: &BTreeMap<String, VariantValue>,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let kdf_uuid = match vd.get("$UUID") {
        Some(VariantValue::Bytes(b)) if b.len() == 16 => b.as_slice(),
        _ => {
            return Err(VaultError::InvalidBackupFormat(
                "KDBX v4 KDF parameters missing '$UUID'".to_owned(),
            ));
        }
    };
    if kdf_uuid == KDF_ARGON2ID_UUID {
        transform_key_argon2(composite_key, Argon2Algorithm::Argon2id, vd)
    } else if kdf_uuid == KDF_ARGON2D_UUID {
        transform_key_argon2(composite_key, Argon2Algorithm::Argon2d, vd)
    } else if kdf_uuid == KDF_AES_UUID {
        let seed = match vd.get("S") {
            Some(VariantValue::Bytes(b)) => b.as_slice(),
            _ => {
                return Err(VaultError::InvalidBackupFormat(
                    "AES-KDF missing seed ('S')".to_owned(),
                ));
            }
        };
        let rounds = match vd.get("R") {
            Some(VariantValue::UInt64(r)) => *r,
            _ => {
                return Err(VaultError::InvalidBackupFormat(
                    "AES-KDF missing rounds ('R')".to_owned(),
                ));
            }
        };
        transform_key_aes(composite_key, seed, rounds)
    } else {
        Err(VaultError::InvalidBackupFormat(
            "unsupported KDBX v4 KDF UUID".to_owned(),
        ))
    }
}

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn sha512_bytes(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&d);
    out
}

fn compute_block_hmac_key(hmac_key_64: &[u8; 64], block_index: u64) -> Zeroizing<[u8; 64]> {
    let idx_bytes = block_index.to_le_bytes();
    sha512_bytes(&[&idx_bytes, hmac_key_64])
}

fn compute_hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], VaultError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|e| VaultError::InvalidBackupFormat(format!("HMAC init failed: {e}")))?;
    for p in parts {
        mac.update(p);
    }
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn parse_cipher_uuid(bytes: &[u8]) -> Result<OuterCipher, VaultError> {
    if bytes == CIPHER_CHACHA20_UUID {
        Ok(OuterCipher::ChaCha20)
    } else if bytes == CIPHER_AES256_CBC_UUID {
        Ok(OuterCipher::Aes256Cbc)
    } else {
        Err(VaultError::InvalidBackupFormat(
            "unsupported KeePass outer cipher UUID".to_owned(),
        ))
    }
}

fn decrypt_outer(
    cipher: OuterCipher,
    key: &[u8; 32],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match cipher {
        OuterCipher::ChaCha20 => {
            if iv.len() != 12 {
                return Err(VaultError::InvalidBackupFormat(format!(
                    "ChaCha20 IV must be 12 bytes, got {}",
                    iv.len()
                )));
            }
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let mut stream = ChaCha20::new_from_slices(key, iv).map_err(|e| {
                VaultError::InvalidBackupFormat(format!("ChaCha20 init failed: {e}"))
            })?;
            stream.apply_keystream(&mut buf);
            Ok(buf)
        }
        OuterCipher::Aes256Cbc => {
            if iv.len() != 16 {
                return Err(VaultError::InvalidBackupFormat(format!(
                    "AES-256-CBC IV must be 16 bytes, got {}",
                    iv.len()
                )));
            }
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).map_err(|e| {
                VaultError::InvalidBackupFormat(format!("AES-256-CBC init failed: {e}"))
            })?;
            let pt_len = decryptor
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| VaultError::WrongPassword)?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
    }
}

fn maybe_decompress(data: &[u8], compression: u32) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match compression {
        COMPRESSION_NONE => {
            if data.len() > MAX_DECOMPRESSED_BYTES {
                return Err(VaultError::InvalidBackupFormat(
                    "KDBX payload exceeds maximum allowed size (64 MiB)".to_owned(),
                ));
            }
            Ok(Zeroizing::new(data.to_vec()))
        }
        COMPRESSION_GZIP => {
            let decoder = GzDecoder::new(Cursor::new(data));
            let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES as u64) + 1);
            let mut out = Zeroizing::new(Vec::new());
            limited.read_to_end(&mut out).map_err(|e| {
                VaultError::InvalidBackupFormat(format!("KDBX GZip decompress failed: {e}"))
            })?;
            if out.len() > MAX_DECOMPRESSED_BYTES {
                return Err(VaultError::InvalidBackupFormat(
                    "decompressed KDBX payload exceeds maximum allowed size (64 MiB)".to_owned(),
                ));
            }
            Ok(out)
        }
        other => Err(VaultError::InvalidBackupFormat(format!(
            "unsupported KeePass compression flag: {other}"
        ))),
    }
}

#[derive(Default)]
struct OuterHeader {
    cipher: Option<OuterCipher>,
    compression: u32,
    master_seed: Vec<u8>,
    transform_seed: Vec<u8>,
    transform_rounds: u64,
    encryption_iv: Vec<u8>,
    inner_stream_key: Zeroizing<Vec<u8>>,
    inner_stream_id: u32,
    stream_start_bytes: Vec<u8>,
    kdf_params: Option<BTreeMap<String, VariantValue>>,
}

fn parse_outer_header(
    data: &[u8],
    pos: &mut usize,
    is_v4: bool,
) -> Result<(OuterHeader, usize), VaultError> {
    let mut header = OuterHeader {
        compression: COMPRESSION_GZIP,
        ..OuterHeader::default()
    };
    loop {
        let field_id = *read_bytes(data, pos, 1)?
            .first()
            .ok_or_else(|| VaultError::InvalidBackupFormat("truncated KDBX header".to_owned()))?;
        let field_len = if is_v4 {
            read_u32_le(data, pos)? as usize
        } else {
            read_u16_le(data, pos)? as usize
        };
        let value = read_bytes(data, pos, field_len)?;
        match field_id {
            0 => break,
            1 => {} // Comment
            2 => header.cipher = Some(parse_cipher_uuid(value)?),
            3 if value.len() == 4 => {
                header.compression = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
            4 => header.master_seed = value.to_vec(),
            5 => header.transform_seed = value.to_vec(),
            6 if value.len() == 8 => {
                let arr: [u8; 8] = value.try_into().map_err(|_| {
                    VaultError::InvalidBackupFormat("invalid TransformRounds".to_owned())
                })?;
                header.transform_rounds = u64::from_le_bytes(arr);
            }
            7 => header.encryption_iv = value.to_vec(),
            8 => header.inner_stream_key = Zeroizing::new(value.to_vec()),
            9 => header.stream_start_bytes = value.to_vec(),
            10 if value.len() == 4 => {
                header.inner_stream_id =
                    u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
            11 => header.kdf_params = Some(parse_variant_dictionary(value)?),
            12 => {} // PublicCustomData
            _ => {}  // Ignore unknown forward-compatible fields
        }
    }
    Ok((header, *pos))
}

fn import_kdbx_v4(
    data: &[u8],
    pos: &mut usize,
    header: OuterHeader,
    header_end: usize,
    master_password: &str,
) -> Result<ImportResult, VaultError> {
    let raw_header = &data[0..header_end];
    let expected_header_sha256 = read_bytes(data, pos, 32)?;
    let expected_header_hmac = read_bytes(data, pos, 32)?;

    let actual_header_sha256 = sha256_bytes(&[raw_header]);
    if actual_header_sha256
        .ct_eq(expected_header_sha256)
        .unwrap_u8()
        != 1
    {
        return Err(VaultError::InvalidBackupFormat(
            "KDBX v4 header SHA-256 mismatch (corrupted or tampered header)".to_owned(),
        ));
    }

    let kdf_params = header.kdf_params.ok_or_else(|| {
        VaultError::InvalidBackupFormat("KDBX v4 missing KdfParameters header field".to_owned())
    })?;
    let cipher = header
        .cipher
        .ok_or_else(|| VaultError::InvalidBackupFormat("KDBX v4 missing CipherID".to_owned()))?;
    if header.master_seed.len() != 32 {
        return Err(VaultError::InvalidBackupFormat(
            "KDBX v4 MasterSeed must be 32 bytes".to_owned(),
        ));
    }

    let composite_key = compute_composite_key(master_password);
    let transformed_key = transform_key_v4(&composite_key, &kdf_params)?;
    let cipher_key = Zeroizing::new(sha256_bytes(&[
        header.master_seed.as_slice(),
        transformed_key.as_slice(),
    ]));
    let hmac_key_64 = sha512_bytes(&[
        header.master_seed.as_slice(),
        transformed_key.as_slice(),
        &[0x01],
    ]);

    let header_hmac_key = compute_block_hmac_key(&hmac_key_64, u64::MAX);
    let actual_header_hmac = compute_hmac_sha256(header_hmac_key.as_slice(), &[raw_header])?;
    if actual_header_hmac.ct_eq(expected_header_hmac).unwrap_u8() != 1 {
        return Err(VaultError::WrongPassword);
    }

    // Read & verify HMAC block stream.
    let mut encrypted_payload = Vec::new();
    let mut block_index = 0u64;
    loop {
        let expected_mac = read_bytes(data, pos, 32)?;
        let block_len = read_u32_le(data, pos)? as usize;
        if encrypted_payload.len().saturating_add(block_len) > MAX_DECOMPRESSED_BYTES {
            return Err(VaultError::InvalidBackupFormat(
                "KDBX v4 HMAC block stream exceeds maximum allowed size".to_owned(),
            ));
        }
        let block_data = read_bytes(data, pos, block_len)?;
        let block_key = compute_block_hmac_key(&hmac_key_64, block_index);
        let idx_le = block_index.to_le_bytes();
        let len_le = (block_len as u32).to_le_bytes();
        let actual_mac =
            compute_hmac_sha256(block_key.as_slice(), &[&idx_le, &len_le, block_data])?;
        if actual_mac.ct_eq(expected_mac).unwrap_u8() != 1 {
            return Err(VaultError::InvalidBackupFormat(format!(
                "KDBX v4 HMAC mismatch at block {block_index}"
            )));
        }
        if block_len == 0 {
            break;
        }
        encrypted_payload.extend_from_slice(block_data);
        block_index = block_index.saturating_add(1);
    }

    let decrypted = decrypt_outer(
        cipher,
        &cipher_key,
        &header.encryption_iv,
        &encrypted_payload,
    )?;
    let raw_inner = maybe_decompress(decrypted.as_slice(), header.compression)?;

    // Parse KDBX v4 inner header.
    let mut inner_pos = 0usize;
    let mut inner_stream_id = INNER_STREAM_NONE;
    let mut inner_stream_key = Zeroizing::new(Vec::new());
    loop {
        let field_id = *read_bytes(&raw_inner, &mut inner_pos, 1)?
            .first()
            .ok_or_else(|| {
                VaultError::InvalidBackupFormat("truncated KDBX v4 inner header".to_owned())
            })?;
        let field_len = read_u32_le(&raw_inner, &mut inner_pos)? as usize;
        let value = read_bytes(&raw_inner, &mut inner_pos, field_len)?;
        match field_id {
            0 => break,
            1 if value.len() == 4 => {
                inner_stream_id = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
            2 => inner_stream_key = Zeroizing::new(value.to_vec()),
            3 => {} // Binary attachment — skip
            _ => {}
        }
    }

    let xml_bytes = &raw_inner[inner_pos..];
    let inner_cipher = InnerCipher::new(inner_stream_id, inner_stream_key.as_slice())?;
    parse_keepass_xml(xml_bytes, inner_cipher)
}

fn import_kdbx_v3(
    data: &[u8],
    pos: &mut usize,
    header: OuterHeader,
    master_password: &str,
) -> Result<ImportResult, VaultError> {
    let cipher = header
        .cipher
        .ok_or_else(|| VaultError::InvalidBackupFormat("KDBX v3 missing CipherID".to_owned()))?;
    if header.master_seed.len() != 32 {
        return Err(VaultError::InvalidBackupFormat(
            "KDBX v3 MasterSeed must be 32 bytes".to_owned(),
        ));
    }
    if header.stream_start_bytes.len() != 32 {
        return Err(VaultError::InvalidBackupFormat(
            "KDBX v3 StreamStartBytes must be 32 bytes".to_owned(),
        ));
    }

    let composite_key = compute_composite_key(master_password);
    let transformed_key = transform_key_aes(
        &composite_key,
        &header.transform_seed,
        header.transform_rounds,
    )?;
    let cipher_key = Zeroizing::new(sha256_bytes(&[
        header.master_seed.as_slice(),
        transformed_key.as_slice(),
    ]));

    let ciphertext = &data[*pos..];
    let decrypted = decrypt_outer(cipher, &cipher_key, &header.encryption_iv, ciphertext)?;
    if decrypted.len() < 32
        || decrypted[0..32]
            .ct_eq(header.stream_start_bytes.as_slice())
            .unwrap_u8()
            != 1
    {
        return Err(VaultError::WrongPassword);
    }

    // Parse hashed block stream.
    let mut bpos = 32usize;
    let mut expected_idx = 0u32;
    let mut payload = Zeroizing::new(Vec::new());
    loop {
        let block_idx = read_u32_le(&decrypted, &mut bpos)?;
        if block_idx != expected_idx {
            return Err(VaultError::InvalidBackupFormat(format!(
                "KDBX v3 block index mismatch: expected {expected_idx}, got {block_idx}"
            )));
        }
        let expected_hash = read_bytes(&decrypted, &mut bpos, 32)?;
        let block_len = read_u32_le(&decrypted, &mut bpos)? as usize;
        if payload.len().saturating_add(block_len) > MAX_DECOMPRESSED_BYTES {
            return Err(VaultError::InvalidBackupFormat(
                "KDBX v3 payload exceeds maximum allowed size (64 MiB)".to_owned(),
            ));
        }
        if block_len == 0 {
            if expected_hash.iter().any(|&b| b != 0) {
                return Err(VaultError::InvalidBackupFormat(
                    "KDBX v3 terminating block hash is non-zero".to_owned(),
                ));
            }
            break;
        }
        let block_data = read_bytes(&decrypted, &mut bpos, block_len)?;
        let actual_hash = sha256_bytes(&[block_data]);
        if actual_hash.ct_eq(expected_hash).unwrap_u8() != 1 {
            return Err(VaultError::InvalidBackupFormat(format!(
                "KDBX v3 SHA-256 mismatch at block {block_idx}"
            )));
        }
        payload.extend_from_slice(block_data);
        expected_idx = expected_idx.saturating_add(1);
    }

    let xml_bytes = maybe_decompress(payload.as_slice(), header.compression)?;
    let inner_cipher =
        InnerCipher::new(header.inner_stream_id, header.inner_stream_key.as_slice())?;
    parse_keepass_xml(xml_bytes.as_slice(), inner_cipher)
}

/// Imports a KeePass `.kdbx` (v3.1 or v4) binary database using `master_password`.
pub fn import_kdbx(bytes: &[u8], master_password: &str) -> Result<ImportResult, VaultError> {
    if bytes.len() < 12 {
        return Err(VaultError::InvalidBackupFormat(
            "KDBX file is too short".to_owned(),
        ));
    }
    let mut pos = 0usize;
    let sig1 = read_u32_le(bytes, &mut pos)?;
    let sig2 = read_u32_le(bytes, &mut pos)?;
    if sig1 != KDBX_SIG1 || sig2 != KDBX_SIG2 {
        return Err(VaultError::InvalidBackupFormat(
            "invalid KeePass KDBX magic signature".to_owned(),
        ));
    }
    let version = read_u32_le(bytes, &mut pos)?;
    let major = version >> 16;
    match major {
        4 => {
            let (header, header_end) = parse_outer_header(bytes, &mut pos, true)?;
            import_kdbx_v4(bytes, &mut pos, header, header_end, master_password)
        }
        3 => {
            let (header, _) = parse_outer_header(bytes, &mut pos, false)?;
            import_kdbx_v3(bytes, &mut pos, header, master_password)
        }
        other => Err(VaultError::UnsupportedBackupVersion(other)),
    }
}

fn parse_keepass_timestamp(raw: &str) -> Option<OffsetDateTime> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return Some(dt.to_offset(time::UtcOffset::UTC));
    }
    // KDBX v4 XML encodes timestamps as Base64 of little-endian i64 seconds since 0001-01-01Z.
    let decoded = BASE64.decode(trimmed.as_bytes()).ok()?;
    let arr: [u8; 8] = decoded.as_slice().try_into().ok()?;
    let dotnet_secs = i64::from_le_bytes(arr);
    let unix_secs = dotnet_secs.checked_sub(DOTNET_TO_UNIX_SECONDS)?;
    OffsetDateTime::from_unix_timestamp(unix_secs).ok()
}

fn format_kdbx_timestamp(dt: OffsetDateTime) -> String {
    let dotnet_secs = dt.unix_timestamp().saturating_add(DOTNET_TO_UNIX_SECONDS);
    BASE64.encode(dotnet_secs.to_le_bytes())
}

fn normalize_uuid_from_keepass(raw: &str) -> Uuid {
    if let Ok(bytes) = BASE64.decode(raw.trim().as_bytes())
        && let Ok(arr) = <[u8; 16]>::try_from(bytes.as_slice())
    {
        return Uuid::from_bytes(arr);
    }
    Uuid::now_v7()
}

fn parse_totp_from_entry(fields: &HashMap<String, (String, bool)>) -> Option<TotpConfig> {
    if let Some((otp_val, _)) = fields.get("otp")
        && let Ok(cfg) = parse_totp_input(otp_val)
    {
        return Some(cfg);
    }
    if let Some((seed_val, _)) = fields.get("TOTP Seed") {
        let mut period = 30u32;
        let mut digits = 6u8;
        if let Some((settings, _)) = fields.get("TOTP Settings") {
            let mut parts = settings.split(';');
            if let Some(p) = parts.next().and_then(|s| s.trim().parse::<u32>().ok())
                && p > 0
            {
                period = p;
            }
            if let Some(d) = parts.next().and_then(|s| s.trim().parse::<u8>().ok())
                && (d == 6 || d == 8)
            {
                digits = d;
            }
        }
        let trimmed = seed_val.trim();
        if !trimmed.is_empty() {
            if let Ok(mut cfg) = parse_totp_input(trimmed) {
                cfg.period = period;
                cfg.digits = digits;
                return Some(cfg);
            }
            return Some(TotpConfig {
                secret: trimmed.to_owned(),
                algorithm: TotpAlgorithm::Sha1,
                digits,
                period,
            });
        }
    }
    None
}

fn non_empty_owned(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn get_field(fields: &HashMap<String, (String, bool)>, key: &str) -> Option<String> {
    fields.get(key).and_then(|(v, _)| non_empty_owned(v))
}

fn build_item_from_entry(entry: ParsedEntry, vault_id: Uuid, group_tags: &[String]) -> Item {
    let now = OffsetDateTime::now_utc();
    let created_at = entry.created_at.unwrap_or(now);
    let updated_at = entry.updated_at.unwrap_or(created_at);
    let title = get_field(&entry.fields, "Title").unwrap_or_else(|| "(Untitled)".to_owned());
    let notes = entry
        .fields
        .get("Notes")
        .and_then(|(v, _)| if v.is_empty() { None } else { Some(v.clone()) });

    let mut tags: Vec<String> = group_tags.to_vec();
    for tag in entry.tags {
        if !tag.is_empty() && !tags.iter().any(|t| t == &tag) {
            tags.push(tag);
        }
    }

    let favorite = get_field(&entry.fields, "Passwowld:Favorite")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let item_type = get_field(&entry.fields, "Passwowld:Type");
    let kind = match item_type.as_deref() {
        Some("secure_note") => ItemKind::SecureNote(SecureNoteData {
            body_markdown: notes.clone().unwrap_or_default(),
        }),
        Some("card") => ItemKind::Card(CardData {
            cardholder_name: get_field(&entry.fields, "Passwowld:CardholderName"),
            number: get_field(&entry.fields, "Passwowld:CardNumber"),
            exp_month: get_field(&entry.fields, "Passwowld:ExpMonth")
                .and_then(|v| v.parse::<u8>().ok()),
            exp_year: get_field(&entry.fields, "Passwowld:ExpYear")
                .and_then(|v| v.parse::<u16>().ok()),
            cvv: get_field(&entry.fields, "Passwowld:Cvv"),
            brand: get_field(&entry.fields, "Passwowld:Brand"),
            pin: get_field(&entry.fields, "Passwowld:Pin"),
        }),
        Some("identity") => ItemKind::Identity(IdentityData {
            full_name: get_field(&entry.fields, "Passwowld:FullName"),
            email: get_field(&entry.fields, "Passwowld:Email"),
            phone: get_field(&entry.fields, "Passwowld:Phone"),
            company: get_field(&entry.fields, "Passwowld:Company"),
            birth_date: get_field(&entry.fields, "Passwowld:BirthDate"),
            address_line1: get_field(&entry.fields, "Passwowld:AddressLine1"),
            address_line2: get_field(&entry.fields, "Passwowld:AddressLine2"),
            city: get_field(&entry.fields, "Passwowld:City"),
            state: get_field(&entry.fields, "Passwowld:State"),
            postal_code: get_field(&entry.fields, "Passwowld:PostalCode"),
            country: get_field(&entry.fields, "Passwowld:Country"),
            passport_number: get_field(&entry.fields, "Passwowld:PassportNumber"),
            license_number: get_field(&entry.fields, "Passwowld:LicenseNumber"),
        }),
        Some("ssh_key") => ItemKind::SshKey(SshKeyData {
            private_key_pem: entry
                .fields
                .get("Passwowld:SshPrivateKey")
                .map(|(v, _)| v.clone())
                .unwrap_or_default(),
            public_key: entry
                .fields
                .get("Passwowld:SshPublicKey")
                .map(|(v, _)| v.clone())
                .unwrap_or_default(),
            fingerprint: get_field(&entry.fields, "Passwowld:SshFingerprint"),
            passphrase: entry
                .fields
                .get("Passwowld:SshPassphrase")
                .and_then(|(v, _)| if v.is_empty() { None } else { Some(v.clone()) }),
        }),
        Some("api_credential") => ItemKind::ApiCredential(ApiCredentialData {
            service: get_field(&entry.fields, "Passwowld:ApiService"),
            key: entry
                .fields
                .get("Passwowld:ApiKey")
                .map(|(v, _)| v.clone())
                .unwrap_or_default(),
            secret: entry
                .fields
                .get("Passwowld:ApiSecret")
                .and_then(|(v, _)| if v.is_empty() { None } else { Some(v.clone()) }),
            endpoint: get_field(&entry.fields, "Passwowld:ApiEndpoint"),
        }),
        _ => {
            let username = get_field(&entry.fields, "UserName");
            let email = get_field(&entry.fields, "Passwowld:Email");
            let password = entry
                .fields
                .get("Password")
                .and_then(|(v, _)| if v.is_empty() { None } else { Some(v.clone()) });
            let totp = parse_totp_from_entry(&entry.fields);
            let mut urls = Vec::new();
            if let Some(url) = get_field(&entry.fields, "URL") {
                urls.push(UrlEntry {
                    uri: url,
                    match_mode: UrlMatchMode::BaseDomain,
                });
            }
            if let Some((extra, _)) = entry.fields.get("Passwowld:ExtraUrls")
                && let Ok(extra_urls) = serde_json::from_str::<Vec<UrlEntry>>(extra)
            {
                urls.extend(extra_urls);
            }
            if username.is_none()
                && email.is_none()
                && password.is_none()
                && totp.is_none()
                && urls.is_empty()
                && notes.is_some()
            {
                ItemKind::SecureNote(SecureNoteData {
                    body_markdown: notes.clone().unwrap_or_default(),
                })
            } else {
                ItemKind::Login(LoginData {
                    username,
                    email,
                    password,
                    urls,
                    totp,
                    passkeys: Vec::new(),
                })
            }
        }
    };

    let mut custom_fields = Vec::new();
    for (key, value, protected) in entry.ordered_fields {
        if matches!(
            key.as_str(),
            "Title"
                | "UserName"
                | "Password"
                | "URL"
                | "Notes"
                | "otp"
                | "TOTP Seed"
                | "TOTP Settings"
        ) || key.starts_with("Passwowld:")
        {
            continue;
        }
        custom_fields.push(CustomField {
            id: Uuid::now_v7(),
            label: key,
            value,
            kind: if protected {
                CustomFieldKind::Hidden
            } else {
                CustomFieldKind::Text
            },
        });
    }

    Item {
        schema_version: SCHEMA_VERSION_V1,
        id: entry.id.unwrap_or_else(Uuid::now_v7),
        vault_id,
        title,
        favorite,
        tags,
        notes: if matches!(kind, ItemKind::SecureNote(_)) {
            None
        } else {
            notes
        },
        custom_fields,
        kind,
        password_history: Vec::new(),
        attachments: Vec::new(),
        created_at,
        updated_at,
    }
}

#[derive(Default)]
struct GroupFrame {
    uuid: Option<String>,
    name: String,
    is_recycle_bin: bool,
}

#[derive(Default)]
struct ParsedEntry {
    id: Option<Uuid>,
    tags: Vec<String>,
    created_at: Option<OffsetDateTime>,
    updated_at: Option<OffsetDateTime>,
    fields: HashMap<String, (String, bool)>,
    ordered_fields: Vec<(String, String, bool)>,
}

fn parse_keepass_xml(
    xml_bytes: &[u8],
    mut inner_cipher: InnerCipher,
) -> Result<ImportResult, VaultError> {
    let mut reader = Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(false);

    let mut result = ImportResult::default();
    let mut vault_ids_by_name: HashMap<String, Uuid> = HashMap::new();
    let mut recycle_bin_uuid: Option<String> = None;

    let mut path: Vec<String> = Vec::new();
    let mut group_stack: Vec<GroupFrame> = Vec::new();
    let mut current_entry: Option<ParsedEntry> = None;
    let mut in_history = false;
    let mut current_key = String::new();
    let mut current_value = Zeroizing::new(String::new());
    let mut current_value_protected = false;
    let mut text_buf = Zeroizing::new(String::new());

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = e.name().as_ref().to_owned();
                text_buf.clear();
                match name.as_str() {
                    "Group" if current_entry.is_none() => {
                        group_stack.push(GroupFrame::default());
                    }
                    "Entry" if !in_history => {
                        current_entry = Some(ParsedEntry::default());
                    }
                    "History" if current_entry.is_some() => {
                        in_history = true;
                    }
                    "String" if current_entry.is_some() && !in_history => {
                        current_key.clear();
                        current_value.clear();
                        current_value_protected = false;
                    }
                    "Value" if current_entry.is_some() && !in_history => {
                        current_value_protected = false;
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == "Protected"
                                && let Ok(v) =
                                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                && v.eq_ignore_ascii_case("true")
                            {
                                current_value_protected = true;
                            }
                        }
                    }
                    _ => {}
                }
                path.push(name);
            }
            Ok(Event::Empty(ref e)) => {
                let name = e.name();
                if name.as_ref() == "Value" && current_entry.is_some() && !in_history {
                    current_value.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                let decoded = e.xml_content(quick_xml::XmlVersion::Implicit1_0);
                text_buf.push_str(&decoded);
            }
            Ok(Event::GeneralRef(ref e)) => {
                if let Some(ch) = e
                    .resolve_char_ref()
                    .map_err(|err| VaultError::Xml(format!("XML char ref error: {err}")))?
                {
                    text_buf.push(ch);
                } else {
                    let raw = e.xml_content(quick_xml::XmlVersion::Implicit1_0);
                    if let Some(resolved) = quick_xml::escape::resolve_predefined_entity(&raw) {
                        text_buf.push_str(resolved);
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name().as_ref().to_owned();
                let parent = if path.len() >= 2 {
                    Some(path[path.len() - 2].as_str())
                } else {
                    None
                };

                if parent == Some("Meta") && name == "RecycleBinUUID" {
                    let trimmed = text_buf.trim();
                    if !trimmed.is_empty() && trimmed != "AAAAAAAAAAAAAAAAAAAAAA==" {
                        recycle_bin_uuid = Some(trimmed.to_owned());
                    }
                }

                if let Some(entry) = current_entry.as_mut() {
                    if !in_history {
                        match (parent, name.as_str()) {
                            (Some("Entry"), "UUID") => {
                                entry.id = Some(normalize_uuid_from_keepass(&text_buf));
                            }
                            (Some("Entry"), "Tags") => {
                                for raw_tag in text_buf.split([';', ',']) {
                                    let t = raw_tag.trim();
                                    if !t.is_empty() {
                                        entry.tags.push(t.to_owned());
                                    }
                                }
                            }
                            (Some("Times"), "CreationTime") => {
                                entry.created_at = parse_keepass_timestamp(&text_buf);
                            }
                            (Some("Times"), "LastModificationTime") => {
                                entry.updated_at = parse_keepass_timestamp(&text_buf);
                            }
                            (Some("String"), "Key") => {
                                current_key = text_buf.trim().to_owned();
                            }
                            (Some("String"), "Value") => {
                                if current_value_protected {
                                    let raw_b64 = text_buf.trim();
                                    if raw_b64.is_empty() {
                                        current_value.clear();
                                    } else {
                                        let mut cipher_bytes = Zeroizing::new(
                                            BASE64.decode(raw_b64.as_bytes()).map_err(|err| {
                                                VaultError::InvalidBackupFormat(format!(
                                                    "invalid protected field base64: {err}"
                                                ))
                                            })?,
                                        );
                                        inner_cipher.apply_keystream(cipher_bytes.as_mut());
                                        let s = std::str::from_utf8(cipher_bytes.as_slice())
                                            .map_err(|err| {
                                                VaultError::InvalidBackupFormat(format!(
                                                    "protected field is not valid UTF-8: {err}"
                                                ))
                                            })?;
                                        current_value.clear();
                                        current_value.push_str(s);
                                    }
                                } else {
                                    current_value.clear();
                                    current_value.push_str(&text_buf);
                                }
                            }
                            (Some("Entry"), "String") if !current_key.is_empty() => {
                                let val = current_value.as_str().to_owned();
                                entry.fields.insert(
                                    current_key.clone(),
                                    (val.clone(), current_value_protected),
                                );
                                entry.ordered_fields.push((
                                    current_key.clone(),
                                    val,
                                    current_value_protected,
                                ));
                                current_key.clear();
                                current_value.clear();
                                current_value_protected = false;
                            }
                            _ => {}
                        }
                    } else if name == "History" {
                        in_history = false;
                    }
                } else if let Some(group) = group_stack.last_mut() {
                    match (parent, name.as_str()) {
                        (Some("Group"), "UUID") => {
                            let uuid_str = text_buf.trim().to_owned();
                            if recycle_bin_uuid.as_deref() == Some(uuid_str.as_str()) {
                                group.is_recycle_bin = true;
                            }
                            group.uuid = Some(uuid_str);
                        }
                        (Some("Group"), "Name") => {
                            group.name = text_buf.trim().to_owned();
                            if group.name.eq_ignore_ascii_case("recycle bin") {
                                group.is_recycle_bin = true;
                            }
                        }
                        _ => {}
                    }
                }

                if name == "Entry"
                    && !in_history
                    && let Some(entry) = current_entry.take()
                {
                    let in_recycle_bin = group_stack.iter().any(|g| g.is_recycle_bin);
                    if in_recycle_bin {
                        result.skipped += 1;
                    } else {
                        let vault_name = if group_stack.len() >= 2 {
                            group_stack[1].name.clone()
                        } else if let Some(root) = group_stack.first() {
                            root.name.clone()
                        } else {
                            "Imported from KeePass".to_owned()
                        };
                        let vault_name = if vault_name.trim().is_empty() {
                            "Imported from KeePass".to_owned()
                        } else {
                            vault_name
                        };
                        let vault_id = if let Some(&id) = vault_ids_by_name.get(&vault_name) {
                            id
                        } else {
                            let now = OffsetDateTime::now_utc();
                            let id = Uuid::now_v7();
                            vault_ids_by_name.insert(vault_name.clone(), id);
                            result.vaults.push(VaultMetadata {
                                schema_version: SCHEMA_VERSION_V1,
                                id,
                                name: vault_name,
                                icon: None,
                                color: None,
                                created_at: now,
                                updated_at: now,
                            });
                            id
                        };
                        // Deeper nested subgroups (depth >= 2 under Root) become tags.
                        let group_tags: Vec<String> = group_stack
                            .iter()
                            .skip(2)
                            .filter(|g| !g.name.trim().is_empty())
                            .map(|g| g.name.trim().to_owned())
                            .collect();
                        let item = build_item_from_entry(entry, vault_id, &group_tags);
                        result.items.push(item);
                    }
                } else if name == "Group" && current_entry.is_none() {
                    let _ = group_stack.pop();
                }

                path.pop();
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(VaultError::Xml(format!("KeePass XML parse error: {err}"))),
            _ => {}
        }
        buf.clear();
    }

    if result.skipped > 0 {
        result.warnings.push(format!(
            "Skipped {} entr{} in KeePass Recycle Bin",
            result.skipped,
            if result.skipped == 1 { "y" } else { "ies" }
        ));
    }

    Ok(result)
}

fn write_xml_text_elem<W: std::io::Write>(
    writer: &mut Writer<W>,
    tag: &str,
    value: &str,
) -> Result<(), VaultError> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::Text(BytesText::new(value)))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    Ok(())
}

fn write_entry_string<W: std::io::Write>(
    writer: &mut Writer<W>,
    key: &str,
    value: &str,
    protected: bool,
    inner_cipher: &mut InnerCipher,
) -> Result<(), VaultError> {
    writer
        .write_event(Event::Start(BytesStart::new("String")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    write_xml_text_elem(writer, "Key", key)?;

    let mut val_elem = BytesStart::new("Value");
    if protected {
        val_elem.push_attribute(("Protected", "True"));
    }
    writer
        .write_event(Event::Start(val_elem))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    if protected {
        let mut buf = Zeroizing::new(value.as_bytes().to_vec());
        inner_cipher.apply_keystream(buf.as_mut());
        let encoded = BASE64.encode(buf.as_slice());
        writer
            .write_event(Event::Text(BytesText::new(&encoded)))
            .map_err(|e| VaultError::Xml(e.to_string()))?;
    } else {
        writer
            .write_event(Event::Text(BytesText::new(value)))
            .map_err(|e| VaultError::Xml(e.to_string()))?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("Value")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("String")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    Ok(())
}

fn write_item_entry<W: std::io::Write>(
    writer: &mut Writer<W>,
    item: &Item,
    inner_cipher: &mut InnerCipher,
) -> Result<(), VaultError> {
    writer
        .write_event(Event::Start(BytesStart::new("Entry")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    write_xml_text_elem(writer, "UUID", &BASE64.encode(item.id.as_bytes()))?;
    if !item.tags.is_empty() {
        write_xml_text_elem(writer, "Tags", &item.tags.join(";"))?;
    }

    writer
        .write_event(Event::Start(BytesStart::new("Times")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    write_xml_text_elem(
        writer,
        "CreationTime",
        &format_kdbx_timestamp(item.created_at),
    )?;
    write_xml_text_elem(
        writer,
        "LastModificationTime",
        &format_kdbx_timestamp(item.updated_at),
    )?;
    writer
        .write_event(Event::End(BytesEnd::new("Times")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;

    write_entry_string(writer, "Title", &item.title, false, inner_cipher)?;
    if item.favorite {
        write_entry_string(writer, "Passwowld:Favorite", "true", false, inner_cipher)?;
    }

    match &item.kind {
        ItemKind::Login(login) => {
            if let Some(u) = &login.username {
                write_entry_string(writer, "UserName", u, false, inner_cipher)?;
            }
            if let Some(e) = &login.email {
                write_entry_string(writer, "Passwowld:Email", e, false, inner_cipher)?;
            }
            if let Some(p) = &login.password {
                write_entry_string(writer, "Password", p, true, inner_cipher)?;
            }
            if let Some(first_url) = login.urls.first() {
                write_entry_string(writer, "URL", &first_url.uri, false, inner_cipher)?;
            }
            if login.urls.len() > 1 {
                let extra = serde_json::to_string(&login.urls[1..])?;
                write_entry_string(writer, "Passwowld:ExtraUrls", &extra, false, inner_cipher)?;
            }
            if let Some(totp) = &login.totp {
                let uri = format_otpauth_uri(totp, Some(&item.title), None);
                write_entry_string(writer, "otp", &uri, true, inner_cipher)?;
            }
            if let Some(notes) = &item.notes {
                write_entry_string(writer, "Notes", notes, false, inner_cipher)?;
            }
        }
        ItemKind::SecureNote(note) => {
            write_entry_string(writer, "Passwowld:Type", "secure_note", false, inner_cipher)?;
            write_entry_string(writer, "Notes", &note.body_markdown, false, inner_cipher)?;
        }
        ItemKind::Card(card) => {
            write_entry_string(writer, "Passwowld:Type", "card", false, inner_cipher)?;
            if let Some(v) = &card.cardholder_name {
                write_entry_string(writer, "Passwowld:CardholderName", v, false, inner_cipher)?;
            }
            if let Some(v) = &card.number {
                write_entry_string(writer, "Passwowld:CardNumber", v, true, inner_cipher)?;
            }
            if let Some(v) = card.exp_month {
                write_entry_string(
                    writer,
                    "Passwowld:ExpMonth",
                    &v.to_string(),
                    false,
                    inner_cipher,
                )?;
            }
            if let Some(v) = card.exp_year {
                write_entry_string(
                    writer,
                    "Passwowld:ExpYear",
                    &v.to_string(),
                    false,
                    inner_cipher,
                )?;
            }
            if let Some(v) = &card.cvv {
                write_entry_string(writer, "Passwowld:Cvv", v, true, inner_cipher)?;
            }
            if let Some(v) = &card.brand {
                write_entry_string(writer, "Passwowld:Brand", v, false, inner_cipher)?;
            }
            if let Some(v) = &card.pin {
                write_entry_string(writer, "Passwowld:Pin", v, true, inner_cipher)?;
            }
            if let Some(notes) = &item.notes {
                write_entry_string(writer, "Notes", notes, false, inner_cipher)?;
            }
        }
        ItemKind::Identity(id) => {
            write_entry_string(writer, "Passwowld:Type", "identity", false, inner_cipher)?;
            let pairs = [
                ("Passwowld:FullName", &id.full_name),
                ("Passwowld:Email", &id.email),
                ("Passwowld:Phone", &id.phone),
                ("Passwowld:Company", &id.company),
                ("Passwowld:BirthDate", &id.birth_date),
                ("Passwowld:AddressLine1", &id.address_line1),
                ("Passwowld:AddressLine2", &id.address_line2),
                ("Passwowld:City", &id.city),
                ("Passwowld:State", &id.state),
                ("Passwowld:PostalCode", &id.postal_code),
                ("Passwowld:Country", &id.country),
                ("Passwowld:PassportNumber", &id.passport_number),
                ("Passwowld:LicenseNumber", &id.license_number),
            ];
            for (k, v) in pairs {
                if let Some(val) = v {
                    write_entry_string(writer, k, val, false, inner_cipher)?;
                }
            }
            if let Some(notes) = &item.notes {
                write_entry_string(writer, "Notes", notes, false, inner_cipher)?;
            }
        }
        ItemKind::SshKey(ssh) => {
            write_entry_string(writer, "Passwowld:Type", "ssh_key", false, inner_cipher)?;
            write_entry_string(
                writer,
                "Passwowld:SshPrivateKey",
                &ssh.private_key_pem,
                true,
                inner_cipher,
            )?;
            write_entry_string(
                writer,
                "Passwowld:SshPublicKey",
                &ssh.public_key,
                false,
                inner_cipher,
            )?;
            if let Some(fp) = &ssh.fingerprint {
                write_entry_string(writer, "Passwowld:SshFingerprint", fp, false, inner_cipher)?;
            }
            if let Some(pp) = &ssh.passphrase {
                write_entry_string(writer, "Passwowld:SshPassphrase", pp, true, inner_cipher)?;
            }
            if let Some(notes) = &item.notes {
                write_entry_string(writer, "Notes", notes, false, inner_cipher)?;
            }
        }
        ItemKind::ApiCredential(api) => {
            write_entry_string(
                writer,
                "Passwowld:Type",
                "api_credential",
                false,
                inner_cipher,
            )?;
            if let Some(service) = &api.service {
                write_entry_string(writer, "Passwowld:ApiService", service, false, inner_cipher)?;
            }
            write_entry_string(writer, "Passwowld:ApiKey", &api.key, false, inner_cipher)?;
            if let Some(secret) = &api.secret {
                write_entry_string(writer, "Passwowld:ApiSecret", secret, true, inner_cipher)?;
            }
            if let Some(endpoint) = &api.endpoint {
                write_entry_string(
                    writer,
                    "Passwowld:ApiEndpoint",
                    endpoint,
                    false,
                    inner_cipher,
                )?;
            }
            if let Some(notes) = &item.notes {
                write_entry_string(writer, "Notes", notes, false, inner_cipher)?;
            }
        }
    }

    for field in &item.custom_fields {
        let protected = matches!(field.kind, CustomFieldKind::Hidden);
        write_entry_string(writer, &field.label, &field.value, protected, inner_cipher)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Entry")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    Ok(())
}

fn build_keepass_xml(
    vaults: &[VaultMetadata],
    items: &[Item],
    inner_cipher: &mut InnerCipher,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    writer
        .write_event(Event::Decl(BytesDecl::new(
            "1.0",
            Some("utf-8"),
            Some("yes"),
        )))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::Start(BytesStart::new("KeePassFile")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;

    writer
        .write_event(Event::Start(BytesStart::new("Meta")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    write_xml_text_elem(&mut writer, "Generator", "Passwowld")?;
    write_xml_text_elem(&mut writer, "DatabaseName", "Passwowld Export")?;
    writer
        .write_event(Event::End(BytesEnd::new("Meta")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;

    writer
        .write_event(Event::Start(BytesStart::new("Root")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::Start(BytesStart::new("Group")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    write_xml_text_elem(
        &mut writer,
        "UUID",
        &BASE64.encode(Uuid::now_v7().as_bytes()),
    )?;
    write_xml_text_elem(&mut writer, "Name", "Passwowld")?;

    let mut grouped: HashMap<Uuid, Vec<&Item>> = HashMap::new();
    for item in items {
        grouped.entry(item.vault_id).or_default().push(item);
    }

    for vault in vaults {
        let vault_items = grouped.remove(&vault.id).unwrap_or_default();
        writer
            .write_event(Event::Start(BytesStart::new("Group")))
            .map_err(|e| VaultError::Xml(e.to_string()))?;
        write_xml_text_elem(&mut writer, "UUID", &BASE64.encode(vault.id.as_bytes()))?;
        write_xml_text_elem(&mut writer, "Name", &vault.name)?;
        for item in vault_items {
            write_item_entry(&mut writer, item, inner_cipher)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("Group")))
            .map_err(|e| VaultError::Xml(e.to_string()))?;
    }

    // Any items whose vault_id was not listed in `vaults`.
    for (_, orphan_items) in grouped {
        for item in orphan_items {
            write_item_entry(&mut writer, item, inner_cipher)?;
        }
    }

    writer
        .write_event(Event::End(BytesEnd::new("Group")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("Root")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("KeePassFile")))
        .map_err(|e| VaultError::Xml(e.to_string()))?;

    Ok(Zeroizing::new(writer.into_inner().into_inner()))
}

fn write_header_field_v4(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

/// Exports vaults and items into a KeePass KDBX v4 database using secure default Argon2id parameters.
pub fn export_kdbx(
    vaults: &[VaultMetadata],
    items: &[Item],
    master_password: &str,
) -> Result<Vec<u8>, VaultError> {
    export_kdbx_with_params(vaults, items, master_password, KdbxExportParams::default())
}

/// Exports vaults and items into a KeePass KDBX v4 database (ChaCha20 outer cipher, GZip,
/// Argon2id KDF, ChaCha20 inner random stream, HMAC-SHA256 authenticated header and blocks).
pub fn export_kdbx_with_params(
    vaults: &[VaultMetadata],
    items: &[Item],
    master_password: &str,
    params: KdbxExportParams,
) -> Result<Vec<u8>, VaultError> {
    let mut master_seed = [0u8; 32];
    let mut kdf_salt = [0u8; 32];
    let mut encryption_iv = [0u8; 12];
    let mut inner_stream_key = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut master_seed);
    OsRng.fill_bytes(&mut kdf_salt);
    OsRng.fill_bytes(&mut encryption_iv);
    OsRng.fill_bytes(inner_stream_key.as_mut());

    let kdf_vd = build_argon2id_vd(&kdf_salt, params);
    let parsed_vd = parse_variant_dictionary(&kdf_vd)?;
    let composite_key = compute_composite_key(master_password);
    let transformed_key =
        transform_key_argon2(&composite_key, Argon2Algorithm::Argon2id, &parsed_vd)?;
    let cipher_key = Zeroizing::new(sha256_bytes(&[&master_seed, transformed_key.as_slice()]));
    let hmac_key_64 = sha512_bytes(&[&master_seed, transformed_key.as_slice(), &[0x01]]);

    // Build outer header.
    let mut out = Vec::new();
    out.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    out.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    out.extend_from_slice(&KDBX_VERSION_4_0.to_le_bytes());
    write_header_field_v4(&mut out, 2, &CIPHER_CHACHA20_UUID);
    write_header_field_v4(&mut out, 3, &COMPRESSION_GZIP.to_le_bytes());
    write_header_field_v4(&mut out, 4, &master_seed);
    write_header_field_v4(&mut out, 7, &encryption_iv);
    write_header_field_v4(&mut out, 11, &kdf_vd);
    write_header_field_v4(&mut out, 0, &[]);

    let header_sha256 = sha256_bytes(&[&out]);
    let header_hmac_key = compute_block_hmac_key(&hmac_key_64, u64::MAX);
    let header_hmac = compute_hmac_sha256(header_hmac_key.as_slice(), &[&out])?;
    out.extend_from_slice(&header_sha256);
    out.extend_from_slice(&header_hmac);

    // Build inner header + XML.
    let mut inner_cipher = InnerCipher::new(INNER_STREAM_CHACHA20, inner_stream_key.as_slice())?;
    let xml = build_keepass_xml(vaults, items, &mut inner_cipher)?;

    let mut inner_plain = Zeroizing::new(Vec::with_capacity(xml.len() + 128));
    write_header_field_v4(&mut inner_plain, 1, &INNER_STREAM_CHACHA20.to_le_bytes());
    write_header_field_v4(&mut inner_plain, 2, inner_stream_key.as_slice());
    write_header_field_v4(&mut inner_plain, 0, &[]);
    inner_plain.extend_from_slice(xml.as_slice());

    // GZip compress.
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, inner_plain.as_slice())
        .map_err(|e| VaultError::InvalidBackupFormat(format!("GZip compress failed: {e}")))?;
    let mut encrypted = Zeroizing::new(
        encoder
            .finish()
            .map_err(|e| VaultError::InvalidBackupFormat(format!("GZip finalize failed: {e}")))?,
    );

    // ChaCha20 encrypt.
    let mut outer_cipher = ChaCha20::new_from_slices(cipher_key.as_slice(), &encryption_iv)
        .map_err(|e| VaultError::InvalidBackupFormat(format!("ChaCha20 init failed: {e}")))?;
    outer_cipher.apply_keystream(encrypted.as_mut());

    // Write HMAC block stream.
    let mut block_index = 0u64;
    for chunk in encrypted.chunks(HMAC_BLOCK_SIZE) {
        let block_key = compute_block_hmac_key(&hmac_key_64, block_index);
        let idx_le = block_index.to_le_bytes();
        let len_le = (chunk.len() as u32).to_le_bytes();
        let mac = compute_hmac_sha256(block_key.as_slice(), &[&idx_le, &len_le, chunk])?;
        out.extend_from_slice(&mac);
        out.extend_from_slice(&len_le);
        out.extend_from_slice(chunk);
        block_index = block_index.saturating_add(1);
    }
    // Terminating empty block.
    let term_key = compute_block_hmac_key(&hmac_key_64, block_index);
    let idx_le = block_index.to_le_bytes();
    let zero_len = 0u32.to_le_bytes();
    let term_mac = compute_hmac_sha256(term_key.as_slice(), &[&idx_le, &zero_len, &[]])?;
    out.extend_from_slice(&term_mac);
    out.extend_from_slice(&zero_len);

    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::model::ImportFormat;
    use aes::cipher::BlockEncryptMut;

    fn sample_vault_and_items() -> (Vec<VaultMetadata>, Vec<Item>) {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let vault = VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            name: "Personal".to_owned(),
            icon: None,
            color: None,
            created_at: now,
            updated_at: now,
        };
        let login = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "GitHub".to_owned(),
            favorite: true,
            tags: vec!["dev".to_owned(), "code".to_owned()],
            notes: Some("My GitHub notes\nline 2".to_owned()),
            custom_fields: vec![CustomField {
                id: Uuid::now_v7(),
                label: "RecoveryCode".to_owned(),
                value: "REC-9999".to_owned(),
                kind: CustomFieldKind::Hidden,
            }],
            kind: ItemKind::Login(LoginData {
                username: Some("octocat".to_owned()),
                email: Some("octo@example.com".to_owned()),
                password: Some("S3cr3t!Pass<>&\"".to_owned()),
                urls: vec![
                    UrlEntry {
                        uri: "https://github.com/login".to_owned(),
                        match_mode: UrlMatchMode::BaseDomain,
                    },
                    UrlEntry {
                        uri: "https://api.github.com".to_owned(),
                        match_mode: UrlMatchMode::Host,
                    },
                ],
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_owned(),
                    algorithm: TotpAlgorithm::Sha1,
                    digits: 6,
                    period: 30,
                }),
                passkeys: vec![],
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let note = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "Wi-Fi Note".to_owned(),
            favorite: false,
            tags: vec!["home".to_owned()],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::SecureNote(SecureNoteData {
                body_markdown: "# Router\nSSID: HomeNet".to_owned(),
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let card = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "Main Card".to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Card(CardData {
                cardholder_name: Some("Alice".to_owned()),
                number: Some("4111111111111111".to_owned()),
                exp_month: Some(12),
                exp_year: Some(2030),
                cvv: Some("456".to_owned()),
                brand: Some("Visa".to_owned()),
                pin: Some("1234".to_owned()),
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let identity = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "Alice ID".to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Identity(IdentityData {
                full_name: Some("Alice Example".to_owned()),
                email: Some("alice@example.com".to_owned()),
                phone: Some("+81-90-0000-0000".to_owned()),
                company: None,
                birth_date: Some("1995-01-02".to_owned()),
                address_line1: Some("1-2-3 Shibuya".to_owned()),
                address_line2: None,
                city: Some("Tokyo".to_owned()),
                state: None,
                postal_code: Some("150-0001".to_owned()),
                country: Some("JP".to_owned()),
                passport_number: Some("TZ1234567".to_owned()),
                license_number: None,
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let ssh = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "Prod SSH".to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::SshKey(SshKeyData {
                private_key_pem:
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----"
                        .to_owned(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake alice@host".to_owned(),
                fingerprint: Some("SHA256:fake".to_owned()),
                passphrase: Some("ssh-pass".to_owned()),
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let api = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: vault.id,
            title: "Stripe API".to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::ApiCredential(ApiCredentialData {
                service: Some("Stripe".to_owned()),
                key: "pk_live_123".to_owned(),
                secret: Some("sk_live_456".to_owned()),
                endpoint: Some("https://api.stripe.com".to_owned()),
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        (vec![vault], vec![login, note, card, identity, ssh, api])
    }

    #[test]
    fn kdbx_v4_export_import_roundtrip_all_item_types() {
        let (vaults, items) = sample_vault_and_items();
        let bytes = export_kdbx_with_params(
            &vaults,
            &items,
            "correct horse battery staple",
            KdbxExportParams::fast_for_tests(),
        )
        .unwrap();

        let imported = crate::import_export::import_bytes(
            ImportFormat::KeePassKdbx,
            &bytes,
            Some("correct horse battery staple"),
        )
        .unwrap();

        assert_eq!(imported.vaults.len(), 1);
        assert_eq!(imported.vaults[0].name, "Personal");
        assert_eq!(imported.items.len(), 6);
        assert_eq!(imported.skipped, 0);

        let by_title = |title: &str| {
            imported
                .items
                .iter()
                .find(|i| i.title == title)
                .expect("item missing")
        };

        let gh = by_title("GitHub");
        assert!(gh.favorite);
        assert_eq!(gh.tags, vec!["dev", "code"]);
        assert_eq!(gh.notes.as_deref(), Some("My GitHub notes\nline 2"));
        assert_eq!(gh.custom_fields.len(), 1);
        assert_eq!(gh.custom_fields[0].label, "RecoveryCode");
        assert_eq!(gh.custom_fields[0].value, "REC-9999");
        assert_eq!(gh.custom_fields[0].kind, CustomFieldKind::Hidden);
        match &gh.kind {
            ItemKind::Login(l) => {
                assert_eq!(l.username.as_deref(), Some("octocat"));
                assert_eq!(l.email.as_deref(), Some("octo@example.com"));
                assert_eq!(l.password.as_deref(), Some("S3cr3t!Pass<>&\""));
                assert_eq!(l.urls.len(), 2);
                assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
            }
            other => {
                unreachable!("expected Login, got {other:?}")
            }
        }

        assert!(matches!(
            by_title("Wi-Fi Note").kind,
            ItemKind::SecureNote(_)
        ));
        assert!(matches!(by_title("Main Card").kind, ItemKind::Card(_)));
        assert!(matches!(by_title("Alice ID").kind, ItemKind::Identity(_)));
        assert!(matches!(by_title("Prod SSH").kind, ItemKind::SshKey(_)));
        assert!(matches!(
            by_title("Stripe API").kind,
            ItemKind::ApiCredential(_)
        ));
    }

    #[test]
    fn kdbx_v4_rejects_wrong_password_and_tampered_bytes() {
        let (vaults, items) = sample_vault_and_items();
        let bytes = export_kdbx_with_params(
            &vaults,
            &items,
            "right-password",
            KdbxExportParams::fast_for_tests(),
        )
        .unwrap();

        assert!(matches!(
            import_kdbx(&bytes, "wrong-password"),
            Err(VaultError::WrongPassword)
        ));

        // Tamper a byte near the end (HMAC block stream payload).
        let mut tampered_payload = bytes.clone();
        let idx = tampered_payload.len() - 10;
        tampered_payload[idx] ^= 0xFF;
        assert!(import_kdbx(&tampered_payload, "right-password").is_err());

        // Tamper a header byte.
        let mut tampered_header = bytes;
        tampered_header[20] ^= 0x01;
        assert!(import_kdbx(&tampered_header, "right-password").is_err());
    }

    fn write_header_field_v3(out: &mut Vec<u8>, id: u8, data: &[u8]) {
        out.push(id);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
    }

    fn build_kdbx_v31_fixture(password: &str) -> Vec<u8> {
        let master_seed = [0x11u8; 32];
        let transform_seed = [0x22u8; 32];
        let transform_rounds = 10u64;
        let encryption_iv = [0x33u8; 16];
        let inner_stream_key = [0x44u8; 32];
        let stream_start_bytes = [0x55u8; 32];

        let mut out = Vec::new();
        out.extend_from_slice(&KDBX_SIG1.to_le_bytes());
        out.extend_from_slice(&KDBX_SIG2.to_le_bytes());
        out.extend_from_slice(&0x0003_0001u32.to_le_bytes());
        write_header_field_v3(&mut out, 2, &CIPHER_AES256_CBC_UUID);
        write_header_field_v3(&mut out, 3, &COMPRESSION_GZIP.to_le_bytes());
        write_header_field_v3(&mut out, 4, &master_seed);
        write_header_field_v3(&mut out, 5, &transform_seed);
        write_header_field_v3(&mut out, 6, &transform_rounds.to_le_bytes());
        write_header_field_v3(&mut out, 7, &encryption_iv);
        write_header_field_v3(&mut out, 8, &inner_stream_key);
        write_header_field_v3(&mut out, 9, &stream_start_bytes);
        write_header_field_v3(&mut out, 10, &INNER_STREAM_SALSA20.to_le_bytes());
        write_header_field_v3(&mut out, 0, &[]);

        // Encrypt protected values sequentially with Salsa20 inner stream.
        let mut inner = InnerCipher::new(INNER_STREAM_SALSA20, &inner_stream_key).unwrap();
        let mut enc_pw = b"LegacyV3Pass!".to_vec();
        inner.apply_keystream(&mut enc_pw);
        let mut enc_otp =
            b"otpauth://totp/Legacy:bob?secret=JBSWY3DPEHPK3PXP&issuer=Legacy".to_vec();
        inner.apply_keystream(&mut enc_otp);
        let mut enc_custom = b"secret-attr".to_vec();
        inner.apply_keystream(&mut enc_custom);

        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Root>
    <Group>
      <Name>MyDB</Name>
      <Group>
        <Name>Work</Name>
        <Group>
          <Name>Cloud</Name>
          <Entry>
            <String><Key>Title</Key><Value>Legacy Entry</Value></String>
            <String><Key>UserName</Key><Value>bob</Value></String>
            <String><Key>Password</Key><Value Protected="True">{}</Value></String>
            <String><Key>URL</Key><Value>https://cloud.example.com</Value></String>
            <String><Key>Notes</Key><Value>Imported from v3.1</Value></String>
            <String><Key>otp</Key><Value Protected="True">{}</Value></String>
            <String><Key>ApiToken</Key><Value Protected="True">{}</Value></String>
          </Entry>
        </Group>
      </Group>
      <Group>
        <Name>Recycle Bin</Name>
        <Entry>
          <String><Key>Title</Key><Value>Deleted Entry</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#,
            BASE64.encode(&enc_pw),
            BASE64.encode(&enc_otp),
            BASE64.encode(&enc_custom),
        );

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut gz, xml.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();

        let mut plain_stream = Vec::new();
        plain_stream.extend_from_slice(&stream_start_bytes);
        // Block 0
        plain_stream.extend_from_slice(&0u32.to_le_bytes());
        plain_stream.extend_from_slice(&sha256_bytes(&[&compressed]));
        plain_stream.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        plain_stream.extend_from_slice(&compressed);
        // Terminating block 1
        plain_stream.extend_from_slice(&1u32.to_le_bytes());
        plain_stream.extend_from_slice(&[0u8; 32]);
        plain_stream.extend_from_slice(&0u32.to_le_bytes());

        let composite = compute_composite_key(password);
        let transformed = transform_key_aes(&composite, &transform_seed, transform_rounds).unwrap();
        let cipher_key = sha256_bytes(&[&master_seed, transformed.as_slice()]);
        let encryptor =
            cbc::Encryptor::<Aes256>::new_from_slices(&cipher_key, &encryption_iv).unwrap();
        let msg_len = plain_stream.len();
        let mut ct_buf = plain_stream;
        ct_buf.resize(msg_len + 16, 0u8);
        let ct_len = encryptor
            .encrypt_padded_mut::<Pkcs7>(&mut ct_buf, msg_len)
            .unwrap()
            .len();
        ct_buf.truncate(ct_len);
        out.extend_from_slice(&ct_buf);
        out
    }

    #[test]
    fn imports_authentic_kdbx_v31_aes_salsa20_gzip_and_skips_recycle_bin() {
        let kdbx3 = build_kdbx_v31_fixture("v3-master");
        let imported = import_kdbx(&kdbx3, "v3-master").unwrap();

        assert_eq!(imported.vaults.len(), 1);
        assert_eq!(imported.vaults[0].name, "Work");
        assert_eq!(imported.items.len(), 1);
        assert_eq!(imported.skipped, 1);
        assert_eq!(imported.warnings.len(), 1);

        let item = &imported.items[0];
        assert_eq!(item.title, "Legacy Entry");
        assert_eq!(item.tags, vec!["Cloud"]);
        assert_eq!(item.notes.as_deref(), Some("Imported from v3.1"));
        assert_eq!(item.custom_fields.len(), 1);
        assert_eq!(item.custom_fields[0].label, "ApiToken");
        assert_eq!(item.custom_fields[0].value, "secret-attr");
        assert_eq!(item.custom_fields[0].kind, CustomFieldKind::Hidden);

        match &item.kind {
            ItemKind::Login(l) => {
                assert_eq!(l.username.as_deref(), Some("bob"));
                assert_eq!(l.password.as_deref(), Some("LegacyV3Pass!"));
                assert_eq!(l.urls[0].uri, "https://cloud.example.com");
                assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
            }
            other => {
                unreachable!("expected Login, got {other:?}")
            }
        }

        assert!(matches!(
            import_kdbx(&kdbx3, "wrong"),
            Err(VaultError::WrongPassword)
        ));
    }
}
