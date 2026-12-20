//! WebAuthn / FIDO2 Passkey engine (CBOR + COSE `ES256` and `EdDSA`).
//!
//! Implements credential creation (`webauthn.create`), assertion signing
//! (`webauthn.get`), and full cryptographic verification for both P-256 ECDSA
//! (`COSE -7`) and Ed25519 (`COSE -8`).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL};
use ciborium::Value as CborValue;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::model::{PasskeyAlgorithm, PasskeyCredential};

/// COSE algorithm identifier for ES256 (ECDSA w/ SHA-256 on P-256).
pub const COSE_ALG_ES256: i32 = -7;
/// COSE algorithm identifier for EdDSA (Ed25519).
pub const COSE_ALG_EDDSA: i32 = -8;

const COSE_KTY_OKP: i64 = 1;
const COSE_KTY_EC2: i64 = 2;
const COSE_CRV_P256: i64 = 1;
const COSE_CRV_ED25519: i64 = 6;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

const CREDENTIAL_ID_LEN: usize = 32;
const MAX_USER_HANDLE_LEN: usize = 64;
const MIN_AUTH_DATA_LEN: usize = 37; // rpIdHash(32) + flags(1) + signCount(4)

/// Passwowld AAGUID (16 zero bytes, standard for `"fmt": "none"` software authenticators).
pub const PASSWOWLD_AAGUID: [u8; 16] = [0u8; 16];

/// RFC 8410 Ed25519 PKCS#8 v1 DER prefix (16 bytes) followed by 32-byte private seed.
const ED25519_PKCS8_V1_PREFIX: &[u8; 16] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 Ed25519 SubjectPublicKeyInfo (SPKI) DER prefix (12 bytes) followed by 32-byte public key.
const ED25519_SPKI_PREFIX: &[u8; 12] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Request parameters for creating a new WebAuthn passkey credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreateRequest {
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: Option<String>,
    pub user_handle_b64url: String,
    #[serde(default)]
    pub user_name: Option<String>,
    pub challenge_b64url: String,
    pub origin: String,
    #[serde(default = "default_passkey_algorithm")]
    pub algorithm: PasskeyAlgorithm,
    #[serde(default = "default_true")]
    pub user_verified: bool,
}

const fn default_passkey_algorithm() -> PasskeyAlgorithm {
    PasskeyAlgorithm::ES256
}

const fn default_true() -> bool {
    true
}

/// Output of creating a WebAuthn passkey credential (`navigator.credentials.create`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreateResult {
    pub passkey: PasskeyCredential,
    pub credential_id_b64url: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
    pub authenticator_data_b64url: String,
    pub public_key_spki_b64url: String,
    pub cose_algorithm: i32,
}

impl Zeroize for PasskeyCreateResult {
    fn zeroize(&mut self) {
        self.passkey.private_key_pkcs8.zeroize();
    }
}

impl Drop for PasskeyCreateResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PasskeyCreateResult {}

impl fmt::Debug for PasskeyCreateResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyCreateResult")
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("rp_id", &self.passkey.rp_id)
            .field("algorithm", &self.passkey.algorithm)
            .field("cose_algorithm", &self.cose_algorithm)
            .field("private_key_pkcs8", &"[REDACTED]")
            .finish()
    }
}

/// Request parameters for signing a WebAuthn assertion (`navigator.credentials.get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionRequest {
    pub rp_id: String,
    pub challenge_b64url: String,
    pub origin: String,
    #[serde(default = "default_true")]
    pub user_verified: bool,
}

/// Output of signing a WebAuthn assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionResult {
    pub credential_id_b64url: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: String,
    pub new_sign_count: u32,
}

/// Decoded COSE public key supported by Passwowld.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CosePublicKey {
    Es256 { x: [u8; 32], y: [u8; 32] },
    EdDsa { x: [u8; 32] },
}

#[derive(Debug, Serialize, Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

/// Maps a [`PasskeyAlgorithm`] to its numeric COSE algorithm identifier.
#[must_use]
pub const fn cose_algorithm_id(algorithm: PasskeyAlgorithm) -> i32 {
    match algorithm {
        PasskeyAlgorithm::ES256 => COSE_ALG_ES256,
        PasskeyAlgorithm::EdDSA => COSE_ALG_EDDSA,
    }
}

/// Checks whether `origin` is valid for the given WebAuthn `rp_id`.
///
/// Requires `https` (or `http` strictly for `localhost` / loopback), and the
/// origin host must equal `rp_id` or be a subdomain of `rp_id` (case-insensitive).
#[must_use]
pub fn is_origin_valid_for_rp_id(origin: &str, rp_id: &str) -> bool {
    let rp_id = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp_id.is_empty() || rp_id.contains('/') || rp_id.contains(':') {
        return false;
    }
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let scheme_ok = match parsed.scheme() {
        "https" => true,
        "http" => host == "localhost" || host == "127.0.0.1",
        _ => false,
    };
    if !scheme_ok {
        return false;
    }
    if host == rp_id {
        return true;
    }
    host.len() > rp_id.len()
        && host.ends_with(&rp_id)
        && host.as_bytes()[host.len() - rp_id.len() - 1] == b'.'
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn decode_b64url(input: &str, field_name: &str) -> Result<Vec<u8>, VaultError> {
    let trimmed = input.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return Err(VaultError::Passkey(format!(
            "{field_name} must not be empty"
        )));
    }
    BASE64URL
        .decode(trimmed.as_bytes())
        .map_err(|e| VaultError::Passkey(format!("invalid base64url in {field_name}: {e}")))
}

fn encode_ed25519_pkcs8(seed: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + 32));
    der.extend_from_slice(ED25519_PKCS8_V1_PREFIX);
    der.extend_from_slice(seed);
    der
}

fn decode_ed25519_pkcs8(der: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    // Standard RFC 8410 PKCS#8 v1 (48 bytes)
    if der.len() == 48 && der[..16] == *ED25519_PKCS8_V1_PREFIX {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&der[16..48]);
        return Ok(seed);
    }
    // RFC 8410 PKCS#8 v2 (83 bytes) starts with version 1 and contains the same AlgId + inner OCTET STRING.
    if der.len() == 83
        && der[0..16]
            == [
                0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ]
    {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&der[16..48]);
        return Ok(seed);
    }
    // Also accept raw 32-byte seed fallback? No — reject malformed PKCS#8 strictly.
    Err(VaultError::Passkey(
        "invalid Ed25519 PKCS#8 DER private key".to_owned(),
    ))
}

fn encode_ed25519_spki(public_key: &[u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    der.extend_from_slice(ED25519_SPKI_PREFIX);
    der.extend_from_slice(public_key);
    der
}

fn cbor_encode(value: &CborValue) -> Result<Vec<u8>, VaultError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|e| VaultError::Passkey(format!("CBOR encoding failed: {e}")))?;
    Ok(buf)
}

fn cbor_decode(bytes: &[u8]) -> Result<CborValue, VaultError> {
    ciborium::from_reader(bytes)
        .map_err(|e| VaultError::Passkey(format!("CBOR decoding failed: {e}")))
}

/// Encodes a COSE_Key CBOR map in canonical CTAP2/RFC 8949 key order:
/// `1` (kty), `3` (alg), `-1` (crv), `-2` (x), `-3` (y).
fn encode_cose_es256(x: [u8; 32], y: [u8; 32]) -> Result<Vec<u8>, VaultError> {
    let map = CborValue::Map(vec![
        (
            CborValue::Integer(1.into()),
            CborValue::Integer(COSE_KTY_EC2.into()),
        ),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer(COSE_ALG_ES256.into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(COSE_CRV_P256.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(x.to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(y.to_vec()),
        ),
    ]);
    cbor_encode(&map)
}

/// Encodes a COSE_Key CBOR map for Ed25519 (OKP / EdDSA) in canonical key order.
fn encode_cose_eddsa(x: [u8; 32]) -> Result<Vec<u8>, VaultError> {
    let map = CborValue::Map(vec![
        (
            CborValue::Integer(1.into()),
            CborValue::Integer(COSE_KTY_OKP.into()),
        ),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer(COSE_ALG_EDDSA.into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(COSE_CRV_ED25519.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(x.to_vec()),
        ),
    ]);
    cbor_encode(&map)
}

fn map_get_int(entries: &[(CborValue, CborValue)], key: i64) -> Option<&CborValue> {
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Integer(i) => {
            let n: i128 = (*i).into();
            if n == i128::from(key) { Some(v) } else { None }
        }
        _ => None,
    })
}

fn map_get_text<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn value_as_i64(val: &CborValue) -> Option<i64> {
    match val {
        CborValue::Integer(i) => {
            let n: i128 = (*i).into();
            i64::try_from(n).ok()
        }
        _ => None,
    }
}

fn value_as_coord32(val: &CborValue, label: &str) -> Result<[u8; 32], VaultError> {
    let CborValue::Bytes(bytes) = val else {
        return Err(VaultError::Passkey(format!(
            "COSE key field '{label}' must be a byte string"
        )));
    };
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        VaultError::Passkey(format!(
            "COSE key field '{label}' must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(arr)
}

/// Decodes a CBOR-encoded COSE public key (`ES256` or `EdDSA`).
pub fn decode_cose_public_key(bytes: &[u8]) -> Result<CosePublicKey, VaultError> {
    let value = cbor_decode(bytes)?;
    let CborValue::Map(entries) = value else {
        return Err(VaultError::Passkey(
            "COSE public key must be a CBOR map".to_owned(),
        ));
    };
    let kty = map_get_int(&entries, 1)
        .and_then(value_as_i64)
        .ok_or_else(|| VaultError::Passkey("COSE key missing integer kty (1)".to_owned()))?;
    let alg = map_get_int(&entries, 3)
        .and_then(value_as_i64)
        .ok_or_else(|| VaultError::Passkey("COSE key missing integer alg (3)".to_owned()))?;
    let crv = map_get_int(&entries, -1)
        .and_then(value_as_i64)
        .ok_or_else(|| VaultError::Passkey("COSE key missing integer crv (-1)".to_owned()))?;

    match (kty, alg, crv) {
        (COSE_KTY_EC2, alg_val, COSE_CRV_P256) if alg_val == i64::from(COSE_ALG_ES256) => {
            let x_val = map_get_int(&entries, -2)
                .ok_or_else(|| VaultError::Passkey("ES256 COSE key missing x (-2)".to_owned()))?;
            let y_val = map_get_int(&entries, -3)
                .ok_or_else(|| VaultError::Passkey("ES256 COSE key missing y (-3)".to_owned()))?;
            Ok(CosePublicKey::Es256 {
                x: value_as_coord32(x_val, "x")?,
                y: value_as_coord32(y_val, "y")?,
            })
        }
        (COSE_KTY_OKP, alg_val, COSE_CRV_ED25519) if alg_val == i64::from(COSE_ALG_EDDSA) => {
            let x_val = map_get_int(&entries, -2)
                .ok_or_else(|| VaultError::Passkey("EdDSA COSE key missing x (-2)".to_owned()))?;
            Ok(CosePublicKey::EdDsa {
                x: value_as_coord32(x_val, "x")?,
            })
        }
        _ => Err(VaultError::Passkey(format!(
            "unsupported COSE key parameters: kty={kty}, alg={alg}, crv={crv}"
        ))),
    }
}

/// Extracts the raw COSE public key CBOR bytes from a WebAuthn `attestationObject` CBOR payload.
pub fn extract_cose_key_from_attestation(attestation_object: &[u8]) -> Result<Vec<u8>, VaultError> {
    let value = cbor_decode(attestation_object)?;
    let CborValue::Map(entries) = value else {
        return Err(VaultError::Passkey(
            "attestationObject must be a CBOR map".to_owned(),
        ));
    };
    let Some(CborValue::Bytes(auth_data)) = map_get_text(&entries, "authData") else {
        return Err(VaultError::Passkey(
            "attestationObject missing 'authData' bytes".to_owned(),
        ));
    };
    if auth_data.len() < MIN_AUTH_DATA_LEN + 18 {
        return Err(VaultError::Passkey(
            "attestation authData is truncated".to_owned(),
        ));
    }
    let flags = auth_data[32];
    if flags & FLAG_AT == 0 {
        return Err(VaultError::Passkey(
            "attestation authData missing AT (attested credential data) flag".to_owned(),
        ));
    }
    let cred_id_len_offset = MIN_AUTH_DATA_LEN + 16; // skip aaguid(16)
    let cred_id_len = u16::from_be_bytes([
        auth_data[cred_id_len_offset],
        auth_data[cred_id_len_offset + 1],
    ]) as usize;
    let cose_offset = cred_id_len_offset + 2 + cred_id_len;
    if cose_offset >= auth_data.len() {
        return Err(VaultError::Passkey(
            "attestation authData truncated before COSE public key".to_owned(),
        ));
    }
    Ok(auth_data[cose_offset..].to_vec())
}

/// Builds a WebAuthn registration attestation credential and stores its PKCS#8 private key
/// in a [`PasskeyCredential`].
pub fn create_passkey(req: &PasskeyCreateRequest) -> Result<PasskeyCreateResult, VaultError> {
    let rp_id = req.rp_id.trim().to_ascii_lowercase();
    if rp_id.is_empty() {
        return Err(VaultError::Passkey("rp_id must not be empty".to_owned()));
    }
    if !is_origin_valid_for_rp_id(&req.origin, &rp_id) {
        return Err(VaultError::PasskeyRpIdMismatch {
            expected: rp_id,
            actual: req.origin.clone(),
        });
    }
    let _challenge = decode_b64url(&req.challenge_b64url, "challenge_b64url")?;
    let user_handle_bytes = decode_b64url(&req.user_handle_b64url, "user_handle_b64url")?;
    if user_handle_bytes.len() > MAX_USER_HANDLE_LEN {
        return Err(VaultError::Passkey(format!(
            "user_handle exceeds {MAX_USER_HANDLE_LEN} bytes"
        )));
    }
    let canonical_challenge = req.challenge_b64url.trim().trim_end_matches('=').to_owned();
    let canonical_user_handle = BASE64URL.encode(&user_handle_bytes);

    let mut cred_id = [0u8; CREDENTIAL_ID_LEN];
    OsRng.fill_bytes(&mut cred_id);
    let credential_id_b64url = BASE64URL.encode(cred_id);

    let (private_key_pkcs8_der, public_key_spki_der, cose_key_bytes) = match req.algorithm {
        PasskeyAlgorithm::ES256 => {
            let signing_key = P256SigningKey::random(&mut OsRng);
            let pkcs8 = signing_key
                .to_pkcs8_der()
                .map_err(|e| VaultError::Passkey(format!("ES256 PKCS#8 encode failed: {e}")))?;
            let verifying_key = signing_key.verifying_key();
            let spki = verifying_key
                .to_public_key_der()
                .map_err(|e| VaultError::Passkey(format!("ES256 SPKI encode failed: {e}")))?;
            let point = verifying_key.to_encoded_point(false);
            let x_slice = point
                .x()
                .ok_or_else(|| VaultError::Passkey("ES256 point missing x".to_owned()))?;
            let y_slice = point
                .y()
                .ok_or_else(|| VaultError::Passkey("ES256 point missing y".to_owned()))?;
            let x: [u8; 32] = x_slice.as_slice().try_into().map_err(|_| {
                VaultError::Passkey("ES256 x coordinate is not 32 bytes".to_owned())
            })?;
            let y: [u8; 32] = y_slice.as_slice().try_into().map_err(|_| {
                VaultError::Passkey("ES256 y coordinate is not 32 bytes".to_owned())
            })?;
            let cose = encode_cose_es256(x, y)?;
            (
                Zeroizing::new(pkcs8.as_bytes().to_vec()),
                spki.as_bytes().to_vec(),
                cose,
            )
        }
        PasskeyAlgorithm::EdDSA => {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let signing_key = Ed25519SigningKey::from_bytes(&seed);
            let verifying_bytes = signing_key.verifying_key().to_bytes();
            let pkcs8 = encode_ed25519_pkcs8(&seed);
            let spki = encode_ed25519_spki(&verifying_bytes);
            let cose = encode_cose_eddsa(verifying_bytes)?;
            (pkcs8, spki, cose)
        }
    };

    let client_data = ClientData {
        kind: "webauthn.create".to_owned(),
        challenge: canonical_challenge,
        origin: req.origin.clone(),
        cross_origin: false,
    };
    let client_data_json = serde_json::to_vec(&client_data)?;

    let rp_id_hash = sha256(rp_id.as_bytes());
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT;
    if req.user_verified {
        flags |= FLAG_UV;
    }

    let mut auth_data = Vec::with_capacity(
        32 + 1 + 4 + PASSWOWLD_AAGUID.len() + 2 + cred_id.len() + cose_key_bytes.len(),
    );
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&PASSWOWLD_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key_bytes);

    // Canonical key order: "fmt" (3), "attStmt" (7), "authData" (8).
    let attestation_map = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_owned()),
            CborValue::Text("none".to_owned()),
        ),
        (
            CborValue::Text("attStmt".to_owned()),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text("authData".to_owned()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    let attestation_object = cbor_encode(&attestation_map)?;

    let private_key_pkcs8 = BASE64.encode(private_key_pkcs8_der.as_slice());
    let passkey = PasskeyCredential {
        credential_id: credential_id_b64url.clone(),
        rp_id,
        rp_name: req.rp_name.clone(),
        user_handle: canonical_user_handle,
        user_name: req.user_name.clone(),
        algorithm: req.algorithm,
        private_key_pkcs8,
        sign_count: 0,
        created_at: OffsetDateTime::now_utc(),
    };

    Ok(PasskeyCreateResult {
        passkey,
        credential_id_b64url,
        client_data_json_b64url: BASE64URL.encode(&client_data_json),
        attestation_object_b64url: BASE64URL.encode(&attestation_object),
        authenticator_data_b64url: BASE64URL.encode(&auth_data),
        public_key_spki_b64url: BASE64URL.encode(&public_key_spki_der),
        cose_algorithm: cose_algorithm_id(req.algorithm),
    })
}

/// Signs a WebAuthn assertion (`navigator.credentials.get`) using an existing [`PasskeyCredential`].
///
/// Rejects RP ID mismatch and origin mismatch. Increments `passkey.sign_count` only after signing succeeds.
pub fn sign_assertion(
    passkey: &mut PasskeyCredential,
    req: &PasskeyAssertionRequest,
) -> Result<PasskeyAssertionResult, VaultError> {
    let expected_rp_id = passkey.rp_id.trim().to_ascii_lowercase();
    let req_rp_id = req.rp_id.trim().to_ascii_lowercase();
    if expected_rp_id.is_empty() || expected_rp_id != req_rp_id {
        return Err(VaultError::PasskeyRpIdMismatch {
            expected: expected_rp_id,
            actual: req.rp_id.clone(),
        });
    }
    if !is_origin_valid_for_rp_id(&req.origin, &req_rp_id) {
        return Err(VaultError::PasskeyRpIdMismatch {
            expected: req_rp_id,
            actual: req.origin.clone(),
        });
    }
    let _challenge = decode_b64url(&req.challenge_b64url, "challenge_b64url")?;
    let canonical_challenge = req.challenge_b64url.trim().trim_end_matches('=').to_owned();

    let pkcs8_der = Zeroizing::new(
        BASE64
            .decode(passkey.private_key_pkcs8.trim().as_bytes())
            .map_err(|e| VaultError::Passkey(format!("invalid private_key_pkcs8 base64: {e}")))?,
    );

    let new_sign_count = passkey.sign_count.saturating_add(1);
    let client_data = ClientData {
        kind: "webauthn.get".to_owned(),
        challenge: canonical_challenge,
        origin: req.origin.clone(),
        cross_origin: false,
    };
    let client_data_json = serde_json::to_vec(&client_data)?;
    let client_data_hash = sha256(&client_data_json);

    let rp_id_hash = sha256(req_rp_id.as_bytes());
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS;
    if req.user_verified {
        flags |= FLAG_UV;
    }

    let mut auth_data = Vec::with_capacity(MIN_AUTH_DATA_LEN);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&new_sign_count.to_be_bytes());

    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let signature_bytes: Vec<u8> = match passkey.algorithm {
        PasskeyAlgorithm::ES256 => {
            let signing_key = P256SigningKey::from_pkcs8_der(pkcs8_der.as_slice())
                .map_err(|e| VaultError::Passkey(format!("invalid ES256 PKCS#8 key: {e}")))?;
            let sig: P256Signature = signing_key.sign(&signed_data);
            sig.to_der().as_bytes().to_vec()
        }
        PasskeyAlgorithm::EdDSA => {
            let seed = decode_ed25519_pkcs8(pkcs8_der.as_slice())?;
            let signing_key = Ed25519SigningKey::from_bytes(&seed);
            let sig: Ed25519Signature = signing_key.sign(&signed_data);
            sig.to_bytes().to_vec()
        }
    };

    passkey.sign_count = new_sign_count;

    Ok(PasskeyAssertionResult {
        credential_id_b64url: passkey.credential_id.clone(),
        client_data_json_b64url: BASE64URL.encode(&client_data_json),
        authenticator_data_b64url: BASE64URL.encode(&auth_data),
        signature_b64url: BASE64URL.encode(&signature_bytes),
        user_handle_b64url: passkey.user_handle.clone(),
        new_sign_count,
    })
}

/// Verifies a WebAuthn assertion against either a raw COSE public key CBOR slice or a full
/// registration `attestationObject` CBOR slice.
///
/// Checks `clientDataJSON` type (`webauthn.get`), challenge, origin, `rpIdHash`, `UP` flag,
/// and the cryptographic signature (`ES256` ASN.1 DER or `EdDSA` 64-byte raw).
pub fn verify_assertion(
    public_key_cose_or_attestation: &[u8],
    rp_id: &str,
    expected_challenge_b64url: &str,
    expected_origin: &str,
    assertion: &PasskeyAssertionResult,
) -> Result<(), VaultError> {
    let cose_bytes = match cbor_decode(public_key_cose_or_attestation)? {
        CborValue::Map(ref entries) if map_get_text(entries, "authData").is_some() => {
            extract_cose_key_from_attestation(public_key_cose_or_attestation)?
        }
        _ => public_key_cose_or_attestation.to_vec(),
    };
    let cose_key = decode_cose_public_key(&cose_bytes)?;

    let client_data_json = decode_b64url(
        &assertion.client_data_json_b64url,
        "client_data_json_b64url",
    )?;
    let client_data: ClientData = serde_json::from_slice(&client_data_json).map_err(|e| {
        VaultError::PasskeyVerificationFailed(format!("invalid clientDataJSON: {e}"))
    })?;

    if client_data.kind != "webauthn.get" {
        return Err(VaultError::PasskeyVerificationFailed(format!(
            "unexpected clientDataJSON type '{}' (expected 'webauthn.get')",
            client_data.kind
        )));
    }
    let expected_challenge = expected_challenge_b64url.trim().trim_end_matches('=');
    let actual_challenge = client_data.challenge.trim().trim_end_matches('=');
    if expected_challenge
        .as_bytes()
        .ct_eq(actual_challenge.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(VaultError::PasskeyVerificationFailed(
            "challenge mismatch".to_owned(),
        ));
    }
    if client_data.origin != expected_origin {
        return Err(VaultError::PasskeyVerificationFailed(format!(
            "origin mismatch: expected '{expected_origin}', got '{}'",
            client_data.origin
        )));
    }

    let auth_data = decode_b64url(
        &assertion.authenticator_data_b64url,
        "authenticator_data_b64url",
    )?;
    if auth_data.len() < MIN_AUTH_DATA_LEN {
        return Err(VaultError::PasskeyVerificationFailed(
            "authenticatorData is shorter than 37 bytes".to_owned(),
        ));
    }
    let expected_rp_hash = sha256(rp_id.trim().to_ascii_lowercase().as_bytes());
    if auth_data[0..32].ct_eq(&expected_rp_hash).unwrap_u8() != 1 {
        return Err(VaultError::PasskeyVerificationFailed(
            "rpIdHash mismatch".to_owned(),
        ));
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err(VaultError::PasskeyVerificationFailed(
            "user present (UP) flag is not set".to_owned(),
        ));
    }

    let client_data_hash = sha256(&client_data_json);
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let sig_bytes = decode_b64url(&assertion.signature_b64url, "signature_b64url")?;
    match cose_key {
        CosePublicKey::Es256 { x, y } => {
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(&x);
            sec1[33..65].copy_from_slice(&y);
            let verifying_key = P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| {
                VaultError::PasskeyVerificationFailed(format!("invalid ES256 public key: {e}"))
            })?;
            let signature = P256Signature::from_der(&sig_bytes).map_err(|e| {
                VaultError::PasskeyVerificationFailed(format!("invalid ES256 DER signature: {e}"))
            })?;
            verifying_key.verify(&signed_data, &signature).map_err(|_| {
                VaultError::PasskeyVerificationFailed("ES256 signature invalid".to_owned())
            })
        }
        CosePublicKey::EdDsa { x } => {
            let verifying_key = Ed25519VerifyingKey::from_bytes(&x).map_err(|e| {
                VaultError::PasskeyVerificationFailed(format!("invalid Ed25519 public key: {e}"))
            })?;
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                VaultError::PasskeyVerificationFailed(format!(
                    "EdDSA signature must be 64 bytes, got {}",
                    sig_bytes.len()
                ))
            })?;
            let signature = Ed25519Signature::from_bytes(&sig_arr);
            verifying_key
                .verify_strict(&signed_data, &signature)
                .map_err(|_| {
                    VaultError::PasskeyVerificationFailed("EdDSA signature invalid".to_owned())
                })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_create_req(algorithm: PasskeyAlgorithm) -> PasskeyCreateRequest {
        PasskeyCreateRequest {
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_handle_b64url: BASE64URL.encode(b"user-1234"),
            user_name: Some("alice@example.com".to_owned()),
            challenge_b64url: BASE64URL.encode(b"random-create-challenge-01234567"),
            origin: "https://login.example.com".to_owned(),
            algorithm,
            user_verified: true,
        }
    }

    fn sample_assertion_req(challenge: &[u8]) -> PasskeyAssertionRequest {
        PasskeyAssertionRequest {
            rp_id: "example.com".to_owned(),
            challenge_b64url: BASE64URL.encode(challenge),
            origin: "https://example.com".to_owned(),
            user_verified: true,
        }
    }

    #[test]
    fn es256_create_sign_verify_roundtrip() {
        let create_req = sample_create_req(PasskeyAlgorithm::ES256);
        let mut created = create_passkey(&create_req).unwrap();
        assert_eq!(created.cose_algorithm, COSE_ALG_ES256);
        assert_eq!(created.passkey.sign_count, 0);

        let debug = format!("{created:?}");
        assert!(!debug.contains(&created.passkey.private_key_pkcs8));
        assert!(debug.contains("[REDACTED]"));

        let attestation = BASE64URL
            .decode(&created.attestation_object_b64url)
            .unwrap();
        let cose_bytes = extract_cose_key_from_attestation(&attestation).unwrap();
        assert!(matches!(
            decode_cose_public_key(&cose_bytes).unwrap(),
            CosePublicKey::Es256 { .. }
        ));

        let challenge = b"assertion-challenge-es256";
        let assertion_req = sample_assertion_req(challenge);
        let assertion = sign_assertion(&mut created.passkey, &assertion_req).unwrap();
        assert_eq!(assertion.new_sign_count, 1);
        assert_eq!(created.passkey.sign_count, 1);

        // Verify with attestationObject and with raw COSE key.
        verify_assertion(
            &attestation,
            "example.com",
            &assertion_req.challenge_b64url,
            &assertion_req.origin,
            &assertion,
        )
        .unwrap();
        verify_assertion(
            &cose_bytes,
            "example.com",
            &assertion_req.challenge_b64url,
            &assertion_req.origin,
            &assertion,
        )
        .unwrap();
    }

    #[test]
    fn eddsa_create_sign_verify_roundtrip() {
        let create_req = sample_create_req(PasskeyAlgorithm::EdDSA);
        let mut created = create_passkey(&create_req).unwrap();
        assert_eq!(created.cose_algorithm, COSE_ALG_EDDSA);

        let attestation = BASE64URL
            .decode(&created.attestation_object_b64url)
            .unwrap();
        let cose_bytes = extract_cose_key_from_attestation(&attestation).unwrap();
        assert!(matches!(
            decode_cose_public_key(&cose_bytes).unwrap(),
            CosePublicKey::EdDsa { .. }
        ));

        let challenge = b"assertion-challenge-eddsa";
        let assertion_req = sample_assertion_req(challenge);
        let assertion = sign_assertion(&mut created.passkey, &assertion_req).unwrap();
        assert_eq!(assertion.new_sign_count, 1);
        assert_eq!(
            BASE64URL.decode(&assertion.signature_b64url).unwrap().len(),
            64
        );

        verify_assertion(
            &attestation,
            "example.com",
            &assertion_req.challenge_b64url,
            &assertion_req.origin,
            &assertion,
        )
        .unwrap();

        let assertion2 = sign_assertion(&mut created.passkey, &assertion_req).unwrap();
        assert_eq!(assertion2.new_sign_count, 2);
    }

    #[test]
    fn rejects_rp_id_mismatch_and_invalid_origin() {
        let bad_create = PasskeyCreateRequest {
            origin: "https://evil.example.org".to_owned(),
            ..sample_create_req(PasskeyAlgorithm::ES256)
        };
        assert!(matches!(
            create_passkey(&bad_create),
            Err(VaultError::PasskeyRpIdMismatch { .. })
        ));

        let mut created = create_passkey(&sample_create_req(PasskeyAlgorithm::EdDSA)).unwrap();
        let wrong_rp = PasskeyAssertionRequest {
            rp_id: "evil.com".to_owned(),
            challenge_b64url: BASE64URL.encode(b"chal"),
            origin: "https://evil.com".to_owned(),
            user_verified: true,
        };
        assert!(matches!(
            sign_assertion(&mut created.passkey, &wrong_rp),
            Err(VaultError::PasskeyRpIdMismatch { .. })
        ));
        assert_eq!(created.passkey.sign_count, 0);

        assert!(is_origin_valid_for_rp_id(
            "http://localhost:3000",
            "localhost"
        ));
        assert!(is_origin_valid_for_rp_id(
            "https://a.b.example.com",
            "example.com"
        ));
        assert!(!is_origin_valid_for_rp_id(
            "https://notexample.com",
            "example.com"
        ));
        assert!(!is_origin_valid_for_rp_id(
            "http://example.com",
            "example.com"
        ));
    }

    #[test]
    fn rejects_tampered_challenge_origin_rpid_and_signature() {
        let mut created = create_passkey(&sample_create_req(PasskeyAlgorithm::ES256)).unwrap();
        let attestation = BASE64URL
            .decode(&created.attestation_object_b64url)
            .unwrap();
        let req = sample_assertion_req(b"original-challenge");
        let assertion = sign_assertion(&mut created.passkey, &req).unwrap();

        // Wrong challenge
        assert!(
            verify_assertion(
                &attestation,
                "example.com",
                &BASE64URL.encode(b"different-challenge"),
                &req.origin,
                &assertion,
            )
            .is_err()
        );

        // Wrong origin
        assert!(
            verify_assertion(
                &attestation,
                "example.com",
                &req.challenge_b64url,
                "https://phishing.example.com",
                &assertion,
            )
            .is_err()
        );

        // Wrong RP ID
        assert!(
            verify_assertion(
                &attestation,
                "other.example.com",
                &req.challenge_b64url,
                &req.origin,
                &assertion,
            )
            .is_err()
        );

        // Tampered signature
        let mut sig = BASE64URL.decode(&assertion.signature_b64url).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        let mut bad_assertion = assertion.clone();
        bad_assertion.signature_b64url = BASE64URL.encode(&sig);
        assert!(
            verify_assertion(
                &attestation,
                "example.com",
                &req.challenge_b64url,
                &req.origin,
                &bad_assertion,
            )
            .is_err()
        );

        // Cleared UP flag
        let mut auth_data = BASE64URL
            .decode(&assertion.authenticator_data_b64url)
            .unwrap();
        auth_data[32] &= !FLAG_UP;
        let mut no_up = assertion;
        no_up.authenticator_data_b64url = BASE64URL.encode(&auth_data);
        assert!(
            verify_assertion(
                &attestation,
                "example.com",
                &req.challenge_b64url,
                &req.origin,
                &no_up,
            )
            .is_err()
        );
    }

    #[test]
    fn deterministic_webauthn_eddsa_verification_vector() {
        // Fixed RFC 8032-style deterministic Ed25519 seed & known challenge/rp_id/origin.
        let seed: [u8; 32] = [0x42; 32];
        let mut passkey = PasskeyCredential {
            credential_id: BASE64URL.encode([0x11u8; 32]),
            rp_id: "passwowld.local".to_owned(),
            rp_name: Some("Passwowld".to_owned()),
            user_handle: BASE64URL.encode(b"vector-user"),
            user_name: Some("vector@passwowld.local".to_owned()),
            algorithm: PasskeyAlgorithm::EdDSA,
            private_key_pkcs8: BASE64.encode(encode_ed25519_pkcs8(&seed).as_slice()),
            sign_count: 9,
            created_at: OffsetDateTime::UNIX_EPOCH,
        };
        let pub_bytes = Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let cose = encode_cose_eddsa(pub_bytes).unwrap();
        // Verify exact canonical CBOR encoding prefix: map(4){1:1, 3:-8(0x27), -1(0x20):6, -2(0x21):bstr(32)}
        assert_eq!(
            &cose[..8],
            &[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21]
        );
        assert_eq!(cose.len(), 8 + 2 + 32);

        let req = PasskeyAssertionRequest {
            rp_id: "passwowld.local".to_owned(),
            challenge_b64url: BASE64URL.encode(b"deterministic-vector-challenge"),
            origin: "https://passwowld.local".to_owned(),
            user_verified: true,
        };
        let assertion = sign_assertion(&mut passkey, &req).unwrap();
        assert_eq!(assertion.new_sign_count, 10);

        // Verify signature matches manual authData || SHA256(clientDataJSON) computation.
        let auth_data = BASE64URL
            .decode(&assertion.authenticator_data_b64url)
            .unwrap();
        assert_eq!(&auth_data[0..32], &sha256(b"passwowld.local"));
        assert_eq!(auth_data[32], FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS);
        assert_eq!(&auth_data[33..37], &10u32.to_be_bytes());

        verify_assertion(
            &cose,
            "passwowld.local",
            &req.challenge_b64url,
            &req.origin,
            &assertion,
        )
        .unwrap();
    }
}
