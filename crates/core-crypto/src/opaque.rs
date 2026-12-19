//! OPAQUE (RFC 9807) zero-knowledge authentication via `opaque-ke`.
//!
//! Cipher suite: Ristretto255 OPRF + TripleDH(Ristretto255, SHA-512) key
//! exchange. The key-stretching function is `opaque_ke::ksf::Identity`
//! (no-op) because password stretching already happens in 2SKD: the
//! OPAQUE password input is the domain-separated [`OpaquePasswordKey`]
//! derived with Argon2id + the 128-bit Secret Key (see `kdf.rs`), never
//! the raw Master Password. Running Argon2 again inside OPAQUE would add
//! cost without adding entropy.
//!
//! The credential identifier is the normalized email
//! ([`normalize_email`]) as UTF-8 bytes, identical at registration and
//! login. All wire messages and protocol states cross this module's
//! boundary as opaque byte strings so callers (server, WASM bindings)
//! never depend on `opaque-ke` types.
//!
//! Secret handling: protocol states wrap `opaque-ke` state types that
//! zeroize on drop; [`OpaqueServerSetup`] and [`OpaqueSessionKey`] hold
//! zeroizing byte buffers. `Debug` never prints secret material.

use std::fmt;

use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use rand_core::OsRng;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::kdf::normalize_email;
use crate::keys::OpaquePasswordKey;

/// Passwowld OPAQUE cipher suite (see module docs for the KSF rationale).
struct PasswowldCipherSuite;

impl CipherSuite for PasswowldCipherSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = opaque_ke::ksf::Identity;
}

type Cs = PasswowldCipherSuite;

fn protocol_err<T>(_: T) -> CryptoError {
    CryptoError::OpaqueProtocolFailed
}

/// Long-lived server OPAQUE setup (OPRF seed + static keypair).
///
/// This is a server secret: persist [`serialize`](Self::serialize) output
/// only in protected server storage, never send it to clients. The bytes
/// are held in a zeroizing buffer and `Debug` is redacted. There is
/// intentionally no `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpaqueServerSetup {
    bytes: Vec<u8>,
}

impl OpaqueServerSetup {
    /// Generates a fresh server setup from the OS CSPRNG.
    ///
    /// Generating a new setup invalidates every existing password file;
    /// this is a one-time provisioning operation.
    #[must_use]
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let setup = ServerSetup::<Cs>::new(&mut rng);
        Self {
            bytes: setup.serialize().to_vec(),
        }
    }

    /// Serializes the setup for protected server-side storage.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Restores a setup from [`serialize`](Self::serialize) output.
    /// Rejects malformed or non-canonical (e.g. trailing-byte) input.
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let setup = ServerSetup::<Cs>::deserialize(bytes).map_err(protocol_err)?;
        if setup.serialize().as_slice() != bytes {
            return Err(CryptoError::OpaqueProtocolFailed);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    fn inner(&self) -> Result<ServerSetup<Cs>> {
        ServerSetup::<Cs>::deserialize(&self.bytes).map_err(protocol_err)
    }
}

impl fmt::Debug for OpaqueServerSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueServerSetup([REDACTED])")
    }
}

/// Shared secret established by a successful OPAQUE login.
///
/// Client and server derive identical bytes; possession proves both sides
/// completed the protocol. Zeroizes on drop, `Debug` is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpaqueSessionKey {
    bytes: Vec<u8>,
}

impl OpaqueSessionKey {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for OpaqueSessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueSessionKey([REDACTED])")
    }
}

/// Client state between registration start and finish. Single-use:
/// [`finish`](Self::finish) consumes it. The inner `opaque-ke` state
/// zeroizes on drop; `Debug` is redacted.
pub struct ClientRegistrationState(ClientRegistration<Cs>);

impl ClientRegistrationState {
    /// Serializes the state so it can survive across requests (e.g. in
    /// WASM client memory between the two registration round trips).
    /// Treat the bytes as secret.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let state = ClientRegistration::<Cs>::deserialize(bytes).map_err(protocol_err)?;
        if state.serialize().as_slice() != bytes {
            return Err(CryptoError::OpaqueProtocolFailed);
        }
        Ok(Self(state))
    }

    /// Completes registration with the server's response, returning the
    /// registration upload (password file material) to send to the server.
    pub fn finish(self, key: &OpaquePasswordKey, registration_response: &[u8]) -> Result<Vec<u8>> {
        let response =
            RegistrationResponse::<Cs>::deserialize(registration_response).map_err(protocol_err)?;
        let mut rng = OsRng;
        let result = self
            .0
            .finish(
                &mut rng,
                key.as_bytes(),
                response,
                ClientRegistrationFinishParameters::default(),
            )
            .map_err(protocol_err)?;
        Ok(result.message.serialize().to_vec())
    }
}

impl fmt::Debug for ClientRegistrationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientRegistrationState([REDACTED])")
    }
}

/// Client state between login start and finish. Single-use; the inner
/// `opaque-ke` state zeroizes on drop and `Debug` is redacted.
pub struct ClientLoginState(ClientLogin<Cs>);

impl ClientLoginState {
    /// Serializes the state across requests. Treat the bytes as secret.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let state = ClientLogin::<Cs>::deserialize(bytes).map_err(protocol_err)?;
        if state.serialize().as_slice() != bytes {
            return Err(CryptoError::OpaqueProtocolFailed);
        }
        Ok(Self(state))
    }

    /// Completes login with the server's credential response, returning
    /// the credential finalization to send to the server plus the session
    /// key. Fails if the password key is wrong or the account does not
    /// exist (the server answers unknown accounts with a dummy response
    /// that cannot be opened).
    pub fn finish(
        self,
        key: &OpaquePasswordKey,
        credential_response: &[u8],
    ) -> Result<(Vec<u8>, OpaqueSessionKey)> {
        let response =
            CredentialResponse::<Cs>::deserialize(credential_response).map_err(protocol_err)?;
        let mut rng = OsRng;
        let result = self
            .0
            .finish(
                &mut rng,
                key.as_bytes(),
                response,
                ClientLoginFinishParameters::default(),
            )
            .map_err(protocol_err)?;
        Ok((
            result.message.serialize().to_vec(),
            OpaqueSessionKey {
                bytes: result.session_key.to_vec(),
            },
        ))
    }
}

impl fmt::Debug for ClientLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientLoginState([REDACTED])")
    }
}

/// Server state between login start and finish. Single-use; the inner
/// `opaque-ke` state zeroizes on drop and `Debug` is redacted.
pub struct ServerLoginState(ServerLogin<Cs>);

impl ServerLoginState {
    /// Serializes the state across requests. Treat the bytes as secret.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let state = ServerLogin::<Cs>::deserialize(bytes).map_err(protocol_err)?;
        if state.serialize().as_slice() != bytes {
            return Err(CryptoError::OpaqueProtocolFailed);
        }
        Ok(Self(state))
    }

    /// Verifies the client's credential finalization and returns the
    /// session key (identical to the client's on success).
    pub fn finish(self, credential_finalization: &[u8]) -> Result<OpaqueSessionKey> {
        let finalization = CredentialFinalization::<Cs>::deserialize(credential_finalization)
            .map_err(protocol_err)?;
        let result = self
            .0
            .finish(finalization, ServerLoginParameters::default())
            .map_err(protocol_err)?;
        Ok(OpaqueSessionKey {
            bytes: result.session_key.to_vec(),
        })
    }
}

impl fmt::Debug for ServerLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerLoginState([REDACTED])")
    }
}

/// Starts client registration. Returns the client state and the
/// registration request to send to the server.
pub fn client_register_start(
    key: &OpaquePasswordKey,
) -> Result<(ClientRegistrationState, Vec<u8>)> {
    let mut rng = OsRng;
    let result = ClientRegistration::<Cs>::start(&mut rng, key.as_bytes()).map_err(protocol_err)?;
    Ok((
        ClientRegistrationState(result.state),
        result.message.serialize().to_vec(),
    ))
}

/// Server side of registration start: evaluates the client's blinded
/// request under the per-account OPRF key derived from the normalized
/// email, returning the registration response for the client.
pub fn server_register_start(
    setup: &OpaqueServerSetup,
    email: &str,
    registration_request: &[u8],
) -> Result<Vec<u8>> {
    let request =
        RegistrationRequest::<Cs>::deserialize(registration_request).map_err(protocol_err)?;
    let credential_identifier = normalize_email(email);
    let result =
        ServerRegistration::<Cs>::start(&setup.inner()?, request, credential_identifier.as_bytes())
            .map_err(protocol_err)?;
    Ok(result.message.serialize().to_vec())
}

/// Server side of registration finish: turns the client's registration
/// upload into the password file to persist for the account.
pub fn server_register_finish(registration_upload: &[u8]) -> Result<Vec<u8>> {
    let upload =
        RegistrationUpload::<Cs>::deserialize(registration_upload).map_err(protocol_err)?;
    let password_file = ServerRegistration::<Cs>::finish(upload);
    Ok(password_file.serialize().to_vec())
}

/// Starts client login. Returns the client state and the credential
/// request to send to the server.
pub fn client_login_start(key: &OpaquePasswordKey) -> Result<(ClientLoginState, Vec<u8>)> {
    let mut rng = OsRng;
    let result = ClientLogin::<Cs>::start(&mut rng, key.as_bytes()).map_err(protocol_err)?;
    Ok((
        ClientLoginState(result.state),
        result.message.serialize().to_vec(),
    ))
}

/// Server side of login start. Pass `password_file: None` for unknown
/// accounts: the server then answers with a dummy response of identical
/// shape, so account existence is not leaked and the client's
/// [`ClientLoginState::finish`] fails as it would for a wrong password.
pub fn server_login_start(
    setup: &OpaqueServerSetup,
    password_file: Option<&[u8]>,
    email: &str,
    credential_request: &[u8],
) -> Result<(ServerLoginState, Vec<u8>)> {
    let request = CredentialRequest::<Cs>::deserialize(credential_request).map_err(protocol_err)?;
    let password_file = match password_file {
        Some(bytes) => Some(ServerRegistration::<Cs>::deserialize(bytes).map_err(protocol_err)?),
        None => None,
    };
    let credential_identifier = normalize_email(email);
    let mut rng = OsRng;
    let result = ServerLogin::<Cs>::start(
        &mut rng,
        &setup.inner()?,
        password_file,
        request,
        credential_identifier.as_bytes(),
        ServerLoginParameters::default(),
    )
    .map_err(protocol_err)?;
    Ok((
        ServerLoginState(result.state),
        result.message.serialize().to_vec(),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{
        ClientLoginState, ClientRegistrationState, OpaqueServerSetup, ServerLoginState,
        client_login_start, client_register_start, server_login_start, server_register_finish,
        server_register_start,
    };
    use crate::keys::OpaquePasswordKey;

    const EMAIL: &str = "Alice@Example.com";

    fn key(byte: u8) -> OpaquePasswordKey {
        OpaquePasswordKey::from_bytes([byte; 32])
    }

    /// Runs a full registration and returns the persisted password file.
    fn register(setup: &OpaqueServerSetup, email: &str, key: &OpaquePasswordKey) -> Vec<u8> {
        let (state, request) = client_register_start(key).unwrap();
        let response = server_register_start(setup, email, &request).unwrap();
        let upload = state.finish(key, &response).unwrap();
        server_register_finish(&upload).unwrap()
    }

    #[test]
    fn register_login_roundtrip_session_keys_match() {
        let setup = OpaqueServerSetup::generate();
        let password_file = register(&setup, EMAIL, &key(0x11));

        // Login with differently-cased / padded email must still work:
        // the credential identifier is the normalized email.
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let (server_state, response) = server_login_start(
            &setup,
            Some(&password_file),
            " alice@example.com ",
            &request,
        )
        .unwrap();
        let (finalization, client_session) = client_state.finish(&key(0x11), &response).unwrap();
        let server_session = server_state.finish(&finalization).unwrap();

        assert!(!client_session.as_bytes().is_empty());
        assert_eq!(client_session.as_bytes(), server_session.as_bytes());
    }

    #[test]
    fn wrong_password_key_fails_client_finish() {
        let setup = OpaqueServerSetup::generate();
        let password_file = register(&setup, EMAIL, &key(0x11));

        let (client_state, request) = client_login_start(&key(0x22)).unwrap();
        let (_server_state, response) =
            server_login_start(&setup, Some(&password_file), EMAIL, &request).unwrap();
        assert!(client_state.finish(&key(0x22), &response).is_err());
    }

    #[test]
    fn unknown_user_server_start_succeeds_but_client_finish_fails() {
        let setup = OpaqueServerSetup::generate();
        let _password_file = register(&setup, EMAIL, &key(0x11));

        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let (_server_state, response) =
            server_login_start(&setup, None, "mallory@example.com", &request).unwrap();
        assert!(client_state.finish(&key(0x11), &response).is_err());
    }

    #[test]
    fn tampered_messages_fail() {
        let setup = OpaqueServerSetup::generate();

        // Truncated registration response. (A bit-flipped but well-formed
        // registration response is not detectable by the client in OPAQUE;
        // it would simply produce a password file no login can open.)
        let (state, request) = client_register_start(&key(0x11)).unwrap();
        let response = server_register_start(&setup, EMAIL, &request).unwrap();
        assert!(
            state
                .finish(&key(0x11), &response[..response.len() - 1])
                .is_err()
        );

        let password_file = register(&setup, EMAIL, &key(0x11));

        // Tampered credential response.
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let (_server_state, mut response) =
            server_login_start(&setup, Some(&password_file), EMAIL, &request).unwrap();
        let last = response.len() - 1;
        response[last] ^= 0x01;
        assert!(client_state.finish(&key(0x11), &response).is_err());

        // Tampered credential finalization.
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let (server_state, response) =
            server_login_start(&setup, Some(&password_file), EMAIL, &request).unwrap();
        let (mut finalization, _client_session) =
            client_state.finish(&key(0x11), &response).unwrap();
        let last = finalization.len() - 1;
        finalization[last] ^= 0x01;
        assert!(server_state.finish(&finalization).is_err());

        // Truncated / garbage inputs are errors, not panics.
        assert!(server_register_start(&setup, EMAIL, &[0u8; 4]).is_err());
        assert!(server_register_finish(&[0u8; 4]).is_err());
        assert!(server_login_start(&setup, Some(&password_file), EMAIL, &[0u8; 4]).is_err());
        assert!(OpaqueServerSetup::deserialize(&[0u8; 4]).is_err());
    }

    #[test]
    fn state_serialize_deserialize_mid_flow() {
        let setup = OpaqueServerSetup::generate();

        // Registration state survives a serialize/deserialize round trip.
        let (state, request) = client_register_start(&key(0x11)).unwrap();
        let state = ClientRegistrationState::deserialize(&state.serialize()).unwrap();
        let response = server_register_start(&setup, EMAIL, &request).unwrap();
        let upload = state.finish(&key(0x11), &response).unwrap();
        let password_file = server_register_finish(&upload).unwrap();

        // Both login states survive round trips mid-flow.
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let client_state = ClientLoginState::deserialize(&client_state.serialize()).unwrap();
        let (server_state, response) =
            server_login_start(&setup, Some(&password_file), EMAIL, &request).unwrap();
        let server_state = ServerLoginState::deserialize(&server_state.serialize()).unwrap();
        let (finalization, client_session) = client_state.finish(&key(0x11), &response).unwrap();
        let server_session = server_state.finish(&finalization).unwrap();
        assert_eq!(client_session.as_bytes(), server_session.as_bytes());
    }

    #[test]
    fn setup_serialize_deserialize_then_login_works() {
        let setup = OpaqueServerSetup::generate();
        let password_file = register(&setup, EMAIL, &key(0x11));

        let restored = OpaqueServerSetup::deserialize(&setup.serialize()).unwrap();
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        let (server_state, response) =
            server_login_start(&restored, Some(&password_file), EMAIL, &request).unwrap();
        let (finalization, client_session) = client_state.finish(&key(0x11), &response).unwrap();
        let server_session = server_state.finish(&finalization).unwrap();
        assert_eq!(client_session.as_bytes(), server_session.as_bytes());

        // Trailing bytes are non-canonical and rejected.
        let mut with_trailing = setup.serialize();
        with_trailing.push(0);
        assert!(OpaqueServerSetup::deserialize(&with_trailing).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let setup = OpaqueServerSetup::generate();
        assert_eq!(format!("{setup:?}"), "OpaqueServerSetup([REDACTED])");

        let (reg_state, _request) = client_register_start(&key(0x11)).unwrap();
        assert_eq!(
            format!("{reg_state:?}"),
            "ClientRegistrationState([REDACTED])"
        );

        let password_file = register(&setup, EMAIL, &key(0x11));
        let (client_state, request) = client_login_start(&key(0x11)).unwrap();
        assert_eq!(format!("{client_state:?}"), "ClientLoginState([REDACTED])");
        let (server_state, response) =
            server_login_start(&setup, Some(&password_file), EMAIL, &request).unwrap();
        assert_eq!(format!("{server_state:?}"), "ServerLoginState([REDACTED])");
        let (_finalization, session) = client_state.finish(&key(0x11), &response).unwrap();
        assert_eq!(format!("{session:?}"), "OpaqueSessionKey([REDACTED])");
    }
}
