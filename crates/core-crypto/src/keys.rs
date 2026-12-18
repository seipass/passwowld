use std::fmt;

use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};

pub const KEY_LEN: usize = 32;

/// A generic 256-bit symmetric key that automatically zeroizes on drop and never prints in Debug.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey([u8; KEY_LEN]);

impl SymmetricKey {
    /// Generates a fresh 256-bit random key from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
        let arr: [u8; KEY_LEN] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: slice.len(),
            })?;
        Ok(Self(arr))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey([REDACTED])")
    }
}

macro_rules! define_typed_key {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name(SymmetricKey);

        impl $name {
            #[must_use]
            pub fn generate() -> Self {
                Self(SymmetricKey::generate())
            }

            #[must_use]
            pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
                Self(SymmetricKey::from_bytes(bytes))
            }

            pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
                Ok(Self(SymmetricKey::try_from_slice(slice)?))
            }

            #[must_use]
            pub fn as_symmetric(&self) -> &SymmetricKey {
                &self.0
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
                self.0.as_bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

define_typed_key!(
    MasterKey,
    "Derived from Master Password + Secret Key (2SKD)."
);
define_typed_key!(
    OpaquePasswordKey,
    "Domain-separated key used as input to OPAQUE PAKE."
);
define_typed_key!(AccountKey, "Account-level key wrapped by MasterKey.");
define_typed_key!(
    VaultKey,
    "Vault-level key wrapped by AccountKey or shared via X25519."
);
define_typed_key!(ItemKey, "Item-level key wrapped by VaultKey.");
