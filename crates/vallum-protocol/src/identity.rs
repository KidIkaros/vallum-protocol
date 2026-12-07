// SPDX-License-Identifier: Apache-2.0

//! Endpoint identity management and peer credentials.

pub use vallum_core::identity::{
    IdentityDocument, PeerIdentity, SigningIdentity, StaticIdentity, Validity,
};
use vallum_crypto::{CryptoSuite, KemPublicKey, SignPublicKey};

use crate::error::Error;
#[cfg(feature = "os-rng")]
use crate::runtime::OsRng;

/// An endpoint's static identity (KEM key pair plus optional hybrid signing pair).
///
/// Wraps [`StaticIdentity`] with OS-entropy constructors while still permitting
/// seed-based generation and zero-copy interop with lower crates.
#[derive(Debug)]
pub struct Identity(StaticIdentity);

impl Identity {
    /// Generates a new KEM-only identity using operating-system entropy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key generation fails.
    #[cfg(feature = "os-rng")]
    pub fn generate(suite: &dyn CryptoSuite) -> Result<Self, Error> {
        let seed = OsRng::seed();
        Self::from_seed(suite, &seed)
    }

    /// Generates a new KEM + hybrid Ed25519/Falcon-1024 signing identity using
    /// operating-system entropy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key generation fails.
    #[cfg(feature = "os-rng")]
    pub fn generate_with_signing(suite: &dyn CryptoSuite) -> Result<Self, Error> {
        let seed = OsRng::seed();
        Self::from_seed_with_signing(suite, &seed)
    }

    /// Derives a KEM-only identity deterministically from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key generation fails.
    pub fn from_seed(suite: &dyn CryptoSuite, seed: &[u8; 32]) -> Result<Self, Error> {
        Ok(Self(StaticIdentity::generate(suite, seed)?))
    }

    /// Derives a KEM + signing identity deterministically from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Handshake`] if key generation fails.
    pub fn from_seed_with_signing(suite: &dyn CryptoSuite, seed: &[u8; 32]) -> Result<Self, Error> {
        Ok(Self(StaticIdentity::generate_with_signing(suite, seed)?))
    }

    /// Returns the public [`PeerIdentity`] to share with peers.
    #[must_use]
    pub fn public(&self) -> PeerIdentity {
        self.0.to_peer()
    }

    /// Returns the static KEM public key.
    #[must_use]
    pub fn kem_public(&self) -> &KemPublicKey {
        self.0.public()
    }

    /// Returns the hybrid signing public key if present.
    #[must_use]
    pub fn signing_public(&self) -> Option<&SignPublicKey> {
        self.0.signing_public()
    }

    /// Borrows the underlying [`StaticIdentity`].
    #[must_use]
    pub fn as_static(&self) -> &StaticIdentity {
        &self.0
    }

    /// Unwraps the underlying [`StaticIdentity`].
    #[must_use]
    pub fn into_static(self) -> StaticIdentity {
        self.0
    }
}

impl From<StaticIdentity> for Identity {
    fn from(identity: StaticIdentity) -> Self {
        Self(identity)
    }
}
