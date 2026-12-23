// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Endpoint identity management and peer credentials.
//!
//! Uses [`StaticIdentity`] (local static keys) and [`PeerIdentity`] (remote
//! public keys) directly from `vallum-core`, adding OS-entropy constructors
//! when the `os-rng` feature is enabled.

pub use vallum_core::identity::{
    IdentityDocument, PeerIdentity, PublicLineError, SigningIdentity, StaticIdentity, Validity,
    PUBLIC_LINE_TAG,
};
#[cfg(feature = "os-rng")]
use vallum_crypto::CryptoSuite;

#[cfg(feature = "os-rng")]
use crate::error::Error;
#[cfg(feature = "os-rng")]
use crate::runtime::OsRng;

/// Generates a new KEM-only [`StaticIdentity`] using operating-system entropy (`os-rng` feature).
///
/// # Errors
///
/// Returns [`Error::Entropy`] if the operating system fails to supply randomness,
/// or [`Error::Handshake`] if key generation fails.
#[cfg(feature = "os-rng")]
pub fn generate(suite: &dyn CryptoSuite) -> Result<StaticIdentity, Error> {
    let seed = OsRng::seed()?;
    Ok(StaticIdentity::generate(suite, &seed)?)
}

/// Generates a new KEM + hybrid Ed25519/Falcon-1024 signing [`StaticIdentity`]
/// using operating-system entropy (`os-rng` feature).
///
/// # Errors
///
/// Returns [`Error::Entropy`] if the operating system fails to supply randomness,
/// or [`Error::Handshake`] if key generation fails.
#[cfg(feature = "os-rng")]
pub fn generate_with_signing(suite: &dyn CryptoSuite) -> Result<StaticIdentity, Error> {
    let seed = OsRng::seed()?;
    Ok(StaticIdentity::generate_with_signing(suite, &seed)?)
}
