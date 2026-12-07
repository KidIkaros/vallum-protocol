// SPDX-License-Identifier: Apache-2.0

//! Built-in cryptographic suites backed by `origin-crypto-sdk` (`sdk` feature).

use core::fmt;
use std::sync::Arc;

use vallum_crypto::{
    AeadError, CryptoSuite, Encapsulation, KdfError, KemError, KemPublicKey, KemRole, KemSecretKey,
    LegKind, SharedSecret, SigError, SignPublicKey, SignSecretKey, SuiteError, WireSizes,
    KEM_ENCAPS_RANDOMNESS,
};
use vallum_crypto_sdk::{SdkSuite, SUITE_X25519_SNTRUP761};
#[cfg(feature = "hqc")]
use vallum_crypto_sdk::{SUITE_POST_LATTICE, SUITE_POST_LATTICE_DUAL};
#[cfg(feature = "ml-kem")]
use vallum_crypto_sdk::{SUITE_TRI_HYBRID, SUITE_X25519_MLKEM768};

/// A built-in Vallum cipher suite.
///
/// Every variant selects both the KEM leg combination and key-schedule binding
/// committed into the handshake transcript. Callers needing a custom provider
/// can pass any `Arc<dyn CryptoSuite>` directly instead of `Suite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// `0x0006` — `X25519 + sntrup761 + HQC-128` with dual-KDF combiner (**preferred**).
    #[cfg(feature = "hqc")]
    PostLatticeDual,
    /// `0x0004` — `X25519 + sntrup761 + HQC-128`.
    #[cfg(feature = "hqc")]
    PostLattice,
    /// `0x0003` — `X25519 + sntrup761 + ML-KEM-768` (legacy tri-hybrid floor).
    #[cfg(feature = "ml-kem")]
    TriHybrid,
    /// `0x0002` — `X25519 + ML-KEM-768`.
    #[cfg(feature = "ml-kem")]
    X25519MlKem768,
    /// `0x0001` — `X25519 + sntrup761`.
    X25519Sntrup761,
}

impl Suite {
    /// Returns the preferred suite enabled by the active Cargo features.
    #[must_use]
    pub const fn preferred() -> Self {
        #[cfg(feature = "hqc")]
        {
            Self::PostLatticeDual
        }
        #[cfg(all(not(feature = "hqc"), feature = "ml-kem"))]
        {
            Self::TriHybrid
        }
        #[cfg(all(not(feature = "hqc"), not(feature = "ml-kem")))]
        {
            Self::X25519Sntrup761
        }
    }

    /// Resolves a 16-bit wire suite identifier to a compiled [`Suite`].
    ///
    /// # Errors
    ///
    /// Returns [`SuiteError`] if the suite id is unknown or requires a disabled
    /// feature (`hqc` or `ml-kem`).
    pub fn from_id(id: u16) -> Result<Self, SuiteError> {
        let _ = SdkSuite::from_id(id)?;
        match id {
            #[cfg(feature = "hqc")]
            SUITE_POST_LATTICE_DUAL => Ok(Self::PostLatticeDual),
            #[cfg(feature = "hqc")]
            SUITE_POST_LATTICE => Ok(Self::PostLattice),
            #[cfg(feature = "ml-kem")]
            SUITE_TRI_HYBRID => Ok(Self::TriHybrid),
            #[cfg(feature = "ml-kem")]
            SUITE_X25519_MLKEM768 => Ok(Self::X25519MlKem768),
            SUITE_X25519_SNTRUP761 => Ok(Self::X25519Sntrup761),
            _ => Err(SuiteError::new(format!("unsupported suite id {id:#06x}"))),
        }
    }

    /// Returns the 16-bit wire suite identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            #[cfg(feature = "hqc")]
            Self::PostLatticeDual => SUITE_POST_LATTICE_DUAL,
            #[cfg(feature = "hqc")]
            Self::PostLattice => SUITE_POST_LATTICE,
            #[cfg(feature = "ml-kem")]
            Self::TriHybrid => SUITE_TRI_HYBRID,
            #[cfg(feature = "ml-kem")]
            Self::X25519MlKem768 => SUITE_X25519_MLKEM768,
            Self::X25519Sntrup761 => SUITE_X25519_SNTRUP761,
        }
    }

    /// Returns a human-readable identifier for this suite.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.to_sdk().name()
    }

    /// Converts this enum into the lower-level [`SdkSuite`].
    #[must_use]
    pub fn to_sdk(self) -> SdkSuite {
        match self {
            #[cfg(feature = "hqc")]
            Self::PostLatticeDual => SdkSuite::post_lattice_dual(),
            #[cfg(feature = "hqc")]
            Self::PostLattice => SdkSuite::post_lattice(),
            #[cfg(feature = "ml-kem")]
            Self::TriHybrid => SdkSuite::tri_hybrid(),
            #[cfg(feature = "ml-kem")]
            Self::X25519MlKem768 => SdkSuite::x25519_ml_kem_768(),
            Self::X25519Sntrup761 => SdkSuite::x25519_sntrup761(),
        }
    }

    /// Boxes this suite as a dynamically dispatched [`CryptoSuite`].
    #[must_use]
    pub fn into_arc(self) -> Arc<dyn CryptoSuite> {
        Arc::new(self.to_sdk())
    }
}

impl Default for Suite {
    fn default() -> Self {
        Self::preferred()
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#06x})", self.name(), self.id())
    }
}

impl From<Suite> for Arc<dyn CryptoSuite> {
    fn from(suite: Suite) -> Self {
        suite.into_arc()
    }
}

impl CryptoSuite for Suite {
    fn suite_id(&self) -> u16 {
        self.to_sdk().suite_id()
    }

    fn sizes(&self) -> WireSizes {
        self.to_sdk().sizes()
    }

    fn leg_kinds(&self) -> &'static [LegKind] {
        self.to_sdk().leg_kinds()
    }

    fn kem_keygen(
        &self,
        seed: &[u8; 32],
        role: KemRole,
    ) -> Result<(KemPublicKey, KemSecretKey), KemError> {
        self.to_sdk().kem_keygen(seed, role)
    }

    fn kem_encaps(
        &self,
        public: &KemPublicKey,
        randomness: &[u8; KEM_ENCAPS_RANDOMNESS],
    ) -> Result<Encapsulation, KemError> {
        self.to_sdk().kem_encaps(public, randomness)
    }

    fn kem_decaps(
        &self,
        sk: &KemSecretKey,
        ciphertext: &[u8],
    ) -> Result<Vec<SharedSecret>, KemError> {
        self.to_sdk().kem_decaps(sk, ciphertext)
    }

    fn kdf(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        self.to_sdk().kdf(salt, ikm, info, out)
    }

    fn kdf_combiner(
        &self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        self.to_sdk().kdf_combiner(salt, ikm, info, out)
    }

    fn hash(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        self.to_sdk().hash(domain, data)
    }

    fn aead_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        ad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.to_sdk().aead_seal(key, nonce, ad, pt)
    }

    fn aead_open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        ad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.to_sdk().aead_open(key, nonce, ad, ct)
    }

    fn sign_keygen(&self, seed: &[u8; 32]) -> Result<(SignPublicKey, SignSecretKey), SigError> {
        self.to_sdk().sign_keygen(seed)
    }

    fn sign(&self, sk: &SignSecretKey, msg: &[u8]) -> Result<Vec<u8>, SigError> {
        self.to_sdk().sign(sk, msg)
    }

    fn verify(&self, pk: &SignPublicKey, msg: &[u8], sig: &[u8]) -> bool {
        self.to_sdk().verify(pk, msg, sig)
    }
}
