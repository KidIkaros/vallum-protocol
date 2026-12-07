// SPDX-License-Identifier: Apache-2.0

//! # Vallum Protocol
//!
//! > **Audit posture:** Internally reviewed with Tamarin formal verification over
//! > the key schedule and cryptographic contract tests across every suite leg, but
//! > **not yet independently audited**. Inspect `docs/SPEC.md` and `SECURITY.md`
//! > before deploying against real secrets.
//!
//! Vallum is a post-quantum hybrid authenticated key exchange (AKE) and layer-3
//! cryptokey-routed tunnel protocol designed to survive both classical and
//! quantum breaks of individual cryptographic families:
//!
//! - **Hybrid KEM exchange** (`X25519 + sntrup761 + HQC-128` dual-KDF preferred suite
//!   `0x0006`, plus `ML-KEM-768` and `sntrup761`-only fallback suites), with
//!   MEX-bound static encapsulation randomness so subverted RNGs cannot fix shared keys.
//! - **Mutual confirmation & hybrid signatures**: explicit 3-message handshake
//!   with optional `Ed25519 + Falcon-1024` AND-composed transcript signatures and
//!   bounded `IdentityDocument` certificates.
//! - **Committing AEAD transport**: 256-bit `ChaCha20-BLAKE3` with sliding-window
//!   replay protection, `mac1`/`mac2` anti-flood admission, epoch ratcheting by fresh
//!   handshake, traffic-shaping state machines, and non-fragmenting UDP envelopes.
//!
//! ## Two-layer API
//!
//! 1. **High-level facade** (this crate):
//!    - [`channel`] (`Initiator`, `Responder`, `Channel`) for direct 1-to-1 encrypted channels.
//!    - [`tunnel`] (`Tunnel`, `TunnelBuilder`) for multi-peer layer-3 cryptokey routing with
//!      bundled `SystemClock` and fail-closed `OsRng`.
//! 2. **Low-level sans-IO & trait crates** (in [`low_level`]):
//!    - [`vallum_crypto`] — dependency-free [`CryptoSuite`] trait boundary.
//!    - [`vallum_core`] — byte-exact seeded handshake, TLV wire, shaping, and key schedule.
//!    - [`vallum_tunnel`] — deterministic sans-IO [`Device`] state machine.
//!
//! ## Quick start: 1-to-1 channel
//!
//! ```rust
//! use vallum_protocol::{Channel, Identity, Initiator, Responder, Suite};
//!
//! let suite = Suite::preferred();
//! let alice = Identity::generate(&suite)?;
//! let bob = Identity::generate(&suite)?;
//!
//! // Alice initiates -> Bob accepts -> Alice finishes -> Bob finishes
//! let (initiator, init_hello) = Initiator::start(suite, &alice, &bob.public())?;
//! let (responder, resp_hello) = Responder::accept(suite, &bob, &alice.public(), &init_hello)?;
//! let (mut alice_chan, init_conf) = initiator.finish(&alice, &resp_hello)?;
//! let mut bob_chan: Channel = responder.finish(&init_conf)?;
//!
//! let packet = alice_chan.seal(b"post-quantum hello")?;
//! assert_eq!(bob_chan.open(&packet)?, b"post-quantum hello");
//! # Ok::<(), vallum_protocol::Error>(())
//! ```
//!
//! ## Quick start: Layer-3 `Tunnel`
//!
//! ```rust
//! use vallum_protocol::{Action, Identity, PeerConfig, Prefix, Suite, Tunnel};
//!
//! let suite = Suite::preferred();
//! let alice = Identity::generate(&suite)?;
//! let bob = Identity::generate(&suite)?;
//! let alice_pub = alice.public();
//! let bob_pub = bob.public();
//!
//! let _alice_tunnel = Tunnel::builder(suite, alice)
//!     .peer(PeerConfig::new("bob", bob_pub).with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()]))
//!     .build()?;
//!
//! let _bob_tunnel = Tunnel::builder(suite, bob)
//!     .peer(PeerConfig::new("alice", alice_pub).with_allowed_ips(["10.0.0.1/32".parse::<Prefix>().unwrap()]))
//!     .build()?;
//! # Ok::<(), vallum_protocol::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod carrier;
pub mod channel;
pub mod error;
pub mod identity;
pub mod runtime;
#[cfg(feature = "sdk")]
pub mod suite;
pub mod tunnel;

/// Direct access to the underlying sans-IO and trait-boundary crates.
pub mod low_level {
    pub use vallum_core as core;
    pub use vallum_crypto as crypto;
    #[cfg(feature = "sdk")]
    pub use vallum_crypto_sdk as crypto_sdk;
    pub use vallum_tunnel as tunnel;
}

/// Convenient prelude importing the common `vallum-protocol` facade types.
pub mod prelude {
    #[cfg(feature = "os-rng")]
    pub use crate::runtime::OsRng;
    #[cfg(feature = "sdk")]
    pub use crate::suite::Suite;
    #[cfg(feature = "os-rng")]
    pub use crate::tunnel::Tunnel;
    pub use crate::{
        Action, Channel, ConfigError, DataError, Device, Error, Event, HandshakeError,
        HandshakeOptions, Identity, Initiator, PeerConfig, PeerId, PeerIdentity, Prefix, Responder,
        Role, SharedSecret, SystemClock, TunnelBuilder,
    };
}

pub use channel::{Channel, HandshakeOptions, Initiator, Responder};
pub use error::Error;
pub use identity::{
    Identity, IdentityDocument, PeerIdentity, SigningIdentity, StaticIdentity, Validity,
};
#[cfg(feature = "os-rng")]
pub use runtime::OsRng;
pub use runtime::SystemClock;
#[cfg(feature = "sdk")]
pub use suite::Suite;
#[cfg(feature = "os-rng")]
pub use tunnel::Tunnel;
pub use tunnel::{
    Action, AllowedIps, Clock, ConfigError, Device, Event, PeerConfig, PeerId, PeerStats, Prefix,
    Randomness, Refusal, TunnelBuilder,
};
pub use vallum_core::{DataError, HandshakeError, Role, Tai64n};
pub use vallum_crypto::{CryptoSuite, SharedSecret, SuiteError};
