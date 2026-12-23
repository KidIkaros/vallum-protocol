// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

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
//!   handshake, traffic-shaping state machines, and optional carrier codecs.
//!
//! ## API Surface
//!
//! - [`channel`] (`Initiator`, `Responder`, `Channel`, `HandshakeConfig`) for
//!   1-to-1 encrypted channels.
//! - [`identity`] (`StaticIdentity`, `PeerIdentity`, `generate`, `generate_with_signing`)
//!   for endpoint keys and certificates.
//! - [`runtime`] (`HostRuntime`, `SystemClock`, `OsRng`) for fallible OS clock and
//!   entropy wiring at the application edge.
//! - `tunnel` (`tunnel` feature) — re-exports `vallum-tunnel`'s pure sans-IO
//!   `Device`, `PeerConfig`, `AllowedIps`, and `Prefix`.
//! - `carrier` (`carrier` feature) — re-exports `vallum-carrier`'s pure buffer
//!   codecs (`segment`, `stream`, `lwo`, `ss`).
//! - `reach` (`reach` feature) — re-exports `vallum-reach`'s sans-IO 3-word
//!   CPace pairing (`VRC3`), blind rendezvous mailbox (`VRM1`), P2P overlay
//!   allocation, ICE-lite `VRP2` direct-path validation, consent freshness, and
//!   validated endpoint migration.
//! - [`sans_io`] — direct access to the underlying sans-IO and trait-boundary crates.
//!
//! ## Quick start: 1-to-1 channel
//!
//! ```rust
//! # #[cfg(all(feature = "origin-crypto", feature = "os-rng"))]
//! # fn main() -> Result<(), vallum_protocol::Error> {
//! use vallum_protocol::{identity, Channel, HandshakeConfig, Initiator, Responder, Suite};
//!
//! let suite = Suite::preferred();
//! let alice = identity::generate(&suite)?;
//! let bob = identity::generate(&suite)?;
//! let alice_pub = alice.to_peer();
//! let bob_pub = bob.to_peer();
//!
//! // Alice initiates -> Bob accepts -> Alice finishes -> Bob finishes
//! let (initiator, init_hello) = Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub))?;
//! let (responder, resp_hello) =
//!     Responder::accept(HandshakeConfig::new(suite, &bob, &alice_pub), &init_hello)?;
//! let (mut alice_chan, init_conf) = initiator.finish(&resp_hello)?;
//! let mut bob_chan: Channel = responder.finish(&init_conf)?;
//!
//! let packet = alice_chan.seal(b"post-quantum hello")?;
//! assert_eq!(bob_chan.open(&packet)?, b"post-quantum hello");
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "origin-crypto", feature = "os-rng")))]
//! # fn main() {}
//! ```
//!
//! ## Quick start: Sans-IO `Device` with `HostRuntime`
//!
//! ```rust
//! # #[cfg(all(feature = "origin-crypto", feature = "os-rng", feature = "tunnel"))]
//! # fn main() -> Result<(), vallum_protocol::Error> {
//! use vallum_protocol::{identity, HostRuntime, PeerConfig, Prefix, Suite};
//!
//! let suite = Suite::preferred();
//! let alice = identity::generate(&suite)?;
//! let bob = identity::generate(&suite)?;
//! let mut runtime = HostRuntime::new();
//!
//! let _alice_device = runtime.create_device(
//!     suite,
//!     alice,
//!     vec![PeerConfig::new("bob", bob.to_peer())
//!         .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()])],
//! )?;
//!
//! let _bob_device = runtime.create_device(
//!     suite,
//!     bob,
//!     vec![],
//! )?;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "origin-crypto", feature = "os-rng", feature = "tunnel")))]
//! # fn main() {}
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod channel;
pub mod error;
pub mod identity;
pub mod runtime;

#[cfg(feature = "carrier")]
pub use vallum_carrier as carrier;
#[cfg(feature = "reach")]
pub use vallum_reach as reach;
#[cfg(feature = "tunnel")]
pub use vallum_tunnel as tunnel;

/// Direct access to the underlying sans-IO and trait-boundary crates.
pub mod sans_io {
    #[cfg(feature = "carrier")]
    pub use vallum_carrier as carrier;
    pub use vallum_core as core;
    pub use vallum_crypto as crypto;
    #[cfg(feature = "origin-crypto")]
    pub use vallum_crypto_sdk as crypto_sdk;
    #[cfg(feature = "reach")]
    pub use vallum_reach as reach;
    #[cfg(feature = "tunnel")]
    pub use vallum_tunnel as tunnel;
}

/// Convenient prelude importing the cohesive high-level `vallum-protocol` API.
pub mod prelude {
    #[cfg(all(feature = "os-rng", feature = "tunnel"))]
    pub use crate::runtime::HostRuntime;
    #[cfg(feature = "origin-crypto")]
    pub use crate::Suite;
    pub use crate::{
        identity, Channel, DeterministicAccept, DeterministicInit, Error, HandshakeConfig,
        InitHelloInfo, Initiator, PeerIdentity, Responder, SharedSecret, StaticIdentity,
    };
    #[cfg(feature = "tunnel")]
    pub use crate::{Action, Device, Event, PeerConfig, Prefix};
}

pub use channel::{
    Channel, DeterministicAccept, DeterministicInit, HandshakeConfig, InitHelloInfo, Initiator,
    Responder, DEFAULT_HANDSHAKE_READ_TIMEOUT, RETAIN_PREVIOUS_EPOCH_MS,
};
pub use error::{ClockError, EntropyError, Error};
pub use identity::{
    IdentityDocument, PeerIdentity, PublicLineError, SigningIdentity, StaticIdentity, Validity,
    PUBLIC_LINE_TAG,
};
#[cfg(all(feature = "os-rng", feature = "tunnel"))]
pub use runtime::HostRuntime;
#[cfg(feature = "os-rng")]
pub use runtime::OsRng;
pub use runtime::SystemClock;
pub use vallum_core::{Role, Tai64n};
pub use vallum_crypto::{CryptoSuite, Randomness, SharedSecret};
#[cfg(feature = "origin-crypto")]
pub use vallum_crypto_sdk::Suite;
#[cfg(feature = "tunnel")]
pub use vallum_tunnel::{Action, AllowedIps, Device, Event, PeerConfig, Prefix};
