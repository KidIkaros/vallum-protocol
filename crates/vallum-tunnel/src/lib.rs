// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! # vallum-tunnel
//!
//! Vallum's transport. It takes everything the lower crates established in
//! isolation — the hybrid handshake, the epoch axis, the cookie gate, the
//! traffic-shaping machines — and drives them for a table of peers, from events,
//! without touching the network itself.
//!
//! ```text
//!   UDP datagram ─┐                                   ┌─ send this datagram
//!   IP packet    ─┼─▶  Device::handle  ──▶ Vec<Action> ─┼─ deliver this IP packet
//!   timer tick   ─┘   (clock, rng)                     └─ a session was established
//! ```
//!
//! The transport reads no clock, opens no socket, generates no randomness and
//! speaks to no interface. A caller supplies a [`Clock`], a [`Randomness`], and
//! the events it has observed, and performs the [`Action`]s it gets back. The
//! payoff is a two-host interoperability test that runs *in memory*, and a whole
//! transport that can be replayed byte for byte.
//!
//! # The shape of a tunnel
//!
//! A [`Device`] holds a [`vallum_core::StaticIdentity`] and a table of
//! [`PeerConfig`]s. Each peer's `allowed_ips` are both the destinations routed
//! to it and the source addresses accepted from it — WireGuard's cryptokey
//! routing, with the inbound direction enforced as the anti-spoofing rule.
//! Nothing about the crypto is
//! negotiated: the peer table is policy, and a mismatch fails the handshake
//! closed.
//!
//! ```rust
//! use std::sync::Arc;
//! use vallum_core::identity::StaticIdentity;
//! use vallum_core::Tai64n;
//! use vallum_crypto_sdk::Suite;
//! use vallum_tunnel::{Clock, Device, Randomness};
//!
//! struct DeterministicRng(u8);
//! impl Randomness for DeterministicRng {
//!     fn fill(&mut self, out: &mut [u8]) {
//!         out.fill(self.0);
//!     }
//! }
//!
//! let suite = Arc::new(Suite::preferred());
//! let identity = StaticIdentity::generate(&*suite, &[1u8; 32]).unwrap();
//! let mut rng = DeterministicRng(0x42);
//! let mut device = Device::new(suite, identity, Vec::new(), &mut rng, 0).unwrap();
//! let clock = Clock::new(0, Tai64n::from_unix(0, 0));
//! let actions = device.poll(clock, &mut rng);
//! assert!(actions.is_empty());
//! ```
//!
//! # Modules
//!
//! - [`device`] — the peer table, the handshake driver, and the data plane.
//! - [`error`] — peer configuration and validation error types.
//! - [`peer`] — the public peer configuration and its handle.
//! - [`routing`] — cryptokey routing: prefix membership and the two address
//!   checks that keep a peer from speaking for a host it was not given.

#![forbid(unsafe_code)]

pub mod device;
pub mod error;
pub mod peer;
mod prefix;
pub mod routing;

pub use device::{
    Action, Clock, Device, Event, InboundCounterGapLossEstimate, PeerStats, Refusal,
    MAX_INJECTION_BURST, MAX_QUEUED_BYTES, MAX_QUEUED_PACKETS,
};
pub use error::ConfigError;
pub use peer::{PeerConfig, PeerId};
pub use routing::{packet_destination, packet_source, AllowedIps, Prefix};
pub use vallum_crypto::Randomness;
