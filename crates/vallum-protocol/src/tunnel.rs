// SPDX-License-Identifier: Apache-2.0

//! Layer-3 cryptokey-routed tunnel driver (`vallum-tunnel` facade).

use core::fmt;
#[cfg(feature = "os-rng")]
use std::net::SocketAddr;
use std::sync::Arc;

use vallum_crypto::CryptoSuite;
pub use vallum_tunnel::{
    Action, AllowedIps, Clock, ConfigError, Device, Event, PeerConfig, PeerId, PeerStats, Prefix,
    Randomness, Refusal,
};

#[cfg(feature = "os-rng")]
use crate::error::Error;
use crate::identity::Identity;
#[cfg(feature = "os-rng")]
use crate::runtime::{OsRng, SystemClock};

/// Builder for a Layer-3 [`Tunnel`] or sans-I/O [`Device`].
pub struct TunnelBuilder {
    suite: Arc<dyn CryptoSuite>,
    identity: Identity,
    peers: Vec<PeerConfig>,
}

impl fmt::Debug for TunnelBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelBuilder")
            .field("suite_id", &self.suite.suite_id())
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl TunnelBuilder {
    /// Creates a builder for `suite` and `identity`.
    #[must_use]
    pub fn new(suite: impl Into<Arc<dyn CryptoSuite>>, identity: Identity) -> Self {
        Self {
            suite: suite.into(),
            identity,
            peers: Vec::new(),
        }
    }

    /// Appends one configured peer.
    #[must_use]
    pub fn peer(mut self, peer: PeerConfig) -> Self {
        self.peers.push(peer);
        self
    }

    /// Appends multiple configured peers.
    #[must_use]
    pub fn peers(mut self, peers: impl IntoIterator<Item = PeerConfig>) -> Self {
        self.peers.extend(peers);
        self
    }

    /// Builds a [`Tunnel`] wired to [`SystemClock`] and [`OsRng`] (`os-rng` feature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if peers duplicate identities or claim overlapping prefixes.
    #[cfg(feature = "os-rng")]
    pub fn build(self) -> Result<Tunnel, Error> {
        let clock = SystemClock::new();
        let mut rng = OsRng::new();
        let device = Device::new(
            self.suite,
            self.identity.into_static(),
            self.peers,
            &mut rng,
            clock.monotonic_ms(),
        )?;
        Ok(Tunnel { device, clock, rng })
    }

    /// Builds a deterministic sans-I/O [`Device`] using caller-supplied `rng` and `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if peers duplicate identities or claim overlapping prefixes.
    pub fn build_sans_io(
        self,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Device, ConfigError> {
        Device::new(
            self.suite,
            self.identity.into_static(),
            self.peers,
            rng,
            now_ms,
        )
    }
}

/// High-level Layer-3 tunnel endpoint combining [`Device`] with [`SystemClock`] and [`OsRng`].
///
/// The tunnel itself opens no sockets or TUN interfaces, leaving transport I/O
/// to the caller while removing monotonic-clock and OS-entropy boilerplate.
#[cfg(feature = "os-rng")]
#[derive(Debug)]
pub struct Tunnel {
    device: Device,
    clock: SystemClock,
    rng: OsRng,
}

#[cfg(feature = "os-rng")]
impl Tunnel {
    /// Starts configuring a new [`Tunnel`].
    #[must_use]
    pub fn builder(suite: impl Into<Arc<dyn CryptoSuite>>, identity: Identity) -> TunnelBuilder {
        TunnelBuilder::new(suite, identity)
    }

    /// Feeds an inbound UDP/carrier datagram from `source` into the state machine.
    pub fn handle_datagram(&mut self, source: SocketAddr, bytes: Vec<u8>) -> Vec<Action> {
        let now = self.clock.now();
        self.device
            .handle(now, Event::Datagram { source, bytes }, &mut self.rng)
    }

    /// Feeds an outbound plaintext layer-3 IP packet into the state machine.
    pub fn handle_outbound_ip(&mut self, packet: Vec<u8>) -> Vec<Action> {
        let now = self.clock.now();
        self.device
            .handle(now, Event::OutboundIp { packet }, &mut self.rng)
    }

    /// Advances timers, retransmissions, keepalives, and shaper schedules.
    pub fn poll(&mut self) -> Vec<Action> {
        let now = self.clock.now();
        self.device.poll(now, &mut self.rng)
    }

    /// Adds a peer at runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config` duplicates an existing peer or overlaps prefixes.
    pub fn add_peer(&mut self, config: PeerConfig) -> Result<PeerId, ConfigError> {
        self.device.add_peer(config)
    }

    /// Borrows the underlying sans-I/O [`Device`].
    #[must_use]
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// Mutably borrows the underlying sans-I/O [`Device`].
    pub fn device_mut(&mut self) -> &mut Device {
        &mut self.device
    }

    /// Consumes this wrapper and returns the underlying sans-I/O [`Device`].
    #[must_use]
    pub fn into_device(self) -> Device {
        self.device
    }
}
