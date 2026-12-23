// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! The peer table's configuration half.
//!
//! A peer is a *public* key plus the addresses it is allowed to use. Nothing
//! secret lives here: the peer's KEM key is what the handshake encapsulates to,
//! its optional signing key is what a signature is checked against, and its
//! addresses are the cryptokey routing entry. Our own secrets live in
//! [`vallum_core::StaticIdentity`].
//!
//! Identity mode is **local policy and never negotiated**. A peer configured
//! with only a KEM key requires no signature; a peer configured with a signing
//! key must present one, and its absence or an unexpected signature fails the
//! handshake closed (P3). The wire says nothing about which mode a session is in,
//! so an attacker cannot downgrade one.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use vallum_core::identity::{PeerIdentity, Validity};
use vallum_core::shaping::Machine;
use vallum_crypto::SharedSecret;

use crate::routing::{AllowedIps, Prefix};

/// A handle to a configured peer.
///
/// Stable for the life of a [`crate::Device`]: peers are append-only, so an id
/// never refers to a different peer than it did when it was handed out. Actions
/// carry one so a caller can name a peer in a log without re-deriving the
/// mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(usize);

impl PeerId {
    /// The peer's position in the table.
    #[must_use]
    pub fn index(self) -> usize {
        self.0
    }

    /// Wrap a table position. Crate-internal: a caller gets its ids from
    /// [`crate::Device`], never invents one.
    #[must_use]
    pub(crate) fn from_index(index: usize) -> Self {
        Self(index)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// The public configuration of one peer.
///
/// Built with [`PeerConfig::new`] and the `with_*` setters, all of which are
/// additive and cheap to chain:
///
/// ```rust
/// use std::net::SocketAddr;
/// use vallum_core::identity::StaticIdentity;
/// use vallum_crypto_sdk::Suite;
/// use vallum_tunnel::{PeerConfig, Prefix};
///
/// let suite = Suite::preferred();
/// let peer_id = StaticIdentity::generate(&suite, &[9u8; 32]).unwrap().to_peer();
/// let config = PeerConfig::new("laptop", peer_id)
///     .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()])
///     .with_endpoint(SocketAddr::from(([203, 0, 113, 7], 51820)));
/// assert_eq!(config.name(), "laptop");
/// ```
#[derive(Debug, Clone)]
pub struct PeerConfig {
    name: String,
    identity: PeerIdentity,
    allowed_ips: AllowedIps,
    endpoint: Option<SocketAddr>,
    /// The configured PSK, if any. A peer secret, not part of the identity.
    preshared_key: Option<SharedSecret>,
    persistent_keepalive: Option<Duration>,
    /// Refuse a handshake from any address other than `endpoint`.
    pin_endpoint: bool,
    /// The window an identity document asserts, if this peer was configured
    /// with one. Checked at every handshake, so an expired credential fails
    /// closed even while the daemon runs.
    validity: Option<Validity>,
    /// Identities still accepted during a rotation, each with its own window.
    ///
    /// A rotation installs the new key here while the device still presents the
    /// old one, so there is no window in which the peer cannot connect. The
    /// entry is dropped by `peer finalize`.
    previous: Vec<AcceptedIdentity>,
    shaping: Vec<Machine>,
}

/// An identity a peer still accepts, besides its current one.
#[derive(Debug, Clone)]
pub struct AcceptedIdentity {
    identity: PeerIdentity,
    validity: Option<Validity>,
}

impl AcceptedIdentity {
    /// The identity itself.
    #[must_use]
    pub fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    /// The window its document asserted, if it came from one.
    #[must_use]
    pub fn validity(&self) -> Option<Validity> {
        self.validity
    }
}

impl PeerConfig {
    /// A peer known by its public identity.
    ///
    /// The default endpoint is `None`, which means *roaming from the peer's own
    /// handshakes*: the address is learned from the first authenticated message
    /// and then tracked. A peer that must be dialled needs
    /// [`Self::with_endpoint`].
    #[must_use]
    pub fn new(name: impl Into<String>, identity: PeerIdentity) -> Self {
        Self {
            name: name.into(),
            identity,
            allowed_ips: AllowedIps::default(),
            endpoint: None,
            preshared_key: None,
            persistent_keepalive: None,
            pin_endpoint: false,
            validity: None,
            previous: Vec::new(),
            shaping: Vec::new(),
        }
    }

    /// Rename the peer without changing its identity or sessions.
    pub fn set_name(&mut self, name: impl Into<String>) {
        self.name = name.into();
    }

    /// Rotate the configured identity: the replaced one stays accepted as a
    /// previous identity until [`Self::clear_previous`] retires it.
    ///
    /// Idempotent both ways: rotating onto the identity already in place does
    /// nothing, and a window that already holds an identity is not duplicated.
    /// Returns whether the configuration changed.
    pub(crate) fn rotate_identity(
        &mut self,
        identity: PeerIdentity,
        window: Option<Validity>,
    ) -> bool {
        let replaced = std::mem::replace(&mut self.identity, identity);
        if replaced.kem().as_bytes() == self.identity.kem().as_bytes() {
            return false;
        }
        let already = self
            .previous
            .iter()
            .any(|accepted| accepted.identity().kem().as_bytes() == replaced.kem().as_bytes());
        if already {
            return false;
        }
        self.previous.push(AcceptedIdentity {
            identity: replaced,
            // A document-asserted window stands. A runtime rotation asserts
            // none, so it gets the default window from the caller - without
            // one, the replaced key was accepted until somebody remembered
            // to run `peer finalize`, which nothing prompted.
            validity: self.validity.or(window),
        });
        true
    }

    /// Retire every accepted previous identity (`peer finalize`).
    /// Returns whether a window was open.
    pub(crate) fn clear_previous(&mut self) -> bool {
        if self.previous.is_empty() {
            return false;
        }
        self.previous.clear();
        true
    }

    /// The addresses this peer may send from and receive to.
    #[must_use]
    pub fn with_allowed_ips(mut self, nets: impl IntoIterator<Item = Prefix>) -> Self {
        self.allowed_ips = AllowedIps::new(nets.into_iter().collect());
        self
    }

    /// A static address to dial, instead of learning it from the peer.
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: SocketAddr) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Refuse to roam: only a handshake from `endpoint` is accepted.
    ///
    /// Pinning without an endpoint is incoherent — there would be no address to
    /// pin to — so this leaves the flag off and the caller is expected to have
    /// validated the pair.
    #[must_use]
    pub fn with_pinned_endpoint(mut self) -> Self {
        self.pin_endpoint = self.endpoint.is_some();
        self
    }

    /// Whether this peer refuses to roam.
    #[must_use]
    pub fn pin_endpoint(&self) -> bool {
        self.pin_endpoint
    }

    /// Attach the validity window an identity document asserted.
    #[must_use]
    pub fn with_validity(mut self, validity: Validity) -> Self {
        self.validity = Some(validity);
        self
    }

    /// The identity window, if this peer was configured with a document.
    #[must_use]
    pub fn validity(&self) -> Option<Validity> {
        self.validity
    }

    /// Accept one more identity while a rotation is in progress.
    #[must_use]
    pub fn with_previous_identity(
        mut self,
        identity: PeerIdentity,
        validity: Option<Validity>,
    ) -> Self {
        self.previous.push(AcceptedIdentity { identity, validity });
        self
    }

    /// The identities still accepted besides the current one.
    #[must_use]
    pub fn previous_identities(&self) -> &[AcceptedIdentity] {
        &self.previous
    }

    /// Require this peer to use a configured preshared key (G1).
    ///
    /// The key is mixed into the handshake's key schedule; it never appears on
    /// the wire, and the peer must be configured with the same one or the
    /// confirmation fails.
    #[must_use]
    pub fn with_preshared_key(mut self, psk: SharedSecret) -> Self {
        self.preshared_key = Some(psk);
        self
    }

    /// The configured PSK, if any.
    #[must_use]
    pub fn preshared_key(&self) -> Option<&SharedSecret> {
        self.preshared_key.as_ref()
    }

    /// Replace the PSK, as a runtime `set` does.
    pub fn set_preshared_key(&mut self, psk: Option<SharedSecret>) {
        self.preshared_key = psk;
    }

    /// Replace the allowed addresses, as a runtime `set` does.
    pub fn set_allowed_ips(&mut self, nets: Vec<Prefix>) {
        self.allowed_ips = AllowedIps::new(nets);
    }

    /// Append allowed addresses, as a runtime `set` without
    /// `replace_allowed_ips` does.
    pub fn add_allowed_ips(&mut self, nets: impl IntoIterator<Item = Prefix>) {
        let mut all = self.allowed_ips.nets().to_vec();
        all.extend(nets);
        self.allowed_ips = AllowedIps::new(all);
    }

    /// Replace the dialled endpoint, or clear it to roam.
    pub fn set_endpoint(&mut self, endpoint: Option<SocketAddr>) {
        self.endpoint = endpoint;
    }

    /// Replace the persistent keepalive interval.
    pub fn set_persistent_keepalive(&mut self, interval: Option<Duration>) {
        self.persistent_keepalive = interval;
    }

    /// Send an empty packet every `interval`, even with nothing to send.
    ///
    /// A peer is silent until it has something to say, and silence is what a NAT
    /// forgets first: the mapping was usually created by *our* outbound packet,
    /// so a peer behind one it did not create is unreachable until it speaks.
    /// With an interval the peer keeps talking, and the mapping stays warm.
    ///
    /// The interval is local policy and is never negotiated. It changes only the
    /// timing of packets the peer is already allowed to send, never their
    /// contents or their authenticity, so two ends may disagree about it freely.
    #[must_use]
    pub fn with_persistent_keepalive(mut self, interval: Duration) -> Self {
        self.persistent_keepalive = Some(interval);
        self
    }

    /// Traffic-analysis shaping machines for **this** peer's tunnel.
    ///
    /// Shaping is per-tunnel, not per-device: the machines observe one peer's
    /// sent and received packets, and a block holds only that peer's queue. Off
    /// unless machines are installed here.
    #[must_use]
    pub fn with_shaping(mut self, machines: Vec<Machine>) -> Self {
        self.shaping = machines;
        self
    }

    /// A human-readable name, for logs and configuration round-trips.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The peer's public identity — the KEM key, and the signing key if one is
    /// required.
    #[must_use]
    pub fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    /// The addresses this peer is responsible for.
    #[must_use]
    pub fn allowed_ips(&self) -> &AllowedIps {
        &self.allowed_ips
    }

    /// The configured address, if the peer is dialled rather than roaming.
    #[must_use]
    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }

    /// The configured keepalive interval, if the peer must hold a path open.
    #[must_use]
    pub fn persistent_keepalive(&self) -> Option<Duration> {
        self.persistent_keepalive
    }

    /// The shaping machines for this peer's tunnel.
    #[must_use]
    pub fn shaping(&self) -> &[Machine] {
        &self.shaping
    }
}
