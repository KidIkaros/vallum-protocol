// SPDX-License-Identifier: Apache-2.0

//! Per-peer runtime state: the handshake slots, the session, the queue, timers.

use super::*;
use vallum_core::identity::{PeerIdentity, Validity};

// ── per-peer runtime state ───────────────────────────────────────────

/// An in-flight handshake we are driving as the initiator.
///
/// The handshake is stored as its *inputs* rather than its outputs.
/// [`InitiatorState`] is consumed by [`initiator_process_resp`], so keeping it
/// would mean a single forged `RespHello` ends the attempt. Keeping the seed lets
/// the state be rebuilt — byte-identically — whenever it is needed, and makes a
/// failed `RespHello` a dropped packet instead of a lost handshake.
#[derive(Debug)]
pub(super) struct Initiating {
    pub(super) sender_index: u32,
    /// The epoch this handshake claims (ADR-0019): the current session's
    /// successor, or `0` when there is no session. Stored so the state can be
    /// rebuilt byte-identically — including the transcript binding — after a
    /// failed `RespHello`, and so the eventual `SessionKeys` install at the
    /// same value the `InitHello` committed to.
    pub(super) epoch: u64,
    pub(super) seed: [u8; 32],
    pub(super) timestamp: Tai64n,
    /// The `mac1` of the `InitHello` we sent. A cookie reply is keyed by it, so it
    /// has to be retained to read the answer to our own request.
    pub(super) mac1: [u8; MAC_SIZE],
    /// The `mac2` cookie, once one has been issued for our address.
    pub(super) cookie: Option<[u8; COOKIE_SIZE]>,
    /// The framed `InitHello` itself, so a retransmission never re-encapsulates.
    pub(super) init_hello: Vec<u8>,
    /// The op-A-keyed key a `RespHello` must carry a tag under (P6.8).
    ///
    /// Retained so a forged `RespHello` can be rejected **before** the state
    /// rebuild below, which costs an ephemeral keygen and an op-A
    /// encapsulation. Without it the tag would only save the two decapsulations
    /// that come after that rebuild.
    pub(super) resp_tag_key: [u8; RESP_TAG_SIZE],
}

/// An in-flight handshake we are answering.
#[derive(Debug)]
pub(super) struct Responding {
    pub(super) state: ResponderState,
    /// The address the `InitHello` came from. `RespHello` goes back there, but the
    /// peer's endpoint is not *committed* to it until the initiator proves its
    /// key.
    pub(super) source: SocketAddr,
}

/// Which handshake, if any, is in flight for a peer.
#[derive(Debug)]
pub(super) enum Handshake {
    /// Nothing outstanding.
    Idle,
    /// We sent an `InitHello` and are waiting for a `RespHello`.
    Initiating(Box<Initiating>),
    /// We answered an `InitHello` and are waiting for an `InitConf`.
    Responding(Box<Responding>),
}

impl Handshake {
    /// The index this handshake reserved, if any.
    pub(super) fn index(&self) -> Option<u32> {
        match self {
            Self::Idle => None,
            Self::Initiating(init) => Some(init.sender_index),
            Self::Responding(resp) => Some(resp.state.sender_index()),
        }
    }
}

/// The initiator's `InitConf`, retained so it can be retransmitted until the
/// responder proves it has the session. See the module docs.
#[derive(Debug)]
pub(super) struct PendingConf {
    pub(super) bytes: Vec<u8>,
    pub(super) first_ms: u64,
    pub(super) last_ms: u64,
}

/// One peer's live state.
#[derive(Debug)]
pub(super) struct Peer {
    pub(super) config: PeerConfig,
    /// The hint we resolve inbound `InitHello`s by, precomputed because it
    /// depends only on the peer's static public key.
    pub(super) hint: [u8; PEER_HINT_SIZE],
    /// Identities still accepted during a rotation, with their hints and
    /// windows. Empty outside a rotation.
    pub(super) previous: Vec<([u8; PEER_HINT_SIZE], PeerIdentity, Option<Validity>)>,
    pub(super) endpoint: Option<SocketAddr>,
    /// Exact local socket paired with `endpoint` by host validation.
    /// Configured endpoints have no validated local component until migration
    /// validation supplies one.
    pub(super) endpoint_local: Option<SocketAddr>,
    pub(super) session: Option<Session>,
    /// The index of the epoch retained receive-only, kept so it can be unmapped
    /// when that epoch is erased.
    pub(super) previous_own_index: Option<u32>,
    pub(super) handshake: Handshake,
    pub(super) timers: Timers,
    /// When this peer was last offered a reactive re-handshake from the data
    /// plane, so reinitiation stays within ADR-0019's per-peer budget.
    pub(super) last_reinit_ms: Option<u64>,
    /// When endpoint validation was last triggered for this peer.
    pub(super) last_endpoint_validation_ms: Option<u64>,
    pub(super) timestamp_guard: Tai64nGuard,
    pub(super) shaper: Shaper,
    pub(super) blocked_until: Option<u64>,
    /// When the next shaping wake-up is due, if a machine is armed for one.
    ///
    /// Distinct from [`Self::blocked_until`]: a block holds traffic that wants
    /// to go out, while a wake-up asks to be told that time has passed. The
    /// constant-rate floor needs the second, because the case it exists for is
    /// the one where nothing is queued.
    pub(super) shape_wake_ms: Option<u64>,
    /// When the peer's *persistent* keepalive is next due, if it has one.
    ///
    /// Separate from [`Timers`] on purpose: the reactive keepalive there answers
    /// silence we caused, while this one is due on a fixed schedule whether or
    /// not anybody spoke. `None` means the peer has none configured.
    pub(super) next_keepalive_ms: Option<u64>,
    pub(super) pending: VecDeque<Vec<u8>>,
    pub(super) pending_bytes: usize,
    pub(super) pending_conf: Option<PendingConf>,
    /// Every index currently routing to this peer, so the map can be rebuilt
    /// without leaking a stale entry on every rekey.
    pub(super) indices: Vec<u32>,
    pub(super) sent: u64,
    pub(super) delivered: u64,
    pub(super) dropped: u64,
    pub(super) rejected: u64,
    /// Authenticated datagrams dropped because the peer has no live session.
    pub(super) dropped_no_session: u64,
    /// Datagrams that failed to open: replay window, or authentication.
    pub(super) dropped_replay: u64,
    /// Datagrams that opened but whose inner source was outside `allowed_ips`.
    ///
    /// Kept apart from `dropped_replay` because the two have different causes
    /// and used to share one counter, which made an aggregate look like a
    /// diagnosis.
    pub(super) dropped_allowed_ips: u64,
    /// Reactive re-handshake offers made to this peer, per ADR-0019.
    pub(super) reinit_offered: u64,
    /// The most recent inner source address rejected by the `allowed_ips`
    /// check, or `None` if the packet did not parse as IP at all.
    ///
    /// A count says traffic is being refused; only the address says what is
    /// being refused, and that is the whole diagnosis.
    pub(super) last_rejected_source: Option<std::net::IpAddr>,
    /// Wire bytes sent and received for this peer (G2 counters).
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
    /// Datagram accounting for the current delivery window.
    pub(super) window: DeliveryWindow,
    /// When a datagram from this peer last opened, on the device's monotonic
    /// clock. `None` until the first one.
    ///
    /// Every other liveness signal here is a proxy — key age, handshake age,
    /// keepalive cadence, the delivery ratio of the last window. This is the
    /// one that answers "how long since anything actually arrived", which is
    /// the question a stalled tunnel asks and none of the proxies can answer:
    /// a ratio of 1 over an empty window reads healthy, and a handshake age
    /// only grows once rekeying has already stopped.
    pub(super) last_received_ms: Option<u64>,
    /// When a datagram was last sent to this peer, same clock.
    pub(super) last_sent_ms: Option<u64>,
    /// When the last handshake completed, for `show`.
    pub(super) last_handshake: Option<Tai64n>,
    /// A runtime `remove` marks the peer dead rather than shifting the table,
    /// so a `PeerId` never comes to mean a different peer.
    pub(super) removed: bool,
}

/// Datagram counts over a fixed window, for the delivery ratio.
///
/// Every other liveness signal in this device measures a proxy: key age,
/// handshake age, keepalive cadence. None of them can distinguish a tunnel that
/// carries traffic from one that handshakes perfectly and delivers one packet in
/// a hundred — which is a failure that was observed on a real deployment, with
/// `vallum status` reporting `up` throughout.
///
/// A count of "did we hear nothing" cannot see that either: 186 packets arriving
/// against 14 626 sent is not silence. A ratio can, because it compares the two
/// directions instead of asking whether one of them was zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct DeliveryWindow {
    pub started_ms: u64,
    pub sent: u64,
    pub received: u64,
    /// The window that closed most recently, so a ratio stays readable across a
    /// rollover instead of dropping to zero every time the clock turns over.
    pub last_sent: u64,
    pub last_received: u64,
}

impl DeliveryWindow {
    /// Start a new window if the current one has run its course.
    pub(super) fn roll(&mut self, now: u64, window_ms: u64) {
        if now.saturating_sub(self.started_ms) < window_ms {
            return;
        }
        self.last_sent = self.sent;
        self.last_received = self.received;
        self.sent = 0;
        self.received = 0;
        self.started_ms = now;
    }

    /// Datagrams sent and received in the most recent window that has data.
    #[must_use]
    pub(super) fn settled(&self) -> (u64, u64) {
        if self.sent > 0 || self.received > 0 {
            (self.sent, self.received)
        } else {
            (self.last_sent, self.last_received)
        }
    }
}

impl Peer {
    /// The identity a hint matched: `0` is the current one, `n > 0` is the
    /// `n`th previous identity.
    pub(super) fn identity_at(&self, which: usize) -> &PeerIdentity {
        if which == 0 {
            self.config.identity()
        } else {
            &self.previous[which - 1].1
        }
    }

    /// The window the matched identity asserted, if any.
    pub(super) fn validity_at(&self, which: usize) -> Option<Validity> {
        if which == 0 {
            self.config.validity()
        } else {
            self.previous[which - 1].2
        }
    }

    /// Whether this peer accepts `kem`, now or during a rotation.
    pub(super) fn accepts_kem(&self, kem: &[u8]) -> bool {
        self.config.identity().kem().as_bytes() == kem
            || self
                .previous
                .iter()
                .any(|(_, identity, _)| identity.kem().as_bytes() == kem)
    }

    pub(super) fn new(config: PeerConfig, suite: &dyn CryptoSuite, now_ms: u64) -> Self {
        let hint = peer_hint(suite, config.identity().kem());
        let previous = config
            .previous_identities()
            .iter()
            .map(|accepted| {
                (
                    peer_hint(suite, accepted.identity().kem()),
                    accepted.identity().clone(),
                    accepted.validity(),
                )
            })
            .collect();
        let shaper = Shaper::new(config.shaping().to_vec());
        let shape_wake_ms = shaper
            .wake_after()
            .map(|interval| now_ms.saturating_add(interval));
        // A configured endpoint is where we dial; roaming may replace it later,
        // but only with an address authenticated traffic arrived from.
        let endpoint = config.endpoint();
        let next_keepalive_ms = config
            .persistent_keepalive()
            .map(|interval| now_ms.saturating_add(keepalive_millis(interval)));
        Self {
            config,
            hint,
            previous,
            endpoint,
            endpoint_local: None,
            session: None,
            previous_own_index: None,
            handshake: Handshake::Idle,
            timers: Timers::new(now_ms),
            last_reinit_ms: None,
            last_endpoint_validation_ms: None,
            timestamp_guard: Tai64nGuard::new(),
            shaper,
            blocked_until: None,
            shape_wake_ms,
            next_keepalive_ms,
            pending: VecDeque::new(),
            pending_bytes: 0,
            pending_conf: None,
            indices: Vec::new(),
            sent: 0,
            delivered: 0,
            dropped_no_session: 0,
            dropped_replay: 0,
            dropped_allowed_ips: 0,
            reinit_offered: 0,
            last_rejected_source: None,
            dropped: 0,
            rejected: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            window: DeliveryWindow::default(),
            last_received_ms: None,
            last_sent_ms: None,
            last_handshake: None,
            removed: false,
        }
    }

    /// Whether a session is installed.
    pub(super) fn is_established(&self) -> bool {
        self.session.is_some()
    }
}

/// A configured keepalive interval in milliseconds.
///
/// Floored at one so an interval of zero — which a caller can express with a
/// sub-millisecond `Duration` — cannot make the deadline permanent.
pub(super) fn keepalive_millis(interval: Duration) -> u64 {
    u64::try_from(interval.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

#[cfg(test)]
mod delivery_window_tests {
    use super::DeliveryWindow;

    fn window(sent: u64, received: u64) -> DeliveryWindow {
        DeliveryWindow {
            sent,
            received,
            ..DeliveryWindow::default()
        }
    }

    #[test]
    fn a_window_keeps_its_counts_until_it_closes() {
        assert_eq!(window(100, 12).settled(), (100, 12));
    }

    #[test]
    fn closing_a_window_keeps_the_last_one_readable() {
        let mut open = window(100, 12);
        open.roll(60_000, 60_000);

        // The fresh window has nothing in it yet; the ratio must still describe
        // the window that just closed rather than collapsing to zero.
        assert_eq!(open.settled(), (100, 12));
        assert_eq!((open.sent, open.received), (0, 0));

        open.sent = 5;
        assert_eq!(
            open.settled(),
            (5, 0),
            "a live window wins once it has data"
        );
    }

    #[test]
    fn a_window_does_not_close_early() {
        let mut open = window(7, 0);
        open.roll(59_999, 60_000);
        assert_eq!(open.sent, 7);
    }
}
