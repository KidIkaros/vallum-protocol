// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! `VRL1` LAN presence — key-continuity multicast beacons (ADR-0075).
//!
//! Presence answers exactly one question: *is a machine I already trust
//! present on this segment right now, and at what endpoint candidates?*
//! It is never introduction and never authorization. Authentication is
//! symmetric key continuity — a full 256-bit keyed BLAKE3 authenticator
//! keyed by the pairwise presence key — so no public-key signature surface
//! appears anywhere in the beacon stream. Verified beacons make their
//! endpoints *candidates* for ADR-0064 path validation, never verdicts.
//!
//! This module owns no socket, clock, randomness source, or pin store
//! persistence. The edge owns multicast membership, TTL, emission cadence,
//! and the wall clock; the host owns the pin lifecycle (un-pinning must
//! erase the presence key — the machine assumes the pins it holds are the
//! sole source of presence truth).

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use crate::ReachError;

const MAGIC: &[u8; 4] = b"VRL1";
const VERSION: u8 = 0x01;
const TYPE_PRESENCE: u8 = 0x00;
const TYPE_OFFER: u8 = 0x01;
const TAG_LEN: usize = 32;
const NONCE_LEN: usize = 8;
const MAX_CAPS: usize = 4;
const MAX_ENDPOINTS: usize = 4;
const ENDPOINT_LEN: usize = 6;
const MAX_OFFER_LEN: usize = 1200;

/// Length of a pairwise presence key in bytes — full 256 bits, never truncated.
pub const PRESENCE_KEY_LEN: usize = 32;

/// Magic header for the in-tunnel presence-key provisioning frame (ADR-0075 §5).
pub const PROVISION_MAGIC: &[u8; 4] = b"VPR1";
/// Type tag byte identifying a 256-bit root presence key payload.
pub const PROVISION_TYPE_ROOT_KEY: u8 = 0x01;
/// Exact wire length of a `VPR1` provisioning frame (`4 + 1 + 32 = 37` bytes).
pub const PROVISION_FRAME_LEN: usize = 37;

/// Encode a `VPR1` in-tunnel provisioning frame carrying `root_key` (ADR-0075 §5).
///
/// The frame is written once by the serving side inside an already-authenticated
/// tunnel session before any application byte flows.
#[must_use]
pub fn encode_provision_frame(root_key: &PresenceKey) -> [u8; PROVISION_FRAME_LEN] {
    let mut out = [0u8; PROVISION_FRAME_LEN];
    out[..4].copy_from_slice(PROVISION_MAGIC);
    out[4] = PROVISION_TYPE_ROOT_KEY;
    out[5..].copy_from_slice(&root_key.0);
    out
}

/// Strictly decode a `VPR1` in-tunnel provisioning frame (exact 37 bytes).
///
/// Fails closed on any length, magic, or type mismatch so a skewed or corrupt
/// peer closes loudly rather than splicing 37 bytes into application data.
pub fn decode_provision_frame(bytes: &[u8]) -> Result<PresenceKey, ReachError> {
    if bytes.len() != PROVISION_FRAME_LEN {
        return Err(ReachError::WireFormat(
            "VPR1 provision frame must be exactly 37 bytes",
        ));
    }
    if &bytes[..4] != PROVISION_MAGIC {
        return Err(ReachError::WireFormat("invalid VPR1 provision frame magic"));
    }
    if bytes[4] != PROVISION_TYPE_ROOT_KEY {
        return Err(ReachError::WireFormat(
            "unsupported VPR1 provision frame type",
        ));
    }
    let mut key = [0u8; PRESENCE_KEY_LEN];
    key.copy_from_slice(&bytes[5..]);
    Ok(PresenceKey::from_bytes(key))
}

/// A pairwise presence key, scrubbed on drop. Public-key-free authentication:
/// continuity of presence is continuity of this symmetric material.
#[derive(Clone, PartialEq, Eq)]
pub struct PresenceKey(pub [u8; PRESENCE_KEY_LEN]);

impl PresenceKey {
    /// Wrap raw key bytes.
    pub fn from_bytes(bytes: [u8; PRESENCE_KEY_LEN]) -> Self {
        Self(bytes)
    }

    fn authenticator(&self, message: &[u8]) -> [u8; TAG_LEN] {
        *blake3::keyed_hash(&self.0, message).as_bytes()
    }
}

impl Drop for PresenceKey {
    fn drop(&mut self) {
        vallum_crypto::scrub(&mut self.0);
    }
}

impl std::fmt::Debug for PresenceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PresenceKey([REDACTED])")
    }
}

/// One endpoint candidate announced in a beacon: IPv4 address + port, packed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceEndpoint {
    /// The candidate address.
    pub addr: Ipv4Addr,
    /// The candidate port.
    pub port: u16,
}

/// A decoded `VRL1` datagram, before any authentication verdict.
///
/// For type `0x00` the authenticator bytes are carried unverified — the
/// receiver's trial-verification over the pin store is what identifies the
/// peer; key identifiers are absent by design because they would reintroduce
/// correlatability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceDatagram {
    /// Steady-state keyed presence (`type 0x00`).
    Presence {
        /// Random per-emission nonce.
        nonce: u64,
        /// Coarse capability classes — integrity-protected, not confidential.
        capabilities: Vec<u8>,
        /// Endpoint candidates, plural by design; never a committed primary.
        endpoints: Vec<PresenceEndpoint>,
        /// The unverified 256-bit keyed authenticator.
        authenticator: [u8; TAG_LEN],
        /// The exact wire bytes the authenticator covers (everything before it).
        authenticated_prefix: Vec<u8>,
    },
    /// Open pairing invitation (`type 0x01`) — unsigned by design; the
    /// human-verified ceremony is the security boundary, the beacon only
    /// its transport.
    Offer {
        /// Random per-emission nonce.
        nonce: u64,
        /// Coarse capability classes.
        capabilities: Vec<u8>,
        /// Endpoint candidates.
        endpoints: Vec<PresenceEndpoint>,
        /// The encrypted pairing M1 payload, opaque to this layer.
        offer: Vec<u8>,
    },
}

fn encode_header(
    out: &mut Vec<u8>,
    kind: u8,
    nonce: u64,
    capabilities: &[u8],
    endpoints: &[PresenceEndpoint],
) {
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.push(capabilities.len() as u8);
    out.extend_from_slice(capabilities);
    out.push(endpoints.len() as u8);
    for ep in endpoints {
        out.extend_from_slice(&ep.addr.octets());
        out.extend_from_slice(&ep.port.to_be_bytes());
    }
}

fn validate_shape(capabilities: &[u8], endpoints: &[PresenceEndpoint]) -> Result<(), ReachError> {
    if capabilities.len() > MAX_CAPS {
        return Err(ReachError::WireFormat(
            "presence capabilities exceed four classes",
        ));
    }
    if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
        return Err(ReachError::WireFormat(
            "presence carries one to four endpoint candidates",
        ));
    }
    Ok(())
}

/// Encode a keyed PRESENCE beacon. The nonce is caller-drawn randomness —
/// the edge owns its randomness source; uniqueness per emission is what
/// the anti-replay window assumes.
pub fn encode_presence(
    key: &PresenceKey,
    nonce: u64,
    capabilities: &[u8],
    endpoints: &[PresenceEndpoint],
) -> Result<Vec<u8>, ReachError> {
    validate_shape(capabilities, endpoints)?;
    let mut out = Vec::with_capacity(52 + capabilities.len() + ENDPOINT_LEN * endpoints.len());
    encode_header(&mut out, TYPE_PRESENCE, nonce, capabilities, endpoints);
    let tag = key.authenticator(&out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Encode a PRESENCE+OFFER beacon. Type `0x01` is emitted only while an
/// operator has explicitly opened pairing — implementations must never emit
/// offers automatically.
pub fn encode_offer(
    nonce: u64,
    capabilities: &[u8],
    endpoints: &[PresenceEndpoint],
    offer: &[u8],
) -> Result<Vec<u8>, ReachError> {
    validate_shape(capabilities, endpoints)?;
    if offer.is_empty() || offer.len() > MAX_OFFER_LEN {
        return Err(ReachError::WireFormat(
            "presence offer payload out of bounds",
        ));
    }
    let mut out =
        Vec::with_capacity(17 + capabilities.len() + ENDPOINT_LEN * endpoints.len() + offer.len());
    encode_header(&mut out, TYPE_OFFER, nonce, capabilities, endpoints);
    out.extend_from_slice(&(offer.len() as u16).to_be_bytes());
    out.extend_from_slice(offer);
    Ok(out)
}

/// Decode a `VRL1` datagram strictly: exact length arithmetic, bounded
/// fields, no trailing bytes. A decode failure is noise, not a protocol
/// error worth surfacing — the caller drops it silently.
pub fn decode_presence(bytes: &[u8]) -> Result<PresenceDatagram, ReachError> {
    if bytes.len() < 15 || &bytes[..4] != MAGIC {
        return Err(ReachError::WireFormat("not a VRL1 datagram"));
    }
    if bytes[4] != VERSION {
        return Err(ReachError::WireFormat("unsupported VRL1 version"));
    }
    let kind = bytes[5];
    let nonce = u64::from_be_bytes(
        bytes[6..6 + NONCE_LEN]
            .try_into()
            .map_err(|_| ReachError::WireFormat("presence nonce truncated"))?,
    );
    let caps_len = bytes[14] as usize;
    if caps_len > MAX_CAPS {
        return Err(ReachError::WireFormat(
            "presence capabilities length out of bounds",
        ));
    }
    let endpoint_count_off = 15 + caps_len;
    if bytes.len() <= endpoint_count_off {
        return Err(ReachError::WireFormat("truncated presence datagram"));
    }
    let endpoint_count = bytes[endpoint_count_off] as usize;
    if endpoint_count == 0 || endpoint_count > MAX_ENDPOINTS {
        return Err(ReachError::WireFormat(
            "presence endpoint count out of bounds",
        ));
    }
    let endpoints_off = endpoint_count_off + 1;
    let endpoints_len = endpoint_count * ENDPOINT_LEN;
    if bytes.len() < endpoints_off + endpoints_len {
        return Err(ReachError::WireFormat("truncated presence endpoint list"));
    }
    let capabilities = bytes[15..endpoint_count_off].to_vec();
    let mut endpoints = Vec::with_capacity(endpoint_count);
    for i in 0..endpoint_count {
        let off = endpoints_off + i * ENDPOINT_LEN;
        endpoints.push(PresenceEndpoint {
            addr: Ipv4Addr::new(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]),
            port: u16::from_be_bytes([bytes[off + 4], bytes[off + 5]]),
        });
    }
    let tail = endpoints_off + endpoints_len;
    match kind {
        TYPE_PRESENCE => {
            if bytes.len() != tail + TAG_LEN {
                return Err(ReachError::WireFormat(
                    "presence authenticator length mismatch",
                ));
            }
            let mut authenticator = [0u8; TAG_LEN];
            authenticator.copy_from_slice(&bytes[tail..]);
            Ok(PresenceDatagram::Presence {
                nonce,
                capabilities,
                endpoints,
                authenticator,
                authenticated_prefix: bytes[..tail].to_vec(),
            })
        }
        TYPE_OFFER => {
            if bytes.len() < tail + 2 {
                return Err(ReachError::WireFormat("truncated presence offer length"));
            }
            let offer_len = u16::from_be_bytes([bytes[tail], bytes[tail + 1]]) as usize;
            if offer_len == 0 || offer_len > MAX_OFFER_LEN || bytes.len() != tail + 2 + offer_len {
                return Err(ReachError::WireFormat("presence offer length mismatch"));
            }
            Ok(PresenceDatagram::Offer {
                nonce,
                capabilities,
                endpoints,
                offer: bytes[tail + 2..].to_vec(),
            })
        }
        _ => Err(ReachError::WireFormat("unknown VRL1 type")),
    }
}

/// Derive a directional presence key from the pairwise root — the
/// implementation-contact refinement ADR-0075 was amended with: emission
/// and verification keys are direction-separated, so a reflected or looped
/// emission keyed X→Y never verifies as presence at X (which verifies only
/// Y→X). Both sides compute identical keys because both know both
/// fingerprints; `emitter_fp` first, `peer_fp` second, and the verifier
/// simply reverses the pair. BLAKE3's own derive-key construction supplies
/// the domain separation.
pub fn derive_directional_key(root: &[u8; 32], emitter_fp: &str, peer_fp: &str) -> [u8; 32] {
    let context = format!("vallum presence v1 directional {emitter_fp} {peer_fp}");
    let mut hasher = blake3::Hasher::new_derive_key(&context);
    hasher.update(root);
    *hasher.finalize().as_bytes()
}

/// Constant-time tag equality — the trial-verification comparison never
/// short-circuits on position.
fn tags_equal(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Local presence timing and admission policy.
///
/// These are host tunables, not wire consensus constants. The defaults
/// implement ADR-0075's cadence assumptions: one beacon per 1–2 seconds,
/// present→stale after roughly three missed cadences, stale→absent when a
/// reconnection-oriented consumer should stop treating the peer as nearby.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceConfig {
    /// Silence after which a present peer becomes stale.
    pub stale_after_ms: u64,
    /// Silence after which a stale peer becomes absent.
    pub absent_after_ms: u64,
    /// Per-peer ring of recently seen nonces. Must cover at least the
    /// freshness window: at the slowest legitimate cadence the window holds
    /// `nonce_window / interval` seconds of history, and that must exceed
    /// `stale_after` or replays could pass once evicted.
    pub nonce_window: usize,
    /// Per-receiver ingestion budget in datagrams per interval — never
    /// per-source, because multicast sources are trivially spoofable.
    /// Excess is dropped before any trial verification begins.
    pub ingestion_budget: u32,
    /// The interval the ingestion budget applies to.
    pub ingestion_interval_ms: u64,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self {
            stale_after_ms: 6_000,
            absent_after_ms: 30_000,
            nonce_window: 64,
            ingestion_budget: 32,
            ingestion_interval_ms: 1_000,
        }
    }
}

impl PresenceConfig {
    fn validate(self) -> Result<Self, ReachError> {
        if self.stale_after_ms == 0
            || self.absent_after_ms <= self.stale_after_ms
            || self.nonce_window == 0
            || self.ingestion_budget == 0
            || self.ingestion_interval_ms == 0
        {
            return Err(ReachError::WireFormat(
                "invalid presence timing configuration",
            ));
        }
        Ok(self)
    }
}

/// Liveness of one pinned peer, cadence-relative by the edge clock — the
/// design carries no synchronized-time assumption anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceLiveness {
    /// A valid beacon arrived within the freshness window.
    Present,
    /// Silence beyond the freshness window but inside absence — the peer may
    /// be restarting or the segment may be dropping multicast.
    Stale,
    /// No verifiable presence. The initial state, and the terminal state of
    /// long silence.
    Absent,
}

/// Event emitted by the presence machine for the edge to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PresenceEvent {
    /// A valid beacon for a pinned peer: the endpoints are *candidates* for
    /// ADR-0064 path validation — input to validation machinery, never
    /// verdicts. Emitted on every accepted beacon; identical repeats of an
    /// already-seen nonce are dropped before this.
    Present {
        /// Index of the pin whose presence key verified.
        pin: usize,
        /// Endpoint candidates from the beacon.
        endpoints: Vec<PresenceEndpoint>,
        /// Capability classes from the beacon.
        capabilities: Vec<u8>,
    },
    /// A pinned peer transitioned present → stale.
    Stale {
        /// Index of the pin.
        pin: usize,
    },
    /// A pinned peer transitioned to absent.
    Absent {
        /// Index of the pin.
        pin: usize,
    },
    /// An unsigned pairing offer arrived. Surfacing this as an introduction
    /// opportunity is a product decision; the human-gated ceremony is the
    /// entire security boundary.
    Offer {
        /// The encrypted pairing M1 payload.
        offer: Vec<u8>,
        /// Source address of the datagram, for reply addressing.
        source: Ipv4Addr,
    },
}

struct PinState {
    key: PresenceKey,
    liveness: PresenceLiveness,
    last_seen_ms: Option<u64>,
    seen_nonces: VecDeque<u64>,
}

/// The sans-IO presence machine. Owns the pin set the host gives it, the
/// acceptance predicates, and the liveness transitions; returns events.
/// Trial verification cost is bounded by the pin count — the design assumes
/// LAN-scale pin stores (tens, not thousands); the ingestion budget drops
/// excess before any cryptographic work begins.
pub struct PresenceMachine {
    config: PresenceConfig,
    pins: Vec<Option<PinState>>,
    local_addrs: Vec<Ipv4Addr>,
    ingestion_count: u32,
    ingestion_window_start_ms: u64,
    failed_authentications: u64,
    malformed: u64,
    budget_dropped: u64,
}

/// Shape metadata only — the pins carry presence keys, and key material
/// must never reach a log line through a casual `{:?}` (channel.rs sets
/// the same redaction pattern for handshake state).
impl std::fmt::Debug for PresenceMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceMachine")
            .field("pin_count", &self.pins.len())
            .field("ingestion_count", &self.ingestion_count)
            .field("failed_authentications", &self.failed_authentications)
            .field("malformed", &self.malformed)
            .field("budget_dropped", &self.budget_dropped)
            .finish_non_exhaustive()
    }
}

impl PresenceMachine {
    /// Construct with validated configuration.
    pub fn new(config: PresenceConfig) -> Result<Self, ReachError> {
        Ok(Self {
            config: config.validate()?,
            pins: Vec::new(),
            local_addrs: Vec::new(),
            ingestion_count: 0,
            ingestion_window_start_ms: 0,
            failed_authentications: 0,
            malformed: 0,
            budget_dropped: 0,
        })
    }

    /// The receiver's own addresses — beacons arriving from them are
    /// self-reception noise via loopback-on multicast, never presence.
    /// The edge updates this set as interfaces change.
    pub fn set_local_addrs(&mut self, addrs: Vec<Ipv4Addr>) {
        self.local_addrs = addrs;
    }

    /// Register a pinned peer's presence key. Returns the pin index events
    /// will carry. Un-pinning is [`Self::remove_pin`] — the erasure obligation
    /// of ADR-0075 §5 lives there, not here.
    pub fn add_pin(&mut self, key: PresenceKey) -> usize {
        if let Some((idx, slot)) = self.pins.iter_mut().enumerate().find(|(_, p)| p.is_none()) {
            *slot = Some(PinState {
                key,
                liveness: PresenceLiveness::Absent,
                last_seen_ms: None,
                seen_nonces: VecDeque::new(),
            });
            return idx;
        }
        self.pins.push(Some(PinState {
            key,
            liveness: PresenceLiveness::Absent,
            last_seen_ms: None,
            seen_nonces: VecDeque::new(),
        }));
        self.pins.len() - 1
    }

    /// Erase a pin and its presence key — the un-pinning erasure obligation.
    /// After this returns, no beacon from that peer can ever verify again;
    /// the key material is scrubbed on drop.
    pub fn remove_pin(&mut self, pin: usize) {
        if pin < self.pins.len() {
            self.pins[pin] = None;
        }
    }

    /// Liveness snapshot for one pin, evaluated now.
    pub fn liveness(&self, pin: usize) -> Option<PresenceLiveness> {
        self.pins
            .get(pin)
            .and_then(|p| p.as_ref())
            .map(|p| p.liveness)
    }

    /// Counter: beacons carrying structurally valid VRL1 framing whose
    /// authenticator matched no pinned key. A pinned peer going absent while
    /// this counter accumulates is the stale-presence-key signal of §5 —
    /// surfacing it proportionally is the product's call.
    pub fn failed_authentications(&self) -> u64 {
        self.failed_authentications
    }

    /// Counter: undecodable datagrams dropped as noise.
    pub fn malformed(&self) -> u64 {
        self.malformed
    }

    /// Counter: datagrams dropped by the ingestion budget before any
    /// cryptographic work.
    pub fn budget_dropped(&self) -> u64 {
        self.budget_dropped
    }

    fn ingestion_admits(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.ingestion_window_start_ms)
            >= self.config.ingestion_interval_ms
        {
            self.ingestion_window_start_ms = now_ms;
            self.ingestion_count = 0;
        }
        if self.ingestion_count >= self.config.ingestion_budget {
            self.budget_dropped += 1;
            return false;
        }
        self.ingestion_count += 1;
        true
    }

    /// Ingest one datagram received on the multicast socket. `source` is the
    /// datagram's source address as reported by the socket — used only for
    /// self-reception filtering and offer reply addressing, never trusted.
    pub fn ingest(&mut self, now_ms: u64, source: Ipv4Addr, bytes: &[u8]) -> Vec<PresenceEvent> {
        let mut events = Vec::new();
        if self.local_addrs.contains(&source) {
            return events;
        }
        if !self.ingestion_admits(now_ms) {
            return events;
        }
        let datagram = match decode_presence(bytes) {
            Ok(d) => d,
            Err(_) => {
                self.malformed += 1;
                return events;
            }
        };
        match datagram {
            PresenceDatagram::Offer { offer, .. } => {
                events.push(PresenceEvent::Offer { offer, source });
            }
            PresenceDatagram::Presence {
                nonce,
                capabilities,
                endpoints,
                authenticator,
                authenticated_prefix,
            } => {
                let mut matched = None;
                for (idx, slot) in self.pins.iter().enumerate() {
                    let Some(state) = slot else { continue };
                    let expected = state.key.authenticator(&authenticated_prefix);
                    if tags_equal(&expected, &authenticator) {
                        matched = Some(idx);
                        break;
                    }
                }
                let Some(pin) = matched else {
                    self.failed_authentications += 1;
                    return events;
                };
                let Some(state) = self.pins.get_mut(pin).and_then(|p| p.as_mut()) else {
                    return events;
                };
                if state.seen_nonces.contains(&nonce) {
                    return events;
                }
                state.seen_nonces.push_back(nonce);
                while state.seen_nonces.len() > self.config.nonce_window {
                    state.seen_nonces.pop_front();
                }
                let was = state.liveness;
                state.liveness = PresenceLiveness::Present;
                state.last_seen_ms = Some(now_ms);
                events.push(PresenceEvent::Present {
                    pin,
                    endpoints,
                    capabilities,
                });
                let _ = was;
            }
        }
        events
    }

    /// Advance liveness by the edge clock. Cadence-relative, never
    /// timestamp-based: silence alone drives present → stale → absent.
    pub fn poll(&mut self, now_ms: u64) -> Vec<PresenceEvent> {
        let mut events = Vec::new();
        for (idx, slot) in self.pins.iter_mut().enumerate() {
            let Some(state) = slot else { continue };
            let Some(last) = state.last_seen_ms else {
                continue;
            };
            let silence = now_ms.saturating_sub(last);
            match state.liveness {
                PresenceLiveness::Present if silence >= self.config.stale_after_ms => {
                    state.liveness = PresenceLiveness::Stale;
                    events.push(PresenceEvent::Stale { pin: idx });
                    if silence >= self.config.absent_after_ms {
                        state.liveness = PresenceLiveness::Absent;
                        events.push(PresenceEvent::Absent { pin: idx });
                    }
                }
                PresenceLiveness::Stale if silence >= self.config.absent_after_ms => {
                    state.liveness = PresenceLiveness::Absent;
                    events.push(PresenceEvent::Absent { pin: idx });
                }
                _ => {}
            }
        }
        events
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(byte: u8) -> PresenceKey {
        PresenceKey::from_bytes([byte; PRESENCE_KEY_LEN])
    }

    fn endpoints() -> Vec<PresenceEndpoint> {
        vec![PresenceEndpoint {
            addr: Ipv4Addr::new(192, 168, 1, 40),
            port: 51822,
        }]
    }

    #[test]
    fn presence_roundtrips_through_the_codec() {
        let k = key(7);
        let bytes = encode_presence(&k, 42, &[1], &endpoints()).unwrap();
        let decoded = decode_presence(&bytes).unwrap();
        let PresenceDatagram::Presence {
            nonce,
            capabilities,
            endpoints: eps,
            authenticator,
            authenticated_prefix,
        } = decoded
        else {
            panic!("expected presence");
        };
        assert_eq!(nonce, 42);
        assert_eq!(capabilities, vec![1]);
        assert_eq!(eps, endpoints());
        assert_eq!(k.authenticator(&authenticated_prefix), authenticator);
    }

    #[test]
    fn offer_roundtrips_without_any_authenticator() {
        let bytes = encode_offer(7, &[1], &endpoints(), b"encrypted-m1").unwrap();
        let decoded = decode_presence(&bytes).unwrap();
        let PresenceDatagram::Offer { offer, nonce, .. } = decoded else {
            panic!("expected offer");
        };
        assert_eq!(offer, b"encrypted-m1");
        assert_eq!(nonce, 7);
    }

    #[test]
    fn decode_refuses_truncation_garbage_and_wrong_lengths() {
        let k = key(7);
        let valid = encode_presence(&k, 1, &[1], &endpoints()).unwrap();
        assert!(decode_presence(&valid[..valid.len() - 1]).is_err());
        assert!(decode_presence(&[]).is_err());
        let mut wrong_magic = valid.clone();
        wrong_magic[0] = b'X';
        assert!(decode_presence(&wrong_magic).is_err());
        let mut wrong_version = valid.clone();
        wrong_version[4] = 0x02;
        assert!(decode_presence(&wrong_version).is_err());
        let mut wrong_type = valid.clone();
        wrong_type[5] = 0x07;
        assert!(decode_presence(&wrong_type).is_err());
        // trailing garbage after a valid frame is a length mismatch, not a parse
        let mut padded = valid.clone();
        padded.push(0);
        assert!(decode_presence(&padded).is_err());
    }

    #[test]
    fn encode_refuses_out_of_bounds_shapes() {
        let k = key(1);
        assert!(encode_presence(&k, 1, &[1, 2, 3, 4, 5], &endpoints()).is_err());
        assert!(encode_presence(&k, 1, &[1], &[]).is_err());
        let five = vec![
            endpoints()[0],
            endpoints()[0],
            endpoints()[0],
            endpoints()[0],
            endpoints()[0],
        ];
        assert!(encode_presence(&k, 1, &[1], &five).is_err());
        assert!(encode_offer(1, &[1], &endpoints(), &[]).is_err());
    }

    fn machine() -> PresenceMachine {
        PresenceMachine::new(PresenceConfig::default()).unwrap()
    }

    #[test]
    fn a_valid_beacon_makes_the_pinned_peer_present() {
        let mut m = machine();
        let pin = m.add_pin(key(9));
        let bytes = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        let events = m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        assert_eq!(events.len(), 1);
        let PresenceEvent::Present {
            pin: p,
            endpoints: eps,
            ..
        } = &events[0]
        else {
            panic!("expected present");
        };
        assert_eq!(*p, pin);
        assert_eq!(*eps, endpoints());
        assert_eq!(m.liveness(pin), Some(PresenceLiveness::Present));
    }

    #[test]
    fn a_beacon_keyed_for_nobody_counts_as_a_failed_authentication() {
        let mut m = machine();
        m.add_pin(key(9));
        let bytes = encode_presence(&key(8), 1, &[1], &endpoints()).unwrap();
        let events = m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        assert!(events.is_empty());
        assert_eq!(m.failed_authentications(), 1);
    }

    #[test]
    fn trial_verification_identifies_which_pin_of_several() {
        let mut m = machine();
        let first = m.add_pin(key(1));
        let second = m.add_pin(key(2));
        let bytes = encode_presence(&key(2), 1, &[1], &endpoints()).unwrap();
        let events = m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        let PresenceEvent::Present { pin, .. } = &events[0] else {
            panic!("expected present");
        };
        assert_eq!(*pin, second);
        assert_ne!(*pin, first);
    }

    #[test]
    fn a_replayed_nonce_is_dropped_but_a_distinct_one_updates() {
        let mut m = machine();
        let pin = m.add_pin(key(9));
        let bytes = encode_presence(&key(9), 100, &[1], &endpoints()).unwrap();
        assert_eq!(
            m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes)
                .len(),
            1
        );
        // identical datagram — duplicate delivery or replay — dropped
        assert!(m
            .ingest(1_100, Ipv4Addr::new(192, 168, 1, 40), &bytes)
            .is_empty());
        // a fresh nonce at the next cadence tick is accepted
        let next = encode_presence(&key(9), 101, &[1], &endpoints()).unwrap();
        assert_eq!(
            m.ingest(2_500, Ipv4Addr::new(192, 168, 1, 40), &next).len(),
            1
        );
        assert_eq!(m.liveness(pin), Some(PresenceLiveness::Present));
    }

    #[test]
    fn the_nonce_window_evicts_in_order() {
        let mut m = PresenceMachine::new(PresenceConfig {
            nonce_window: 3,
            ..PresenceConfig::default()
        })
        .unwrap();
        m.add_pin(key(9));
        for nonce in 1..=4u64 {
            let bytes = encode_presence(&key(9), nonce, &[1], &endpoints()).unwrap();
            assert_eq!(
                m.ingest(nonce * 1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes)
                    .len(),
                1
            );
        }
        // nonce 2 is still inside the window [2,3,4] and drops
        let replay2 = encode_presence(&key(9), 2, &[1], &endpoints()).unwrap();
        assert!(m
            .ingest(5_000, Ipv4Addr::new(192, 168, 1, 40), &replay2)
            .is_empty());
        // nonce 1 has been evicted by the window of 3 — a replay of it now passes
        // the nonce check, which the ADR accepts: the window-size arithmetic is
        // documented policy, and candidacy-not-verdict caps the cost.
        let replay = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        assert_eq!(
            m.ingest(5_100, Ipv4Addr::new(192, 168, 1, 40), &replay)
                .len(),
            1
        );
    }

    #[test]
    fn silence_drives_present_to_stale_to_absent() {
        let mut m = machine();
        let pin = m.add_pin(key(9));
        let bytes = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        // within the freshness window: no transition
        assert!(m.poll(5_000).is_empty());
        // past stale_after (6s): stale
        let events = m.poll(8_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, PresenceEvent::Stale { pin: p } if *p == pin)));
        assert_eq!(m.liveness(pin), Some(PresenceLiveness::Stale));
        // past absent_after (30s): absent
        let events = m.poll(32_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, PresenceEvent::Absent { pin: p } if *p == pin)));
        assert_eq!(m.liveness(pin), Some(PresenceLiveness::Absent));
    }

    #[test]
    fn a_long_silence_jumps_straight_through_stale_to_absent_with_both_events() {
        let mut m = machine();
        let _pin = m.add_pin(key(9));
        let bytes = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        let events = m.poll(40_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, PresenceEvent::Stale { .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, PresenceEvent::Absent { .. })));
    }

    #[test]
    fn self_reception_is_noise_not_presence() {
        let mut m = machine();
        m.add_pin(key(9));
        m.set_local_addrs(vec![Ipv4Addr::new(192, 168, 1, 40)]);
        let bytes = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        assert!(m
            .ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes)
            .is_empty());
    }

    #[test]
    fn the_ingestion_budget_drops_excess_before_crypto() {
        let mut m = PresenceMachine::new(PresenceConfig {
            ingestion_budget: 2,
            ingestion_interval_ms: 1_000,
            ..PresenceConfig::default()
        })
        .unwrap();
        m.add_pin(key(9));
        let src = Ipv4Addr::new(192, 168, 1, 40);
        for nonce in 1..=4u64 {
            let bytes = encode_presence(&key(9), nonce, &[1], &endpoints()).unwrap();
            m.ingest(500, src, &bytes);
        }
        // budget of 2 per second: two admitted, two dropped pre-verification
        assert_eq!(m.budget_dropped(), 2);
        // the next interval resets the budget
        let bytes = encode_presence(&key(9), 99, &[1], &endpoints()).unwrap();
        assert_eq!(m.ingest(1_600, src, &bytes).len(), 1);
    }

    #[test]
    fn offers_surface_without_any_pin_at_all() {
        let mut m = machine();
        let bytes = encode_offer(1, &[1], &endpoints(), b"m1-payload").unwrap();
        let events = m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 50), &bytes);
        let PresenceEvent::Offer { offer, source } = &events[0] else {
            panic!("expected offer");
        };
        assert_eq!(offer, b"m1-payload");
        assert_eq!(*source, Ipv4Addr::new(192, 168, 1, 50));
    }

    #[test]
    fn removing_a_pin_erases_its_authority_immediately() {
        let mut m = machine();
        let pin = m.add_pin(key(9));
        let bytes = encode_presence(&key(9), 1, &[1], &endpoints()).unwrap();
        m.ingest(1_000, Ipv4Addr::new(192, 168, 1, 40), &bytes);
        assert_eq!(m.liveness(pin), Some(PresenceLiveness::Present));
        m.remove_pin(pin);
        // the same key now fails authentication — erasure is total
        let bytes2 = encode_presence(&key(9), 2, &[1], &endpoints()).unwrap();
        assert!(m
            .ingest(2_000, Ipv4Addr::new(192, 168, 1, 40), &bytes2)
            .is_empty());
        assert_eq!(m.failed_authentications(), 1);
        assert_eq!(m.liveness(pin), None);
    }

    #[test]
    fn directional_keys_separate_reflection_from_presence() {
        let root = [7u8; 32];
        let forward = derive_directional_key(&root, "fp-of-x", "fp-of-y");
        let backward = derive_directional_key(&root, "fp-of-y", "fp-of-x");
        assert_ne!(forward, backward);
        // deterministic — both sides compute identical keys from shared knowledge
        assert_eq!(forward, derive_directional_key(&root, "fp-of-x", "fp-of-y"));
        // a beacon keyed for the forward direction fails verification against the
        // backward key — reflection dies cryptographically
        let beacon =
            encode_presence(&PresenceKey::from_bytes(forward), 1, &[1], &endpoints()).unwrap();
        let decoded = decode_presence(&beacon).unwrap();
        let PresenceDatagram::Presence {
            authenticator,
            authenticated_prefix,
            ..
        } = decoded
        else {
            panic!("expected presence");
        };
        let forward_key = PresenceKey::from_bytes(forward);
        let backward_key = PresenceKey::from_bytes(backward);
        assert_eq!(
            forward_key.authenticator(&authenticated_prefix),
            authenticator
        );
        assert_ne!(
            backward_key.authenticator(&authenticated_prefix),
            authenticator
        );
    }

    #[test]
    fn presence_keys_do_not_debug_print_their_material() {
        let k = key(9);
        let debug = format!("{k:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("9,"));
    }

    #[test]
    fn provision_frame_roundtrips_and_rejects_malformed() {
        let k = key(42);
        let frame = encode_provision_frame(&k);
        assert_eq!(frame.len(), PROVISION_FRAME_LEN);
        assert_eq!(&frame[..4], PROVISION_MAGIC);
        assert_eq!(frame[4], PROVISION_TYPE_ROOT_KEY);
        assert_eq!(decode_provision_frame(&frame).unwrap().0, k.0);

        // Wrong lengths
        assert!(decode_provision_frame(&frame[..36]).is_err());
        let mut long = frame.to_vec();
        long.push(0);
        assert!(decode_provision_frame(&long).is_err());

        // Wrong magic
        let mut bad_magic = frame;
        bad_magic[0] = b'X';
        assert!(decode_provision_frame(&bad_magic).is_err());

        // Wrong type tag
        let mut bad_type = frame;
        bad_type[4] = 0x02;
        assert!(decode_provision_frame(&bad_type).is_err());
    }
}
