// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Tokio edge LAN presence driver and `VPR1` provisioning helpers (ADR-0075).
//!
//! `vallum-reach::presence` stays pure sans-IO; this module owns the multicast
//! UDP socket, TTL=1 / loopback-on configuration, wall-clock ticks, and
//! in-tunnel `VPR1` root-key provisioning frames over [`VallumStream`].

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use vallum_protocol::reach::presence::{
    decode_provision_frame, encode_offer, encode_presence, encode_provision_frame, PresenceConfig,
    PresenceEndpoint, PresenceEvent, PresenceKey, PresenceLiveness, PresenceMachine,
    PROVISION_FRAME_LEN,
};
use vallum_protocol::reach::ReachError;

use crate::{StreamError, VallumStream};

/// Shared LAN presence multicast group (ADR-0075 §9).
pub const DEFAULT_MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 73, 17);
/// Shared LAN presence multicast port (ADR-0075 §9).
pub const DEFAULT_MULTICAST_PORT: u16 = 51822;
/// Maximum UDP datagram size read per beacon poll.
const MAX_BEACON_BYTES: usize = 2048;

/// Configuration for binding a [`PresenceEdge`] multicast socket.
#[derive(Debug, Clone)]
pub struct PresenceEdgeConfig {
    /// IPv4 multicast group (defaults to [`DEFAULT_MULTICAST_GROUP`]).
    pub multicast_group: Ipv4Addr,
    /// UDP port (defaults to [`DEFAULT_MULTICAST_PORT`]).
    pub port: u16,
    /// Local interface address for multicast membership.
    pub interface: Ipv4Addr,
    /// Multicast TTL (defaults to `1` — segment-confined).
    pub ttl: u32,
    /// Enable multicast loopback so co-hosted peers discover each other.
    pub loopback: bool,
    /// Advisory emission cadence (defaults to 1500 ms).
    pub cadence: Duration,
    /// Sans-IO state machine timing and budget configuration.
    pub machine_config: PresenceConfig,
}

impl Default for PresenceEdgeConfig {
    fn default() -> Self {
        Self {
            multicast_group: DEFAULT_MULTICAST_GROUP,
            port: DEFAULT_MULTICAST_PORT,
            interface: Ipv4Addr::UNSPECIFIED,
            ttl: 1,
            loopback: true,
            cadence: Duration::from_millis(1_500),
            machine_config: PresenceConfig::default(),
        }
    }
}

/// Errors surfaced by [`PresenceEdge`] and `VPR1` provisioning helpers.
#[derive(Debug)]
#[non_exhaustive]
pub enum PresenceEdgeError {
    /// Socket or I/O failure.
    Io(io::Error),
    /// `VRL1` / `VPR1` codec or configuration error.
    Reach(ReachError),
    /// Underlying encrypted tunnel stream error during `VPR1` provisioning.
    Stream(StreamError),
}

impl fmt::Display for PresenceEdgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Reach(err) => fmt::Display::fmt(err, f),
            Self::Stream(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for PresenceEdgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Reach(_) => None,
            Self::Stream(err) => Some(err),
        }
    }
}

impl From<io::Error> for PresenceEdgeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ReachError> for PresenceEdgeError {
    fn from(err: ReachError) -> Self {
        Self::Reach(err)
    }
}

impl From<StreamError> for PresenceEdgeError {
    fn from(err: StreamError) -> Self {
        Self::Stream(err)
    }
}

/// Async UDP edge driver wrapping a sans-IO [`PresenceMachine`].
pub struct PresenceEdge {
    socket: UdpSocket,
    target: SocketAddr,
    machine: PresenceMachine,
    started: Instant,
}

impl fmt::Debug for PresenceEdge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresenceEdge")
            .field("target", &self.target)
            .field("machine", &self.machine)
            .finish_non_exhaustive()
    }
}

impl PresenceEdge {
    /// Binds a segment-confined IPv4 multicast socket and joins `config.multicast_group`.
    pub fn bind(config: PresenceEdgeConfig) -> Result<Self, PresenceEdgeError> {
        let machine = PresenceMachine::new(config.machine_config)?;
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.port);
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        std_sock.set_multicast_ttl_v4(config.ttl)?;
        std_sock.set_multicast_loop_v4(config.loopback)?;
        std_sock.join_multicast_v4(&config.multicast_group, &config.interface)?;
        let socket = UdpSocket::from_std(std_sock)?;
        let target = SocketAddr::V4(SocketAddrV4::new(config.multicast_group, config.port));
        Ok(Self {
            socket,
            target,
            machine,
            started: Instant::now(),
        })
    }

    /// Wraps an already-bound socket (useful for loopback or custom transports).
    pub fn from_socket(
        socket: UdpSocket,
        target: SocketAddr,
        machine_config: PresenceConfig,
    ) -> Result<Self, PresenceEdgeError> {
        let machine = PresenceMachine::new(machine_config)?;
        Ok(Self {
            socket,
            target,
            machine,
            started: Instant::now(),
        })
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Registers a pinned peer's **directional verification** presence key.
    pub fn add_pin(&mut self, key: PresenceKey) -> usize {
        self.machine.add_pin(key)
    }

    /// Erases a pin and scrubs its presence key (ADR-0075 §5).
    pub fn remove_pin(&mut self, pin: usize) {
        self.machine.remove_pin(pin);
    }

    /// Returns the current liveness state for `pin`.
    #[must_use]
    pub fn liveness(&self, pin: usize) -> Option<PresenceLiveness> {
        self.machine.liveness(pin)
    }

    /// Borrows the underlying sans-IO [`PresenceMachine`].
    #[must_use]
    pub fn machine(&self) -> &PresenceMachine {
        &self.machine
    }

    /// Encodes and transmits a keyed `VRL1` presence beacon (`type 0x00`).
    pub async fn emit_presence(
        &self,
        emit_key: &PresenceKey,
        nonce: u64,
        capabilities: &[u8],
        endpoints: &[PresenceEndpoint],
    ) -> Result<(), PresenceEdgeError> {
        let bytes = encode_presence(emit_key, nonce, capabilities, endpoints)?;
        self.socket.send_to(&bytes, self.target).await?;
        Ok(())
    }

    /// Encodes and transmits an unsigned `VRL1` pairing-offer beacon (`type 0x01`).
    pub async fn emit_offer(
        &self,
        nonce: u64,
        capabilities: &[u8],
        endpoints: &[PresenceEndpoint],
        offer: &[u8],
    ) -> Result<(), PresenceEdgeError> {
        let bytes = encode_offer(nonce, capabilities, endpoints, offer)?;
        self.socket.send_to(&bytes, self.target).await?;
        Ok(())
    }

    /// Waits up to `timeout` for one beacon datagram and advances the machine clock.
    pub async fn poll_once(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<PresenceEvent>, PresenceEdgeError> {
        let mut buf = [0u8; MAX_BEACON_BYTES];
        match tokio::time::timeout(timeout, self.socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let now_ms = self.started.elapsed().as_millis() as u64;
                let src_v4 = match src.ip() {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(_) => return Ok(self.machine.poll(now_ms)),
                };
                let mut events = self.machine.ingest(now_ms, src_v4, &buf[..n]);
                events.extend(self.machine.poll(now_ms));
                Ok(events)
            }
            Ok(Err(err)) => Err(PresenceEdgeError::Io(err)),
            Err(_) => {
                let now_ms = self.started.elapsed().as_millis() as u64;
                Ok(self.machine.poll(now_ms))
            }
        }
    }
}

/// Sends a single 37-byte `VPR1` root presence-key frame inside an established [`VallumStream`].
pub async fn send_presence_provision<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut VallumStream<T>,
    root_key: &PresenceKey,
) -> Result<(), StreamError> {
    let mut frame = encode_provision_frame(root_key);
    let res = stream.send_message(&frame).await;
    frame.fill(0);
    core::hint::black_box(&mut frame);
    res
}

/// Receives and strictly validates a single 37-byte `VPR1` root presence-key frame.
///
/// Fails loudly on EOF, wrong length, bad magic, or bad type so a skewed peer
/// never silently splices 37 bytes into the application stream (ADR-0075).
pub async fn recv_presence_provision<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut VallumStream<T>,
) -> Result<PresenceKey, PresenceEdgeError> {
    let bytes = stream
        .recv_message()
        .await?
        .ok_or(StreamError::UnexpectedEof)?;
    if bytes.len() != PROVISION_FRAME_LEN {
        return Err(PresenceEdgeError::Reach(ReachError::WireFormat(
            "VPR1 provision frame must be exactly 37 bytes",
        )));
    }
    Ok(decode_provision_frame(&bytes)?)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use vallum_protocol::reach::presence::derive_directional_key;

    #[tokio::test]
    async fn loopback_directional_keys_accept_peer_and_reject_reflection() {
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.expect("bind a");
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.expect("bind b");
        let addr_a = sock_a.local_addr().expect("addr a");
        let addr_b = sock_b.local_addr().expect("addr b");

        let mut edge_a =
            PresenceEdge::from_socket(sock_a, addr_b, PresenceConfig::default()).expect("edge a");
        let mut edge_b =
            PresenceEdge::from_socket(sock_b, addr_a, PresenceConfig::default()).expect("edge b");

        let root = [0x3c; 32];
        let fp_a = "aaaa";
        let fp_b = "bbbb";
        let emit_a = PresenceKey::from_bytes(derive_directional_key(&root, fp_a, fp_b));
        let emit_b = PresenceKey::from_bytes(derive_directional_key(&root, fp_b, fp_a));

        // B expects A's emission key; A expects B's emission key.
        let pin_a_on_b = edge_b.add_pin(emit_a.clone());
        let pin_b_on_a = edge_a.add_pin(emit_b.clone());

        let eps = [PresenceEndpoint {
            addr: Ipv4Addr::new(10, 7, 0, 2),
            port: 51820,
        }];
        edge_a
            .emit_presence(&emit_a, 1001, &[1], &eps)
            .await
            .expect("emit a");
        let evs = edge_b
            .poll_once(Duration::from_millis(500))
            .await
            .expect("poll b");
        assert!(evs.iter().any(|e| matches!(
            e,
            PresenceEvent::Present { pin, endpoints, .. }
                if *pin == pin_a_on_b && endpoints == &eps
        )));
        assert_eq!(edge_b.liveness(pin_a_on_b), Some(PresenceLiveness::Present));

        // Reflection: sending A's own beacon back to A must fail verification cryptographically.
        let reflected = UdpSocket::bind("127.0.0.1:0").await.expect("bind ref");
        let raw = encode_presence(&emit_a, 1002, &[1], &eps).expect("encode");
        reflected.send_to(&raw, addr_a).await.expect("send ref");
        let evs_a = edge_a
            .poll_once(Duration::from_millis(500))
            .await
            .expect("poll a");
        assert!(evs_a.is_empty());
        assert_eq!(edge_a.machine().failed_authentications(), 1);
        assert_eq!(edge_a.liveness(pin_b_on_a), Some(PresenceLiveness::Absent));
    }

    #[cfg(all(feature = "origin-crypto", feature = "hqc", feature = "os-rng"))]
    #[tokio::test]
    async fn vpr1_provision_over_0x0007_stream_and_rejects_bad_frame() {
        use vallum_protocol::{HandshakeConfig, PeerIdentity, StaticIdentity, Suite};

        let suite = Suite::preferred();
        let server_id = StaticIdentity::generate(&suite, &[0x11; 32]).expect("server id");
        let client_id = StaticIdentity::generate(&suite, &[0x22; 32]).expect("client id");
        let server_pub = PeerIdentity::kem_only(server_id.public().clone());
        let client_pub = PeerIdentity::kem_only(client_id.public().clone());

        let (s_io, c_io) = tokio::io::duplex(256 * 1024);
        let root_key = PresenceKey::from_bytes([0x99; 32]);
        let root_copy = root_key.clone();

        let srv = tokio::spawn(async move {
            let mut stream =
                VallumStream::accept(s_io, HandshakeConfig::new(suite, &server_id, &client_pub))
                    .await
                    .expect("accept");
            send_presence_provision(&mut stream, &root_copy)
                .await
                .expect("send vpr1");
            // Second malformed message must fail closed on receiver.
            stream
                .send_message(b"not-a-vpr1-frame")
                .await
                .expect("send bad");
        });

        let mut client = VallumStream::connect(
            c_io,
            HandshakeConfig::new(Suite::preferred(), &client_id, &server_pub),
        )
        .await
        .expect("connect");
        let got = recv_presence_provision(&mut client)
            .await
            .expect("recv vpr1");
        assert_eq!(got.0, root_key.0);
        assert!(recv_presence_provision(&mut client).await.is_err());
        srv.await.expect("srv join");
    }
}
