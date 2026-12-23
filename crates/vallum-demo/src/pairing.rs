// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Pairing-phase driver: carries the VRC3 exchange either through a blind
//! rendezvous mailbox or through operator copy-paste, then hands back the
//! unconfirmed outcome for the human-verification ceremony.

use std::io::BufRead;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use vallum_protocol::reach::{
    allocate_p2p_overlay, decode_mailbox_request, decode_mailbox_response, encode_mailbox_request,
    encode_mailbox_response, JoinerPayload, MailboxPutOutcome, MailboxRequest, MailboxResponse,
    MailboxStore, OffererPayload, ReachJoiner, ReachOfferer, SlotCredentials,
    UnconfirmedReachOutcome, MAX_MAILBOX_PACKET,
};
use vallum_protocol::reach::{ReachCandidate, ReachCapability};
use vallum_protocol::{CryptoSuite, Randomness};

use crate::DemoError;

/// Multicast group reserved for same-LAN Vallum Reach discovery (matches `vallum`).
pub const LAN_MULTICAST_ADDR: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(239, 255, 73, 17), 51822);

/// How pairing messages travel.
#[derive(Debug, Clone, Copy)]
pub enum Transport {
    /// Through a blind rendezvous mailbox server.
    Mailbox {
        /// Rendezvous server address.
        server: SocketAddr,
    },
    /// Zero-server direct same-LAN pairing: M1 over LAN multicast, M2/M3 direct unicast.
    Lan,
    /// Operator copies base64 blobs between the two terminals.
    CopyPaste,
}

/// Demo overlay subnet: `allocate_p2p_overlay` assigns `.1` to the offerer and `.2` to the joiner.
pub const DEMO_SUBNET: &str = "10.99.0.0/24";

fn trace(step: &str) {
    if std::env::var("VALLUM_DEMO_TRACE").is_ok() {
        eprintln!("pairing trace: {step}");
    }
}

fn joiner_payload(public_line: String, candidates: Vec<ReachCandidate>) -> JoinerPayload {
    JoinerPayload {
        public_line,
        candidates,
        requested_capability: ReachCapability::MeshOnly {
            subnet: DEMO_SUBNET.to_string(),
        },
        device_name: "vallum-demo".to_string(),
    }
}

fn offerer_payload(
    public_line: String,
    candidates: Vec<ReachCandidate>,
    suite_id: u16,
) -> Result<OffererPayload, DemoError> {
    let overlay = allocate_p2p_overlay(DEMO_SUBNET)
        .map_err(|err| DemoError::new(format!("demo overlay failed: {err}")))?;
    Ok(OffererPayload {
        public_line,
        candidates,
        accepted_capability: ReachCapability::MeshOnly {
            subnet: overlay.subnet,
        },
        tunnel_cidr: overlay.offerer_cidr,
        peer_ip: overlay.joiner_ip,
        suite_id,
    })
}

/// Drive the offerer half of the exchange.
#[allow(clippy::too_many_arguments)]
pub fn offer(
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    slot: &SlotCredentials,
    transport: Transport,
    public_line: String,
    candidates: Vec<ReachCandidate>,
    deadline: Instant,
) -> Result<UnconfirmedReachOutcome, DemoError> {
    let (offerer, m1) = ReachOfferer::start(suite, rng, slot)
        .map_err(|err| DemoError::new(format!("pairing start failed: {err}")))?;
    let reply = offerer_payload(public_line, candidates, suite.suite_id())?;
    if matches!(transport, Transport::Lan) {
        return offer_lan(suite, rng, slot, offerer, &m1, reply, deadline);
    }
    put(transport, slot, 1, &m1)?;
    println!("offer published; waiting for a joiner...");
    let m2 = poll_get(transport, slot, 2, deadline)?;
    let (outcome, m3) = offerer
        .accept_join(suite, rng, &m2, move |_join| Ok(reply))
        .map_err(|err| DemoError::new(format!("pairing accept failed: {err}")))?;
    put(transport, slot, 3, &m3)?;
    Ok(outcome)
}

/// Drive the joiner half of the exchange.
#[allow(clippy::too_many_arguments)]
pub fn join(
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    slot: &SlotCredentials,
    transport: Transport,
    public_line: String,
    candidates: Vec<ReachCandidate>,
    deadline: Instant,
) -> Result<UnconfirmedReachOutcome, DemoError> {
    let (m1, exchange_transport) = if matches!(transport, Transport::Lan) {
        println!("listening for a LAN offer...");
        let (m1, offerer_addr) = listen_lan_m1(slot, deadline)?;
        (
            m1,
            Transport::Mailbox {
                server: offerer_addr,
            },
        )
    } else {
        println!("looking up the offer...");
        (poll_get(transport, slot, 1, deadline)?, transport)
    };
    trace("joiner: m1 received, running accept_offer");
    let payload = joiner_payload(public_line, candidates);
    let (joiner, m2) = ReachJoiner::accept_offer(suite, rng, slot, &m1, &payload)
        .map_err(|err| DemoError::new(format!("pairing accept-offer failed: {err}")))?;
    trace("joiner: accept_offer done, publishing m2");
    put(exchange_transport, slot, 2, &m2)?;
    trace("joiner: m2 published");
    println!("answer published; waiting for completion...");
    let m3 = poll_get(exchange_transport, slot, 3, deadline)?;
    trace("joiner: m3 received, finishing");
    let outcome = joiner
        .finish(suite, &m3)
        .map_err(|err| DemoError::new(format!("pairing finish failed: {err}")))?;
    trace("joiner: finish done");
    Ok(outcome)
}

/// Offerer-side zero-server LAN pairing: announce `M1` over LAN multicast and
/// serve stages 2 & 3 directly from an in-process single-slot `MailboxStore`.
fn offer_lan(
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    slot: &SlotCredentials,
    offerer: ReachOfferer,
    m1: &[u8],
    reply: OffererPayload,
    deadline: Instant,
) -> Result<UnconfirmedReachOutcome, DemoError> {
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
        .map_err(|err| DemoError::new(format!("cannot bind LAN pairing socket: {err}")))?;
    let _ = socket.set_multicast_ttl_v4(1);
    let _ = socket.set_multicast_loop_v4(true);
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|err| DemoError::new(format!("cannot configure LAN pairing socket: {err}")))?;

    let beacon = encode_mailbox_request(&MailboxRequest::Put {
        slot_id: slot.slot_id,
        stage: 1,
        payload: m1.to_vec(),
    })
    .map_err(|err| DemoError::new(format!("LAN M1 encode failed: {err}")))?;

    let mut store = MailboxStore::new(1);
    let _ = store.put(slot.slot_id, 1, m1.to_vec());

    println!("LAN offer active on {LAN_MULTICAST_ADDR}; waiting for a joiner...");
    let mut last_beacon = Instant::now() - Duration::from_secs(1);
    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];

    let m2 = loop {
        if Instant::now() >= deadline {
            return Err(DemoError::new("timed out waiting for a LAN joiner"));
        }
        if last_beacon.elapsed() >= Duration::from_millis(350) {
            let _ = socket.send_to(&beacon, SocketAddr::V4(LAN_MULTICAST_ADDR));
            last_beacon = Instant::now();
        }
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let Ok(req) = decode_mailbox_request(&buf[..len]) else {
            continue;
        };
        match req {
            MailboxRequest::Put {
                slot_id,
                stage: 2,
                payload,
            } if slot_id == slot.slot_id => {
                let response = match store.put(slot_id, 2, payload.clone()) {
                    Ok(MailboxPutOutcome::Stored | MailboxPutOutcome::Retried) => {
                        MailboxResponse::Ok
                    }
                    Ok(MailboxPutOutcome::Conflict) => MailboxResponse::Conflict,
                    Ok(MailboxPutOutcome::Full) | Err(_) => MailboxResponse::Error(1),
                };
                if let Ok(encoded) = encode_mailbox_response(&response) {
                    let _ = socket.send_to(&encoded, from);
                }
                if matches!(response, MailboxResponse::Ok) {
                    break payload;
                }
            }
            MailboxRequest::Get { slot_id, stage: 1 } if slot_id == slot.slot_id => {
                if let Ok(encoded) = encode_mailbox_response(&MailboxResponse::Payload(m1.to_vec()))
                {
                    let _ = socket.send_to(&encoded, from);
                }
            }
            _ => {}
        }
    };

    let (outcome, m3) = offerer
        .accept_join(suite, rng, &m2, move |_join| Ok(reply))
        .map_err(|err| DemoError::new(format!("pairing accept failed: {err}")))?;

    // Deliver M3 directly to the joiner's `Get(stage=3)` poll; tolerate
    // duplicate `Put(stage=2)` retries in case our `Ok` was lost on the wire.
    let mut delivered = false;
    while Instant::now() < deadline {
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            if delivered {
                break;
            }
            continue;
        };
        let Ok(req) = decode_mailbox_request(&buf[..len]) else {
            continue;
        };
        match req {
            MailboxRequest::Put {
                slot_id,
                stage: 2,
                payload,
            } if slot_id == slot.slot_id => {
                let resp = if payload == m2 {
                    MailboxResponse::Ok
                } else {
                    MailboxResponse::Conflict
                };
                if let Ok(encoded) = encode_mailbox_response(&resp) {
                    let _ = socket.send_to(&encoded, from);
                }
            }
            MailboxRequest::Get { slot_id, stage: 3 } if slot_id == slot.slot_id => {
                if let Ok(encoded) = encode_mailbox_response(&MailboxResponse::Payload(m3.clone()))
                {
                    let _ = socket.send_to(&encoded, from);
                    delivered = true;
                }
            }
            _ => {}
        }
    }
    if !delivered {
        return Err(DemoError::new(
            "timed out delivering LAN M3 confirmation to joiner",
        ));
    }
    Ok(outcome)
}

/// Joiner-side zero-server LAN discovery: receive `M1` on the LAN multicast
/// group and return both the payload and the offerer's direct unicast address.
fn listen_lan_m1(
    slot: &SlotCredentials,
    deadline: Instant,
) -> Result<(Vec<u8>, SocketAddr), DemoError> {
    let socket = UdpSocket::bind(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        LAN_MULTICAST_ADDR.port(),
    ))
    .map_err(|err| DemoError::new(format!("cannot bind LAN discovery port: {err}")))?;
    socket
        .join_multicast_v4(LAN_MULTICAST_ADDR.ip(), &Ipv4Addr::UNSPECIFIED)
        .map_err(|err| DemoError::new(format!("cannot join LAN multicast group: {err}")))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|err| DemoError::new(format!("cannot configure LAN discovery socket: {err}")))?;

    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
    while Instant::now() < deadline {
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        if let Ok(MailboxRequest::Put {
            slot_id,
            stage: 1,
            payload,
        }) = decode_mailbox_request(&buf[..len])
        {
            if slot_id == slot.slot_id {
                return Ok((payload, from));
            }
        }
    }
    Err(DemoError::new("timed out waiting for LAN Reach offer"))
}

fn put(
    transport: Transport,
    slot: &SlotCredentials,
    stage: u8,
    payload: &[u8],
) -> Result<(), DemoError> {
    match transport {
        Transport::Mailbox { server } => {
            let client = MailboxClient::connect(server)?;
            for attempt in 0..20 {
                let response = client.request(&MailboxRequest::Put {
                    slot_id: slot.slot_id,
                    stage,
                    payload: payload.to_vec(),
                })?;
                match response {
                    MailboxResponse::Ok => return Ok(()),
                    MailboxResponse::Conflict if attempt < 3 => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    other => {
                        return Err(DemoError::new(format!(
                            "mailbox refused stage {stage} write: {other:?}"
                        )))
                    }
                }
            }
            Err(DemoError::new("mailbox stage write did not settle"))
        }
        Transport::CopyPaste => {
            println!("--- copy this stage-{stage} message to the peer ---");
            println!("{}", BASE64.encode(payload));
            println!("--- end of message ---");
            Ok(())
        }
        Transport::Lan => unreachable!("LAN transport handles staging directly"),
    }
}

fn poll_get(
    transport: Transport,
    slot: &SlotCredentials,
    stage: u8,
    deadline: Instant,
) -> Result<Vec<u8>, DemoError> {
    match transport {
        Transport::Mailbox { server } => {
            let client = MailboxClient::connect(server)?;
            loop {
                if Instant::now() >= deadline {
                    return Err(DemoError::new("timed out waiting for the peer"));
                }
                let response = client.request(&MailboxRequest::Get {
                    slot_id: slot.slot_id,
                    stage,
                })?;
                match response {
                    MailboxResponse::Payload(bytes) => return Ok(bytes),
                    MailboxResponse::NotFound => {
                        std::thread::sleep(Duration::from_millis(400));
                    }
                    other => {
                        return Err(DemoError::new(format!(
                            "mailbox poll failed for stage {stage}: {other:?}"
                        )))
                    }
                }
            }
        }
        Transport::CopyPaste => {
            println!("paste the peer's stage-{stage} message, then press enter:");
            let stdin = std::io::stdin();
            let mut line = String::new();
            stdin
                .lock()
                .read_line(&mut line)
                .map_err(|err| DemoError::new(format!("cannot read paste: {err}")))?;
            BASE64
                .decode(line.trim())
                .map_err(|_| DemoError::new("pasted message is not valid base64"))
        }
        Transport::Lan => unreachable!("LAN transport handles staging directly"),
    }
}

/// A tiny blocking mailbox client on its own ephemeral socket.
///
/// Pairing traffic is deliberately separate from the data-plane sockets: the
/// rendezvous phase ends before path validation begins.
struct MailboxClient {
    socket: UdpSocket,
    server: SocketAddr,
}

impl MailboxClient {
    fn connect(server: SocketAddr) -> Result<Self, DemoError> {
        let bind: SocketAddr = if server.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = UdpSocket::bind(bind)
            .map_err(|err| DemoError::new(format!("cannot open mailbox socket: {err}")))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|err| DemoError::new(format!("cannot configure mailbox socket: {err}")))?;
        Ok(Self { socket, server })
    }

    fn request(&self, request: &MailboxRequest) -> Result<MailboxResponse, DemoError> {
        let bytes = encode_mailbox_request(request)
            .map_err(|err| DemoError::new(format!("mailbox encode failed: {err}")))?;
        self.socket
            .send_to(&bytes, self.server)
            .map_err(|err| DemoError::new(format!("mailbox send failed: {err}")))?;
        let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
        let (len, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|_| DemoError::new("rendezvous server did not answer".to_string()))?;
        decode_mailbox_response(&buf[..len])
            .map_err(|err| DemoError::new(format!("mailbox response malformed: {err}")))
    }
}
