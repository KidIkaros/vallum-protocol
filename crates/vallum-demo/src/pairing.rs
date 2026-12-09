// SPDX-License-Identifier: Apache-2.0

//! Pairing-phase driver: carries the VRC3 exchange either through a blind
//! rendezvous mailbox or through operator copy-paste, then hands back the
//! unconfirmed outcome for the human-verification ceremony.

use std::io::BufRead;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    decode_mailbox_response, encode_mailbox_request, JoinerPayload, MailboxRequest,
    MailboxResponse, OffererPayload, ReachJoiner, ReachOfferer, SlotCredentials,
    UnconfirmedReachOutcome, MAX_MAILBOX_PACKET,
};
use vallum_protocol::reach::{ReachCandidate, ReachCapability};
use vallum_protocol::{CryptoSuite, Randomness};

use crate::DemoError;

/// How pairing messages travel.
#[derive(Debug, Clone, Copy)]
pub enum Transport {
    /// Through a blind rendezvous mailbox server.
    Mailbox {
        /// Rendezvous server address.
        server: SocketAddr,
    },
    /// Operator copies base64 blobs between the two terminals.
    CopyPaste,
}

/// Demo overlay: the offerer is `.1`, the joiner is assigned `.2`.
pub const DEMO_SUBNET: &str = "10.99.0.0/24";
/// Offerer tunnel address inside the demo overlay.
pub const DEMO_OFFERER_CIDR: &str = "10.99.0.1/24";
/// Tunnel IP the offerer assigns to the joiner.
pub const DEMO_JOINER_IP: &str = "10.99.0.2";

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
) -> OffererPayload {
    OffererPayload {
        public_line,
        candidates,
        accepted_capability: ReachCapability::MeshOnly {
            subnet: DEMO_SUBNET.to_string(),
        },
        tunnel_cidr: DEMO_OFFERER_CIDR.to_string(),
        peer_ip: DEMO_JOINER_IP.to_string(),
        suite_id,
    }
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
    put(transport, slot, 1, &m1)?;
    println!("offer published; waiting for a joiner...");
    let m2 = poll_get(transport, slot, 2, deadline)?;
    let line = public_line.clone();
    let owned_candidates = candidates.clone();
    let suite_id = suite.suite_id();
    let (outcome, m3) = offerer
        .accept_join(suite, rng, &m2, move |_join| {
            Ok(offerer_payload(line, owned_candidates, suite_id))
        })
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
    println!("looking up the offer...");
    let m1 = poll_get(transport, slot, 1, deadline)?;
    trace("joiner: m1 received, running accept_offer");
    let payload = joiner_payload(public_line, candidates);
    let (joiner, m2) = ReachJoiner::accept_offer(suite, rng, slot, &m1, &payload)
        .map_err(|err| DemoError::new(format!("pairing accept-offer failed: {err}")))?;
    trace("joiner: accept_offer done, publishing m2");
    put(transport, slot, 2, &m2)?;
    trace("joiner: m2 published");
    println!("answer published; waiting for completion...");
    let m3 = poll_get(transport, slot, 3, deadline)?;
    trace("joiner: m3 received, finishing");
    let outcome = joiner
        .finish(suite, &m3)
        .map_err(|err| DemoError::new(format!("pairing finish failed: {err}")))?;
    trace("joiner: finish done");
    Ok(outcome)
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
            println!("{}", base64_encode(payload));
            println!("--- end of message ---");
            Ok(())
        }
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
            base64_decode(line.trim())
        }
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

// ── minimal base64, standard alphabet with padding ──────────────────

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>, DemoError> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = text.bytes().filter(|b| !b" \t\r\n".contains(b)).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(DemoError::new("pasted message is not valid base64"));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        let mut n: u32 = 0;
        for (position, byte) in chunk.iter().enumerate() {
            let v = if *byte == b'=' {
                0
            } else {
                value(*byte).ok_or_else(|| DemoError::new("pasted message is not valid base64"))?
            };
            n |= v << (18 - 6 * position);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}
