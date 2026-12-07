// SPDX-License-Identifier: Apache-2.0

//! Pure wire codecs for the blind rendezvous mailbox (`VRM1`) and opaque UDP relay (`VRR1`).

use crate::ReachError;

const MAILBOX_MAGIC: &[u8; 4] = b"VRM1";
const RELAY_MAGIC: &[u8; 4] = b"VRR1";

/// Maximum encoded size of any mailbox datagram.
pub const MAX_MAILBOX_PACKET: usize = 33_000;
/// Maximum payload carried in one mailbox slot stage.
pub const MAX_MAILBOX_PAYLOAD: usize = 32_768;

/// Request sent by a Reach peer to a blind rendezvous mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MailboxRequest {
    /// Store `payload` at `(slot_id, stage)`.
    Put {
        /// Blinded 32-byte slot identifier.
        slot_id: [u8; 32],
        /// Exchange message stage (`1`, `2`, or `3`).
        stage: u8,
        /// Opaque sealed payload bytes.
        payload: Vec<u8>,
    },
    /// Poll `(slot_id, stage)` for a peer message.
    Get {
        /// Blinded 32-byte slot identifier.
        slot_id: [u8; 32],
        /// Exchange message stage (`1`, `2`, or `3`).
        stage: u8,
    },
}

/// Response returned by a blind rendezvous mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MailboxResponse {
    /// `Put` accepted.
    Ok,
    /// `Get` succeeded with stored bytes.
    Payload(Vec<u8>),
    /// Requested `(slot_id, stage)` is not present yet.
    NotFound,
    /// Caller exceeded per-source rate budget.
    RateLimited,
    /// Server rejected malformed request (`code`).
    Error(u8),
}

/// Control request sent to an opaque UDP relay server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayRequest {
    /// Allocate or join a shared 16-byte relay pairing token.
    Alloc {
        /// Ephemeral 16-byte relay token derived from the Reach session root.
        token: [u8; 16],
    },
}

/// Control response returned by an opaque UDP relay server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayResponse {
    /// Relay port assigned on the relay server's public IP.
    Allocated {
        /// UDP port where sealed Vallum packets should be sent.
        port: u16,
    },
    /// Allocation denied (pool full or rate-limited).
    Denied,
}

/// Encode a [`MailboxRequest`] into wire bytes.
pub fn encode_mailbox_request(req: &MailboxRequest) -> Result<Vec<u8>, ReachError> {
    match req {
        MailboxRequest::Put {
            slot_id,
            stage,
            payload,
        } => {
            if payload.len() > MAX_MAILBOX_PAYLOAD {
                return Err(ReachError::WireFormat("mailbox payload exceeds cap"));
            }
            let len = u16::try_from(payload.len())
                .map_err(|_| ReachError::WireFormat("mailbox payload length overflow"))?;
            let mut out = Vec::with_capacity(4 + 1 + 32 + 1 + 2 + payload.len());
            out.extend_from_slice(MAILBOX_MAGIC);
            out.push(0x01);
            out.extend_from_slice(slot_id);
            out.push(*stage);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
            Ok(out)
        }
        MailboxRequest::Get { slot_id, stage } => {
            let mut out = Vec::with_capacity(4 + 1 + 32 + 1);
            out.extend_from_slice(MAILBOX_MAGIC);
            out.push(0x02);
            out.extend_from_slice(slot_id);
            out.push(*stage);
            Ok(out)
        }
    }
}

/// Decode a [`MailboxRequest`] from wire bytes.
pub fn decode_mailbox_request(raw: &[u8]) -> Result<MailboxRequest, ReachError> {
    if raw.len() > MAX_MAILBOX_PACKET || raw.len() < 38 || &raw[..4] != MAILBOX_MAGIC {
        return Err(ReachError::WireFormat("invalid mailbox request header"));
    }
    let op = raw[4];
    let mut slot_id = [0u8; 32];
    slot_id.copy_from_slice(&raw[5..37]);
    let stage = raw[37];
    match op {
        0x01 => {
            if raw.len() < 40 {
                return Err(ReachError::WireFormat("truncated PUT length"));
            }
            let len = u16::from_be_bytes([raw[38], raw[39]]) as usize;
            if len > MAX_MAILBOX_PAYLOAD || raw.len() != 40 + len {
                return Err(ReachError::WireFormat("invalid PUT payload length"));
            }
            Ok(MailboxRequest::Put {
                slot_id,
                stage,
                payload: raw[40..].to_vec(),
            })
        }
        0x02 => {
            if raw.len() != 38 {
                return Err(ReachError::WireFormat("trailing bytes in GET"));
            }
            Ok(MailboxRequest::Get { slot_id, stage })
        }
        _ => Err(ReachError::WireFormat("unknown mailbox op")),
    }
}

/// Encode a [`MailboxResponse`] into wire bytes.
pub fn encode_mailbox_response(resp: &MailboxResponse) -> Result<Vec<u8>, ReachError> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(MAILBOX_MAGIC);
    match resp {
        MailboxResponse::Ok => out.push(0x81),
        MailboxResponse::Payload(bytes) => {
            if bytes.len() > MAX_MAILBOX_PAYLOAD {
                return Err(ReachError::WireFormat("mailbox payload exceeds cap"));
            }
            let len = u16::try_from(bytes.len())
                .map_err(|_| ReachError::WireFormat("mailbox payload length overflow"))?;
            out.push(0x82);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        MailboxResponse::NotFound => out.push(0x83),
        MailboxResponse::RateLimited => out.push(0x84),
        MailboxResponse::Error(code) => {
            out.push(0x85);
            out.push(*code);
        }
    }
    Ok(out)
}

/// Decode a [`MailboxResponse`] from wire bytes.
pub fn decode_mailbox_response(raw: &[u8]) -> Result<MailboxResponse, ReachError> {
    if raw.len() > MAX_MAILBOX_PACKET || raw.len() < 5 || &raw[..4] != MAILBOX_MAGIC {
        return Err(ReachError::WireFormat("invalid mailbox response header"));
    }
    match raw[4] {
        0x81 if raw.len() == 5 => Ok(MailboxResponse::Ok),
        0x82 => {
            if raw.len() < 7 {
                return Err(ReachError::WireFormat("truncated payload length"));
            }
            let len = u16::from_be_bytes([raw[5], raw[6]]) as usize;
            if len > MAX_MAILBOX_PAYLOAD || raw.len() != 7 + len {
                return Err(ReachError::WireFormat("invalid response payload length"));
            }
            Ok(MailboxResponse::Payload(raw[7..].to_vec()))
        }
        0x83 if raw.len() == 5 => Ok(MailboxResponse::NotFound),
        0x84 if raw.len() == 5 => Ok(MailboxResponse::RateLimited),
        0x85 if raw.len() == 6 => Ok(MailboxResponse::Error(raw[5])),
        _ => Err(ReachError::WireFormat("unknown mailbox response")),
    }
}

/// Encode a [`RelayRequest`] into wire bytes.
pub fn encode_relay_request(req: &RelayRequest) -> Vec<u8> {
    match req {
        RelayRequest::Alloc { token } => {
            let mut out = Vec::with_capacity(4 + 1 + 16);
            out.extend_from_slice(RELAY_MAGIC);
            out.push(0x01);
            out.extend_from_slice(token);
            out
        }
    }
}

/// Decode a [`RelayRequest`] from wire bytes.
pub fn decode_relay_request(raw: &[u8]) -> Result<RelayRequest, ReachError> {
    if raw.len() != 21 || &raw[..4] != RELAY_MAGIC || raw[4] != 0x01 {
        return Err(ReachError::WireFormat("invalid relay request"));
    }
    let mut token = [0u8; 16];
    token.copy_from_slice(&raw[5..21]);
    Ok(RelayRequest::Alloc { token })
}

/// Encode a [`RelayResponse`] into wire bytes.
pub fn encode_relay_response(resp: &RelayResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(7);
    out.extend_from_slice(RELAY_MAGIC);
    match resp {
        RelayResponse::Allocated { port } => {
            out.push(0x81);
            out.extend_from_slice(&port.to_be_bytes());
        }
        RelayResponse::Denied => out.push(0x82),
    }
    out
}

/// Decode a [`RelayResponse`] from wire bytes.
pub fn decode_relay_response(raw: &[u8]) -> Result<RelayResponse, ReachError> {
    if raw.len() < 5 || &raw[..4] != RELAY_MAGIC {
        return Err(ReachError::WireFormat("invalid relay response"));
    }
    match raw[4] {
        0x81 if raw.len() == 7 => Ok(RelayResponse::Allocated {
            port: u16::from_be_bytes([raw[5], raw[6]]),
        }),
        0x82 if raw.len() == 5 => Ok(RelayResponse::Denied),
        _ => Err(ReachError::WireFormat("invalid relay response payload")),
    }
}
