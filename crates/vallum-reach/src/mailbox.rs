// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Pure wire codecs and sans-IO semantics for the blind rendezvous mailbox (`VRM1`).

use std::collections::HashMap;

use crate::ReachError;

const MAILBOX_MAGIC: &[u8; 4] = b"VRM1";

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
    /// A different payload already occupies this `(slot_id, stage)`.
    ///
    /// First-write-wins is a security property of the rendezvous protocol: a
    /// mailbox observer or racer must not be able to replace a CPace message
    /// after the legitimate write. Re-sending byte-identical bytes remains an
    /// idempotent retry and returns [`MailboxResponse::Ok`]; a conflicting
    /// write is rejected.
    Conflict,
    /// Server rejected malformed request (`code`).
    Error(u8),
}

/// Result of a first-write-wins mailbox stage write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxPutOutcome {
    /// The stage was empty and accepted this payload.
    Stored,
    /// The same bytes were re-sent; the write is an idempotent retry.
    Retried,
    /// Different bytes attempted to overwrite an occupied stage.
    Conflict,
    /// No slot capacity remains for a new slot identifier.
    Full,
}

#[derive(Debug, Default)]
struct MailboxSlotState {
    stages: [Option<Vec<u8>>; 3],
}

/// Sans-IO first-write-wins mailbox semantics for a rendezvous server.
///
/// This store deliberately has no clock, socket, or source-IP policy: those
/// are host concerns. It encodes the protocol invariant every conforming
/// rendezvous must enforce — one payload per `(slot_id, stage)`, identical
/// retransmission tolerated, conflicting replacement rejected. Fetching stage
/// 3 burns the completed slot.
#[derive(Debug)]
pub struct MailboxStore {
    slots: HashMap<[u8; 32], MailboxSlotState>,
    max_slots: usize,
}

impl MailboxStore {
    /// Create a store bounded to `max_slots` distinct slot identifiers.
    pub fn new(max_slots: usize) -> Self {
        Self {
            slots: HashMap::new(),
            max_slots,
        }
    }

    /// Store a stage payload under first-write-wins semantics.
    pub fn put(
        &mut self,
        slot_id: [u8; 32],
        stage: u8,
        payload: Vec<u8>,
    ) -> Result<MailboxPutOutcome, ReachError> {
        if !(1..=3).contains(&stage) {
            return Err(ReachError::WireFormat("mailbox stage must be 1..=3"));
        }
        if payload.len() > MAX_MAILBOX_PAYLOAD {
            return Err(ReachError::WireFormat("mailbox payload exceeds cap"));
        }
        if !self.slots.contains_key(&slot_id) {
            if self.slots.len() >= self.max_slots {
                return Ok(MailboxPutOutcome::Full);
            }
            self.slots.insert(slot_id, MailboxSlotState::default());
        }
        let slot = self
            .slots
            .get_mut(&slot_id)
            .ok_or(ReachError::WireFormat("mailbox slot missing"))?;
        let cell = &mut slot.stages[(stage - 1) as usize];
        match cell {
            None => {
                *cell = Some(payload);
                Ok(MailboxPutOutcome::Stored)
            }
            Some(existing) if *existing == payload => Ok(MailboxPutOutcome::Retried),
            Some(_) => Ok(MailboxPutOutcome::Conflict),
        }
    }

    /// Fetch a stage payload. Stage 3 is burn-after-read and removes the slot.
    pub fn get(&mut self, slot_id: &[u8; 32], stage: u8) -> Result<Option<Vec<u8>>, ReachError> {
        if !(1..=3).contains(&stage) {
            return Err(ReachError::WireFormat("mailbox stage must be 1..=3"));
        }
        let Some(slot) = self.slots.get_mut(slot_id) else {
            return Ok(None);
        };
        let payload = slot.stages[(stage - 1) as usize].clone();
        if payload.is_some() && stage == 3 {
            self.slots.remove(slot_id);
        }
        Ok(payload)
    }

    /// Number of live slot identifiers.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

impl Default for MailboxStore {
    fn default() -> Self {
        Self::new(256)
    }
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
        MailboxResponse::Conflict => out.push(0x86),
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
        0x86 if raw.len() == 5 => Ok(MailboxResponse::Conflict),
        _ => Err(ReachError::WireFormat("unknown mailbox response")),
    }
}
