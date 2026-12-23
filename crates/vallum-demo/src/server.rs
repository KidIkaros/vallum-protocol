// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Blind rendezvous mailbox server: a thin UDP shell around [`MailboxStore`].
//!
//! The server is infrastructure-neutral. It binds wherever the operator says,
//! stores opaque payloads it cannot read, and knows nothing about the peers
//! using it. Run it on localhost for the demo, or on any host you control.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Instant;

use vallum_protocol::reach::{
    decode_mailbox_request, encode_mailbox_response, MailboxRequest, MailboxResponse, MailboxStore,
    MAX_MAILBOX_PACKET,
};

use crate::DemoError;

/// Maximum live slots in one server. Stage-3 fetches burn completed slots, so
/// a mostly-complete workload recycles capacity on its own. A demo server does
/// not sweep abandoned slots; restart it if the table fills with debris.
const MAX_SLOTS: usize = 4096;

/// Per-source-IP rate budget: at most this many requests per window.
const RATE_REQUESTS: u32 = 120;

/// Rate window length in seconds.
const RATE_WINDOW_SECS: u64 = 10;

struct RateBucket {
    window_start: Instant,
    count: u32,
}

/// Run the rendezvous server until the process is interrupted.
pub fn serve(bind: SocketAddr) -> Result<(), DemoError> {
    let socket = UdpSocket::bind(bind)
        .map_err(|err| DemoError::new(format!("cannot bind rendezvous {bind}: {err}")))?;
    let local = socket
        .local_addr()
        .map_err(|err| DemoError::new(format!("cannot read rendezvous address: {err}")))?;
    println!("rendezvous mailbox listening on {local}");
    if local.ip().is_unspecified() {
        println!(
            "peers use: --rendezvous <this-host-address>:{}",
            local.port()
        );
    } else {
        println!("peers use: --rendezvous {local}");
    }
    serve_socket(socket)
}

/// Serve on an already-bound socket. Loopback mode uses this so it can learn
/// the ephemeral port the kernel picked.
pub fn serve_socket(socket: UdpSocket) -> Result<(), DemoError> {
    let mut store = MailboxStore::new(MAX_SLOTS);
    let mut rates: HashMap<IpAddr, RateBucket> = HashMap::new();
    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];

    loop {
        let (len, source) = match socket.recv_from(&mut buf) {
            Ok(ok) => ok,
            Err(err) => {
                eprintln!("rendezvous receive error: {err}");
                continue;
            }
        };

        let rate_limited = {
            let bucket = rates.entry(source.ip()).or_insert(RateBucket {
                window_start: Instant::now(),
                count: 0,
            });
            if bucket.window_start.elapsed().as_secs() >= RATE_WINDOW_SECS {
                bucket.window_start = Instant::now();
                bucket.count = 0;
            }
            bucket.count = bucket.count.saturating_add(1);
            bucket.count > RATE_REQUESTS
        };

        let response = if rate_limited {
            MailboxResponse::RateLimited
        } else {
            match decode_mailbox_request(&buf[..len]) {
                Ok(MailboxRequest::Put {
                    slot_id,
                    stage,
                    payload,
                }) => {
                    use vallum_protocol::reach::MailboxPutOutcome;
                    match store.put(slot_id, stage, payload) {
                        Ok(MailboxPutOutcome::Stored | MailboxPutOutcome::Retried) => {
                            MailboxResponse::Ok
                        }
                        Ok(MailboxPutOutcome::Conflict) => MailboxResponse::Conflict,
                        Ok(MailboxPutOutcome::Full) => MailboxResponse::Error(2),
                        Err(_) => MailboxResponse::Error(1),
                    }
                }
                Ok(MailboxRequest::Get { slot_id, stage }) => match store.get(&slot_id, stage) {
                    Ok(Some(payload)) => MailboxResponse::Payload(payload),
                    Ok(None) => MailboxResponse::NotFound,
                    Err(_) => MailboxResponse::Error(1),
                },
                // Non-exhaustive request type or malformed bytes: same refusal.
                _ => MailboxResponse::Error(1),
            }
        };

        if std::env::var("VALLUM_DEMO_TRACE").is_ok() {
            eprintln!("mailbox: {source} -> {response:?}");
        }
        if let Ok(bytes) = encode_mailbox_response(&response) {
            let _ = socket.send_to(&bytes, source);
        }
    }
}
