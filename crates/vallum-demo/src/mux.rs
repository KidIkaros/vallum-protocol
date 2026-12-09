// SPDX-License-Identifier: Apache-2.0

//! UDP socket multiplexer for the demo host.
//!
//! One receiver thread per bound socket forwards `(local, remote, bytes)`
//! tuples into a single channel, so the protocol loop always knows the exact
//! socket a datagram arrived on — the metadata exact-path validation is built
//! on. Sends look up the socket by exact local tuple, which is what makes
//! probe routing honest: a probe emitted for one local address never leaves
//! through another.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::DemoError;

/// One datagram observed on an exact tuple.
#[derive(Debug)]
pub struct Datagram {
    /// Local socket the datagram arrived on.
    pub local: SocketAddr,
    /// Remote sender address.
    pub remote: SocketAddr,
    /// Datagram bytes.
    pub bytes: Vec<u8>,
}

struct SocketEntry {
    socket: Arc<UdpSocket>,
    close: Arc<AtomicBool>,
}

/// A set of bound UDP sockets with one shared receive queue.
pub struct Mux {
    entries: Mutex<HashMap<SocketAddr, SocketEntry>>,
    receiver: Receiver<Datagram>,
    sender: std::sync::mpsc::Sender<Datagram>,
}

impl Mux {
    /// An empty multiplexer.
    pub fn new() -> Self {
        let (sender, receiver) = channel();
        Self {
            entries: Mutex::new(HashMap::new()),
            receiver,
            sender,
        }
    }

    /// Bind a new socket and start forwarding its datagrams.
    ///
    /// Returns the socket's actual local address, which differs from `bind`
    /// when port zero is given.
    pub fn bind(&self, bind: SocketAddr) -> Result<SocketAddr, DemoError> {
        let socket = UdpSocket::bind(bind)
            .map_err(|err| DemoError::new(format!("cannot bind {bind}: {err}")))?;
        let local = socket
            .local_addr()
            .map_err(|err| DemoError::new(format!("cannot read local address: {err}")))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|err| DemoError::new(format!("cannot configure socket: {err}")))?;
        let socket = Arc::new(socket);
        let close = Arc::new(AtomicBool::new(false));

        {
            let thread_socket = Arc::clone(&socket);
            let thread_close = Arc::clone(&close);
            let sender = self.sender.clone();
            thread::spawn(move || {
                let mut buf = vec![0u8; 65_535];
                loop {
                    if thread_close.load(Ordering::Relaxed) {
                        return;
                    }
                    match thread_socket.recv_from(&mut buf) {
                        Ok((len, remote)) => {
                            let _ = sender.send(Datagram {
                                local,
                                remote,
                                bytes: buf[..len].to_vec(),
                            });
                        }
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                || err.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            // Read-timeout heartbeat: re-check the close flag.
                        }
                        Err(_) => return,
                    }
                }
            });
        }

        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(local, SocketEntry { socket, close });
        Ok(local)
    }

    /// Close the socket bound at `local`, if any. Used by the roaming showcase:
    /// the peer's next datagrams originate from a fresh socket, exactly as if
    /// its public mapping had changed underneath it.
    pub fn close(&self, local: SocketAddr) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&local)
        {
            entry.close.store(true, Ordering::Relaxed);
        }
    }

    /// The local addresses currently bound.
    pub fn locals(&self) -> Vec<SocketAddr> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    /// Send `bytes` from exact socket `local` to `remote`.
    ///
    /// Returns `false` when no such socket exists — after a rebind the driver
    /// state can briefly reference the dead tuple, and dropping is the honest
    /// answer rather than sending from the wrong one.
    pub fn send_to(&self, local: SocketAddr, remote: SocketAddr, bytes: &[u8]) -> bool {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = entries.get(&local) else {
            return false;
        };
        entry.socket.send_to(bytes, remote).is_ok()
    }

    /// Wait for the next inbound datagram, at most `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Datagram> {
        self.receiver.recv_timeout(timeout).ok()
    }
}
