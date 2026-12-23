// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! # vallum-carrier
//!
//! Pure buffer codecs for carrying Vallum messages across datagram and stream
//! transports without performing network I/O:
//!
//! - [`segment`] — application-layer datagram segmentation keeping large
//!   handshake payloads off the IP fragmentation path.
//! - [`stream`] — 2-byte length-prefix framing and HTTP/1.1 Upgrade prelude for
//!   stream carriers (ADR-0026).
//! - [`lwo`] — Lightweight Wire Obfuscation (LWO v2): zero-overhead header
//!   masking and handshake length jitter.
//! - [`ss`] — Shadowsocks-style committing AEAD datagram framing.

#![forbid(unsafe_code)]

pub mod lwo;
pub mod segment;
pub mod ss;
pub mod stream;

pub use segment::{Segments, MAX_REASSEMBLIES};
pub use stream::{
    frame, unframe, upgrade_request, FrameError, FrameReader, FRAME_LEN_SIZE, MAX_FRAME,
    MAX_HTTP_PRELUDE, UPGRADE_PATH, UPGRADE_RESPONSE,
};
pub use vallum_crypto::Randomness;
