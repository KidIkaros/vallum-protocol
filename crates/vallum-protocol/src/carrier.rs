// SPDX-License-Identifier: Apache-2.0

//! Carrier framing, datagram segmentation, and wire obfuscation helpers.
//!
//! These helpers operate purely on byte buffers without performing network I/O:
//!
//! - [`segment`] — keeps large handshake messages off the IP fragmentation path.
//! - [`stream`] — 2-byte length-prefix framing and HTTP/1.1 Upgrade prelude for TCP carriers.
//! - [`lwo`] — zero-overhead UDP header masking and handshake length jitter.
//! - [`ss`] — Shadowsocks-style committing AEAD datagram framing.

pub use vallum_tunnel::{lwo, segment, ss, stream};
