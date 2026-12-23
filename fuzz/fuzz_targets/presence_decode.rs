// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::presence::decode_presence;

// Strict `VRL1` datagram decode (ADR-0075): attacker-controlled multicast
// input. The decoder must never panic on truncation, length arithmetic
// overflow, out-of-bounds capability/endpoint counts, or trailing bytes —
// decode failure is noise, never a crash.
fuzz_target!(|data: &[u8]| {
    let _ = decode_presence(data);
});
