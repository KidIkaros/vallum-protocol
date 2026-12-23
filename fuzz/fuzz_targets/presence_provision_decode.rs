// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::presence::decode_provision_frame;

// Strict `VPR1` provisioning frame decode (ADR-0075 §5): exactly-37-byte
// in-tunnel frame carrying a presence root key. Must never panic on any
// input length, magic, or type byte.
fuzz_target!(|data: &[u8]| {
    let _ = decode_provision_frame(data);
});
