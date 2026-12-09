#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::Suite;
use vallum_protocol::reach::{decode_path_probe, encode_path_probe_with_id, ReachRole};

fuzz_target!(|data: &[u8]| {
    let suite = Suite::preferred();
    let key = [7u8; 32];
    // Arbitrary bytes against a fixed key: almost everything must fail
    // authentication, but nothing may panic. When a probe does authenticate,
    // re-encoding the same fields must reproduce the exact datagram — the
    // wire format is canonical.
    if let Some(probe) = decode_path_probe(&suite, &key, ReachRole::Offerer, data) {
        let encoded = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Offerer,
            probe.kind,
            &probe.transaction,
            &probe.pair_id,
        )
        .expect("re-encode");
        assert_eq!(&encoded[..], data);
    }
});
