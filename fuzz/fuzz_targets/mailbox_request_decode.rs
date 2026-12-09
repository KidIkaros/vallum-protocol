#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::{decode_mailbox_request, encode_mailbox_request};

fuzz_target!(|data: &[u8]| {
    // The decoder parses network input; it must never panic, whatever bytes
    // arrive. When decoding succeeds the value must re-encode losslessly —
    // the codec is a bijection on its valid range.
    if let Ok(request) = decode_mailbox_request(data) {
        let encoded = encode_mailbox_request(&request).expect("re-encode");
        let again = decode_mailbox_request(&encoded).expect("re-decode");
        assert_eq!(request, again);
    }
});
