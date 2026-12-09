#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::{decode_mailbox_response, encode_mailbox_response};

fuzz_target!(|data: &[u8]| {
    if let Ok(response) = decode_mailbox_response(data) {
        let encoded = encode_mailbox_response(&response).expect("re-encode");
        let again = decode_mailbox_response(&encoded).expect("re-decode");
        assert_eq!(response, again);
    }
});
