#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::parse_phrase;

fuzz_target!(|data: &[u8]| {
    // Phrases are operator-facing text: pasted, mistyped, truncated. Parsing
    // must reject or accept, never panic.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_phrase(text);
    }
});
