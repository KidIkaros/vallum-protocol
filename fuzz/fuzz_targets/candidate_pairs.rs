#![no_main]

use libfuzzer_sys::fuzz_target;
use vallum_protocol::reach::{ordered_candidate_pairs, ReachCandidate};

// Interpret the input as a byte-driven generator of two candidate lists:
// each candidate is 19 bytes (1 family tag + 16 address bytes + 2 port bytes).
// The pairing logic validates, filters, and sorts attacker-influenced
// structure; it must never panic or exceed its bounds.
fn candidates(data: &[u8]) -> Vec<ReachCandidate> {
    let mut out = Vec::new();
    for chunk in data.chunks_exact(19) {
        let port = u16::from_be_bytes([chunk[17], chunk[18]]);
        let addr = if chunk[0] % 2 == 0 {
            std::net::IpAddr::from([chunk[1], chunk[2], chunk[3], chunk[4]])
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[1..17]);
            std::net::IpAddr::from(octets)
        };
        out.push(ReachCandidate::host(std::net::SocketAddr::new(addr, port)));
    }
    out.truncate(8);
    out
}

fuzz_target!(|data: &[u8]| {
    let split = data.len() / 2;
    let local = candidates(&data[..split]);
    let remote = candidates(&data[split..]);
    let _ = ordered_candidate_pairs(&local, &remote);
});
