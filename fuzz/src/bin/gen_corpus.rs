// Seed corpus generator: writes valid wire samples for every fuzz target.
use std::fs;
use vallum_protocol::reach::{
    encode_mailbox_request, encode_mailbox_response, encode_path_probe_with_id, MailboxRequest,
    MailboxResponse, PathProbeKind, ReachRole,
};
use vallum_protocol::Suite;

fn main() {
    let base = "fuzz/corpus";
    for target in [
        "mailbox_request_decode",
        "mailbox_response_decode",
        "path_probe_decode",
        "phrase_parse",
        "candidate_pairs",
    ] {
        fs::create_dir_all(format!("{base}/{target}")).unwrap();
    }

    let slot = [9u8; 32];
    let put = encode_mailbox_request(&MailboxRequest::Put {
        slot_id: slot,
        stage: 1,
        payload: vec![1, 2, 3, 4],
    })
    .unwrap();
    let get = encode_mailbox_request(&MailboxRequest::Get { slot_id: slot, stage: 2 }).unwrap();
    fs::write(format!("{base}/mailbox_request_decode/put"), put).unwrap();
    fs::write(format!("{base}/mailbox_request_decode/get"), get).unwrap();

    let ok = encode_mailbox_response(&MailboxResponse::Ok).unwrap();
    let payload = encode_mailbox_response(&MailboxResponse::Payload(vec![5, 6, 7])).unwrap();
    fs::write(format!("{base}/mailbox_response_decode/ok"), ok).unwrap();
    fs::write(format!("{base}/mailbox_response_decode/payload"), payload).unwrap();

    let suite = Suite::preferred();
    let key = [7u8; 32];
    let probe = encode_path_probe_with_id(
        &suite,
        &key,
        ReachRole::Offerer,
        PathProbeKind::Challenge,
        &[3u8; 16],
        &[4u8; 16],
    )
    .unwrap();
    fs::write(format!("{base}/path_probe_decode/probe"), probe).unwrap();

    fs::write(format!("{base}/phrase_parse/valid"), "71-globe-atlas").unwrap();

    // candidate_pairs: one ipv4 candidate (tag 0) and one ipv6 (tag 1)
    let mut sample = vec![0u8, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1f, 0x90];
    let mut v6 = vec![1u8];
    v6.extend_from_slice(&[0u8; 15]);
    v6.push(1);
    v6.extend_from_slice(&[0x1f, 0x90]);
    sample.extend_from_slice(&v6);
    fs::write(format!("{base}/candidate_pairs/sample"), sample).unwrap();
    println!("corpus seeded");
}
