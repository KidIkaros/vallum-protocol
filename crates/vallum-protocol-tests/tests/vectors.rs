// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Frozen JSON Known Answer Test (KAT) vectors for `vallum-protocol` v1.
//!
//! Covers every shipped cipher suite (`0x0001`, `0x0002`, `0x0003`, `0x0004`,
//! `0x0006`, `0x0007`) across deterministic handshake generation, `vallum1:` public-line
//! serialization, key/transcript/confirmation outputs, and first data-plane
//! AEAD packet encryption/decryption.
//!
//! Format v2 adds the signing surface (`signed_suites`): the same exchanges
//! with signing identities, freezing what is deterministic (signing-bearing
//! public lines, the signature-free `InitHello`) and pinning exact wire
//! lengths of the nonce-randomized signed messages — the surface a
//! signature-format migration moves (see ADR-0071). Signature bytes
//! themselves are unfreezable by design: a reproducible Falcon nonce is a
//! key-recovery vector.
//!
//! Regenerate with:
//! `cargo test -p vallum-protocol-tests --test vectors generate_v1_vectors_json -- --ignored --nocapture`

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vallum_core::{
    establish, initiator_hello, initiator_process_resp, responder_process_conf,
    responder_process_init, wire::PROTOCOL_VERSION, PeerIdentity, Role, StaticIdentity,
};
use vallum_crypto_sdk::Suite;

const VECTOR_PATH: &str = "../../docs/vectors/v1.json";

const INIT_STATIC_SEED: [u8; 32] = [0x11u8; 32];
const RESP_STATIC_SEED: [u8; 32] = [0x22u8; 32];
const INIT_SEED: [u8; 32] = [0x33u8; 32];
const RESP_SEED: [u8; 32] = [0x44u8; 32];
const INIT_INDEX: u32 = 0x0A0B_0C0D;
const RESP_INDEX: u32 = 0xE0E1_E2E3;
const TIMESTAMP: [u8; 12] = [
    0x40, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78,
];
const PLAINTEXT: &[u8] = b"vallum-protocol v1 test vector";

const SUITE_IDS: &[u16] = &[0x0001, 0x0002, 0x0003, 0x0004, 0x0006, 0x0007];

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Inputs {
    init_static_seed_hex: String,
    resp_static_seed_hex: String,
    init_ephemeral_seed_hex: String,
    resp_ephemeral_seed_hex: String,
    init_index: u32,
    resp_index: u32,
    timestamp_hex: String,
    data_plaintext_hex: String,
    data_plaintext_utf8: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SuiteVector {
    suite_id: u16,
    suite_hex: String,
    suite_name: String,
    init_public_line: String,
    resp_public_line: String,
    init_hello_hex: String,
    resp_hello_hex: String,
    init_conf_hex: String,
    transcript_hex: String,
    session_key_hex: String,
    conf_i_hex: String,
    conf_r_hex: String,
    data_packet_i_to_r_hex: String,
}

/// Signing-surface coverage for one suite.
///
/// Hybrid signing is nonce-randomized by design (a fixed nonce is a Falcon
/// key-recovery vector), so signed `RespHello`/`InitConf` bytes can never be
/// frozen. What CAN be pinned byte-exactly is everything deterministic — the
/// signing-bearing public lines and the signature-free `InitHello` — plus the
/// exact wire lengths of the randomized messages. Length is precisely the
/// surface a signature-format migration moves: the round3→FN-DSA format break
/// changed Falcon-1024 signature bytes from 1577 to 1280, which shifts these
/// totals and nothing else in them. The generation path additionally asserts
/// the live relations (both sides verify, transcripts and keys agree, data
/// roundtrips) on every run.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SignedSuiteVector {
    suite_id: u16,
    suite_hex: String,
    suite_name: String,
    init_public_line: String,
    resp_public_line: String,
    init_hello_hex: String,
    resp_hello_len: usize,
    init_conf_len: usize,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct VectorFile {
    format_version: u32,
    protocol_version: u8,
    inputs: Inputs,
    suites: Vec<SuiteVector>,
    signed_suites: Vec<SignedSuiteVector>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn suite_name(id: u16) -> &'static str {
    match id {
        0x0001 => "x25519+sntrup761",
        0x0002 => "x25519+ml-kem-768",
        0x0003 => "x25519+sntrup761+ml-kem-768",
        0x0004 => "x25519+sntrup761+hqc-128",
        0x0006 => "x25519+sntrup761+hqc-128-dual-kdf",
        0x0007 => "decaf448+sntrup761+hqc-128-dual-kdf",
        _ => "unknown",
    }
}

fn compute_suite_vector(suite: Suite) -> SuiteVector {
    let initiator = StaticIdentity::generate(&suite, &INIT_STATIC_SEED).expect("init identity");
    let responder = StaticIdentity::generate(&suite, &RESP_STATIC_SEED).expect("resp identity");

    let init_public_line = initiator.to_public_line(suite.id());
    let resp_public_line = responder.to_public_line(suite.id());

    let (dec_i_suite, dec_i_peer) =
        PeerIdentity::from_public_line(&init_public_line).expect("decode init line");
    assert_eq!(dec_i_suite, suite.id());
    assert_eq!(dec_i_peer, initiator.to_peer());

    let (dec_r_suite, dec_r_peer) =
        PeerIdentity::from_public_line(&resp_public_line).expect("decode resp line");
    assert_eq!(dec_r_suite, suite.id());
    assert_eq!(dec_r_peer, responder.to_peer());

    let (init_hello, i_state) = initiator_hello(
        &suite,
        &initiator,
        &dec_r_peer,
        INIT_INDEX,
        TIMESTAMP,
        &INIT_SEED,
    )
    .expect("initiator_hello");

    let (resp_hello, r_state) = responder_process_init(
        &suite,
        &responder,
        &dec_i_peer,
        &init_hello,
        RESP_INDEX,
        &RESP_SEED,
    )
    .expect("responder_process_init");

    let (init_conf, i_keys) = initiator_process_resp(&suite, i_state, &initiator, &resp_hello)
        .expect("init_process_resp");
    let r_keys = responder_process_conf(&suite, r_state, &init_conf).expect("resp_process_conf");

    assert_eq!(i_keys.transcript, r_keys.transcript);
    assert_eq!(i_keys.key.as_bytes(), r_keys.key.as_bytes());
    assert_eq!(
        i_keys.confirm_initiator.as_bytes(),
        r_keys.confirm_initiator.as_bytes()
    );
    assert_eq!(
        i_keys.confirm_responder.as_bytes(),
        r_keys.confirm_responder.as_bytes()
    );

    let (mut i_sender, _) = establish(&suite, &i_keys, Role::Initiator).expect("establish i");
    let (_, mut r_receiver) = establish(&suite, &r_keys, Role::Responder).expect("establish r");

    let data_packet = i_sender.seal(&suite, PLAINTEXT).expect("seal data");
    let opened = r_receiver.open(&suite, &data_packet).expect("open data");
    assert_eq!(opened, PLAINTEXT);

    SuiteVector {
        suite_id: suite.id(),
        suite_hex: format!("{:#06x}", suite.id()),
        suite_name: suite_name(suite.id()).to_owned(),
        init_public_line,
        resp_public_line,
        init_hello_hex: hex_encode(&init_hello),
        resp_hello_hex: hex_encode(&resp_hello),
        init_conf_hex: hex_encode(&init_conf),
        transcript_hex: hex_encode(&i_keys.transcript),
        session_key_hex: hex_encode(i_keys.key.as_bytes()),
        conf_i_hex: hex_encode(i_keys.confirm_initiator.as_bytes()),
        conf_r_hex: hex_encode(i_keys.confirm_responder.as_bytes()),
        data_packet_i_to_r_hex: hex_encode(&data_packet),
    }
}

/// Signed-handshake coverage: the same exchange with `generate_with_signing`
/// identities, so `IDENTITY_SIG` is present in `RespHello` and `InitConf`.
///
/// The full roundtrip is asserted live — both identity signatures verify,
/// transcripts and session keys agree, the data packet roundtrips — but only
/// deterministic material and wire lengths are frozen, never the randomized
/// signature bytes.
fn compute_signed_suite_vector(suite: Suite) -> SignedSuiteVector {
    let initiator =
        StaticIdentity::generate_with_signing(&suite, &INIT_STATIC_SEED).expect("init identity");
    let responder =
        StaticIdentity::generate_with_signing(&suite, &RESP_STATIC_SEED).expect("resp identity");

    let init_public_line = initiator.to_public_line(suite.id());
    let resp_public_line = responder.to_public_line(suite.id());

    let (dec_i_suite, dec_i_peer) =
        PeerIdentity::from_public_line(&init_public_line).expect("decode init line");
    assert_eq!(dec_i_suite, suite.id());
    assert_eq!(dec_i_peer, initiator.to_peer());

    let (dec_r_suite, dec_r_peer) =
        PeerIdentity::from_public_line(&resp_public_line).expect("decode resp line");
    assert_eq!(dec_r_suite, suite.id());
    assert_eq!(dec_r_peer, responder.to_peer());
    assert!(
        dec_i_peer.signing().is_some() && dec_r_peer.signing().is_some(),
        "signed public lines must carry the signing half"
    );

    let (init_hello, i_state) = initiator_hello(
        &suite,
        &initiator,
        &dec_r_peer,
        INIT_INDEX,
        TIMESTAMP,
        &INIT_SEED,
    )
    .expect("initiator_hello");

    let (resp_hello, r_state) = responder_process_init(
        &suite,
        &responder,
        &dec_i_peer,
        &init_hello,
        RESP_INDEX,
        &RESP_SEED,
    )
    .expect("responder_process_init");

    let (init_conf, i_keys) = initiator_process_resp(&suite, i_state, &initiator, &resp_hello)
        .expect("init_process_resp");
    let r_keys = responder_process_conf(&suite, r_state, &init_conf).expect("resp_process_conf");

    // Live relations: the signed handshake agrees on everything the unsigned
    // one does — proof the signatures verified in both directions, since a
    // failed IDENTITY_SIG aborts the handshake before this point.
    assert_eq!(i_keys.transcript, r_keys.transcript);
    assert_eq!(i_keys.key.as_bytes(), r_keys.key.as_bytes());
    assert_eq!(
        i_keys.confirm_initiator.as_bytes(),
        r_keys.confirm_initiator.as_bytes()
    );
    assert_eq!(
        i_keys.confirm_responder.as_bytes(),
        r_keys.confirm_responder.as_bytes()
    );

    let (mut i_sender, _) = establish(&suite, &i_keys, Role::Initiator).expect("establish i");
    let (_, mut r_receiver) = establish(&suite, &r_keys, Role::Responder).expect("establish r");
    let data_packet = i_sender.seal(&suite, PLAINTEXT).expect("seal data");
    let opened = r_receiver.open(&suite, &data_packet).expect("open data");
    assert_eq!(opened, PLAINTEXT);

    SignedSuiteVector {
        suite_id: suite.id(),
        suite_hex: format!("{:#06x}", suite.id()),
        suite_name: suite_name(suite.id()).to_owned(),
        init_public_line,
        resp_public_line,
        init_hello_hex: hex_encode(&init_hello),
        resp_hello_len: resp_hello.len(),
        init_conf_len: init_conf.len(),
    }
}

fn generate_vector_file() -> VectorFile {
    let mut suites = Vec::with_capacity(SUITE_IDS.len());
    let mut signed_suites = Vec::with_capacity(SUITE_IDS.len());
    for &id in SUITE_IDS {
        let suite = Suite::from_id(id).expect("suite must be enabled in default workspace");
        let signed = compute_signed_suite_vector(suite);
        let unsigned = compute_suite_vector(suite);
        // Architectural invariant, asserted live: `InitHello` carries no
        // IDENTITY_SIG, so the signing half of the identities must not change
        // a single byte of it.
        assert_eq!(
            signed.init_hello_hex, unsigned.init_hello_hex,
            "signing must not leak into InitHello (suite {id:#06x})"
        );
        signed_suites.push(signed);
        suites.push(unsigned);
    }

    VectorFile {
        format_version: 2,
        protocol_version: PROTOCOL_VERSION,
        inputs: Inputs {
            init_static_seed_hex: hex_encode(&INIT_STATIC_SEED),
            resp_static_seed_hex: hex_encode(&RESP_STATIC_SEED),
            init_ephemeral_seed_hex: hex_encode(&INIT_SEED),
            resp_ephemeral_seed_hex: hex_encode(&RESP_SEED),
            init_index: INIT_INDEX,
            resp_index: RESP_INDEX,
            timestamp_hex: hex_encode(&TIMESTAMP),
            data_plaintext_hex: hex_encode(PLAINTEXT),
            data_plaintext_utf8: std::str::from_utf8(PLAINTEXT).expect("utf8").to_owned(),
        },
        suites,
        signed_suites,
    }
}

#[test]
#[ignore = "vector generator; run explicitly to refresh docs/vectors/v1.json"]
fn generate_v1_vectors_json() {
    let file = generate_vector_file();
    let mut json = serde_json::to_string_pretty(&file).expect("serialize vector file");
    json.push('\n');
    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTOR_PATH);
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).expect("create docs/vectors dir");
    }
    std::fs::write(&out_path, json).expect("write v1.json");
    eprintln!(
        "wrote {} suites to {}",
        file.suites.len(),
        out_path.display()
    );
}

#[test]
fn v1_json_vectors_match_live_protocol() {
    let raw = include_str!("../../../docs/vectors/v1.json");
    let frozen: VectorFile = serde_json::from_str(raw).expect("parse docs/vectors/v1.json");
    let expected = generate_vector_file();

    assert_eq!(frozen.format_version, expected.format_version);
    assert_eq!(frozen.protocol_version, expected.protocol_version);
    assert_eq!(frozen.inputs, expected.inputs);
    assert_eq!(frozen.suites.len(), SUITE_IDS.len());

    for (got, exp) in frozen.suites.iter().zip(expected.suites.iter()) {
        assert_eq!(got.suite_id, exp.suite_id);
        assert_eq!(got.suite_hex, exp.suite_hex);
        assert_eq!(got.suite_name, exp.suite_name);
        assert_eq!(got.init_public_line, exp.init_public_line);
        assert_eq!(got.resp_public_line, exp.resp_public_line);
        assert_eq!(got.init_hello_hex, exp.init_hello_hex);
        assert_eq!(got.resp_hello_hex, exp.resp_hello_hex);
        assert_eq!(got.init_conf_hex, exp.init_conf_hex);
        assert_eq!(got.transcript_hex, exp.transcript_hex);
        assert_eq!(got.session_key_hex, exp.session_key_hex);
        assert_eq!(got.conf_i_hex, exp.conf_i_hex);
        assert_eq!(got.conf_r_hex, exp.conf_r_hex);
        assert_eq!(got.data_packet_i_to_r_hex, exp.data_packet_i_to_r_hex);
    }

    assert_eq!(frozen.signed_suites.len(), SUITE_IDS.len());
    for (got, exp) in frozen
        .signed_suites
        .iter()
        .zip(expected.signed_suites.iter())
    {
        assert_eq!(got.suite_id, exp.suite_id);
        assert_eq!(got.suite_hex, exp.suite_hex);
        assert_eq!(got.suite_name, exp.suite_name);
        // Byte-exact deterministic surface: signing-bearing public lines and
        // the signature-free InitHello.
        assert_eq!(got.init_public_line, exp.init_public_line);
        assert_eq!(got.resp_public_line, exp.resp_public_line);
        assert_eq!(got.init_hello_hex, exp.init_hello_hex);
        // Exact wire lengths of the nonce-randomized signed messages: the
        // surface a signature-format migration moves.
        assert_eq!(got.resp_hello_len, exp.resp_hello_len);
        assert_eq!(got.init_conf_len, exp.init_conf_len);
    }
}
