// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

#![allow(clippy::expect_used)]

use vallum_crypto::{PakeGroup, PakeRole, PAKE_SHARE_SIZE};
use vallum_crypto_sdk::Suite;

#[test]
fn cpace_boundary_roundtrip_and_wrong_password_behavior() {
    let suite = Suite::preferred();
    let prs = b"42-amber-falcon";
    let ci = b"vallum:reach:v2:suite:0x0006";
    let sid = [0x5au8; 32];
    let ra = [0x11u8; 56];
    let rb = [0x22u8; 56];

    let a = suite
        .pake_start(PakeRole::Initiator, prs, ci, &sid, &ra)
        .expect("initiator start");
    let b = suite
        .pake_start(PakeRole::Responder, prs, ci, &sid, &rb)
        .expect("responder start");
    let ya = a.public_share();
    let yb = b.public_share();
    assert_eq!(ya.len(), PAKE_SHARE_SIZE);
    assert_ne!(ya, yb);

    let ka = a
        .complete(&yb, b"offerer", b"joiner")
        .expect("initiator complete");
    let kb = b
        .complete(&ya, b"joiner", b"offerer")
        .expect("responder complete");
    assert_eq!(ka, kb);

    let wrong = suite
        .pake_start(PakeRole::Responder, b"42-amber-fox", ci, &sid, &rb)
        .expect("wrong-password start");
    let wrong_yb = wrong.public_share();
    let a2 = suite
        .pake_start(PakeRole::Initiator, prs, ci, &sid, &ra)
        .expect("initiator restart");
    let good = a2
        .complete(&wrong_yb, b"offerer", b"joiner")
        .expect("wrong password must not abort locally");
    let bad = wrong
        .complete(&ya, b"joiner", b"offerer")
        .expect("wrong password must not abort locally");
    assert_ne!(good, bad);
}

fn hex56(input: &str) -> [u8; 56] {
    let bytes: Vec<u8> = (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).expect("hex byte"))
        .collect();
    bytes.try_into().expect("56-byte test vector")
}

#[test]
fn invalid_and_identity_peer_shares_have_identical_error_shape() {
    let suite = Suite::preferred();
    let prs = b"42-amber-falcon";
    let ci = b"vallum:test";
    let sid = [0x5au8; 32];
    let ra = [0x11u8; 56];
    // draft-irtf-cfrg-cpace-21 B.4.11 Y_i1: a non-canonical decaf448 encoding.
    let invalid = hex56(
        "5f1431d5e51f43d422a92d3fb2373bde28217aab42524c341aa404eaba5aa5541f7042dbb3253ce4c90f772b038a413dcb3a0f6bf3ae9e21",
    );
    let identity = [0u8; 56];

    let invalid_err = suite
        .pake_start(PakeRole::Initiator, prs, ci, &sid, &ra)
        .expect("start invalid case")
        .complete(&invalid, b"a", b"b")
        .expect_err("invalid encoding must fail");
    let identity_err = suite
        .pake_start(PakeRole::Initiator, prs, ci, &sid, &ra)
        .expect("start identity case")
        .complete(&identity, b"a", b"b")
        .expect_err("identity must fail");
    assert_eq!(invalid_err, identity_err);
}

#[test]
fn zero_scalar_randomness_is_rejected() {
    let suite = Suite::preferred();
    let err = suite.pake_start(PakeRole::Initiator, b"prs", b"ci", b"sid", &[0u8; 56]);
    assert!(err.is_err());
}
