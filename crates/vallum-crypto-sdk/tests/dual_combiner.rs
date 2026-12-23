// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Suite 0x0006 must be a real dual-hash funnel, not a relabelled 0x0004.

#![allow(clippy::expect_used)]

use origin_crypto_sdk::kdf::hkdf::{hkdf_blake3, hkdf_sha3_512};
use vallum_crypto::{derive_combined_key, SharedSecret};
use vallum_crypto_sdk::Suite;

#[test]
fn suite_0x0006_combiner_is_sha3_512_xor_blake3() {
    let suite = Suite::PostLatticeDual;
    let legs = [
        SharedSecret::new([0x11; 32]),
        SharedSecret::new([0x22; 32]),
        SharedSecret::new([0x33; 32]),
    ];
    let salt = b"dual-combiner-transcript";
    let info = b"dual-combiner-info";
    let mut got = [0u8; 32];
    derive_combined_key(&suite, salt, &legs, info, &mut got).expect("dual combiner");

    let mut ikm = Vec::new();
    for leg in &legs {
        ikm.extend_from_slice(leg.as_bytes());
    }
    let sha_info = vallum_crypto::frame(&[b"vallum/combiner/dual/sha3/v1", info]);
    let blake_info = vallum_crypto::frame(&[b"vallum/combiner/dual/blake3/v1", info]);
    let mut sha = [0u8; 32];
    let mut blake = [0u8; 32];
    hkdf_sha3_512(&ikm, Some(salt), &sha_info, &mut sha).expect("sha channel");
    hkdf_blake3(&ikm, Some(salt), &blake_info, &mut blake).expect("blake channel");
    let mut expected = [0u8; 32];
    for i in 0..32 {
        expected[i] = sha[i] ^ blake[i];
    }

    assert_eq!(got, expected, "0x0006 is not the XOR of its two channels");
    assert_ne!(got, sha, "0x0006 collapsed to its SHA3 channel");
    assert_ne!(got, blake, "0x0006 collapsed to its BLAKE3 channel");

    let sha3_only = Suite::PostLattice;
    let mut legacy = [0u8; 32];
    derive_combined_key(&sha3_only, salt, &legs, info, &mut legacy).expect("0x0004 combiner");
    assert_ne!(got, legacy, "0x0006 fell back to the 0x0004 combiner");

    let suite7 = Suite::PostLatticeDecaf448Dual;
    let mut got7 = [0u8; 32];
    derive_combined_key(&suite7, salt, &legs, info, &mut got7).expect("0x0007 dual combiner");
    assert_eq!(got7, got, "0x0007 must use the same dual-KDF combiner");
}
