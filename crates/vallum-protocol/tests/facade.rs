// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the high-level `vallum-protocol` facade.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};

use vallum_protocol::{
    Action, DataError, Error, HandshakeError, HandshakeOptions, Identity, Initiator, PeerConfig,
    Prefix, Responder, SharedSecret, Suite, Tai64n, Tunnel,
};

#[test]
fn channel_handshake_round_trip_and_padding() {
    let suite = Suite::preferred();
    let alice = Identity::generate(&suite).expect("alice identity");
    let bob = Identity::generate(&suite).expect("bob identity");

    let (initiator, init_hello) =
        Initiator::start(suite, &alice, &bob.public()).expect("init hello");
    let (responder, resp_hello) =
        Responder::accept(suite, &bob, &alice.public(), &init_hello).expect("resp hello");
    let (mut alice_ch, init_conf) = initiator.finish(&alice, &resp_hello).expect("init conf");
    let mut bob_ch = responder.finish(&init_conf).expect("resp finish");

    assert_eq!(alice_ch.transcript(), bob_ch.transcript());
    assert_eq!(alice_ch.epoch(), 0);
    assert_eq!(bob_ch.epoch(), 0);

    let msg = b"hybrid post-quantum authenticated transport";
    let wire = alice_ch.seal(msg).expect("seal");
    assert_eq!(bob_ch.open(&wire).expect("open"), msg);

    let padded = bob_ch.seal_padded(b"tiny", 128).expect("seal_padded");
    assert!(padded.len() >= 128);
    assert_eq!(alice_ch.open(&padded).expect("open padded"), b"tiny");
}

#[test]
fn signed_identity_and_psk_handshake() {
    let suite = Suite::preferred();
    let alice = Identity::generate_with_signing(&suite).expect("alice signing id");
    let bob = Identity::generate_with_signing(&suite).expect("bob signing id");
    let psk = SharedSecret::new([0x5Au8; 32]);

    let opts_a = HandshakeOptions::new()
        .with_psk(psk.clone())
        .with_epoch_claim(7);
    let opts_b = HandshakeOptions::new().with_psk(psk);

    let (initiator, init_hello) =
        Initiator::start_with_options(suite, &alice, &bob.public(), &opts_a).expect("start");
    let (responder, resp_hello) =
        Responder::accept_with_options(suite, &bob, &alice.public(), &init_hello, &opts_b)
            .expect("accept");
    let (mut alice_ch, init_conf) = initiator.finish(&alice, &resp_hello).expect("finish a");
    let mut bob_ch = responder.finish(&init_conf).expect("finish b");

    assert_eq!(alice_ch.epoch(), 7);
    assert_eq!(bob_ch.epoch(), 7);

    let packet = alice_ch.seal(b"epoch-7 payload").expect("seal");
    assert_eq!(bob_ch.open(&packet).expect("open"), b"epoch-7 payload");
}

#[test]
fn psk_mismatch_and_tamper_and_replay_fail_closed() {
    let suite = Suite::preferred();
    let alice = Identity::generate(&suite).expect("alice");
    let bob = Identity::generate(&suite).expect("bob");

    let opts_a = HandshakeOptions::new().with_psk(SharedSecret::new([1u8; 32]));
    let opts_b = HandshakeOptions::new().with_psk(SharedSecret::new([2u8; 32]));
    let (_init, init_hello) =
        Initiator::start_with_options(suite, &alice, &bob.public(), &opts_a).expect("start");
    let err = Responder::accept_with_options(suite, &bob, &alice.public(), &init_hello, &opts_b)
        .expect_err("wrong PSK must fail");
    assert!(matches!(err, Error::Handshake(HandshakeError::PskTag)));

    let (init, init_hello) = Initiator::start(suite, &alice, &bob.public()).expect("start");
    let (resp, resp_hello) =
        Responder::accept(suite, &bob, &alice.public(), &init_hello).expect("accept");
    let (mut alice_ch, init_conf) = init.finish(&alice, &resp_hello).expect("finish a");
    let mut bob_ch = resp.finish(&init_conf).expect("finish b");

    let mut packet = alice_ch.seal(b"secret").expect("seal");
    assert_eq!(bob_ch.open(&packet).expect("first open"), b"secret");
    assert!(matches!(
        bob_ch.open(&packet),
        Err(Error::Data(DataError::Replay { .. }))
    ));

    let last = packet.len() - 1;
    packet[last] ^= 0xff;
    assert!(matches!(
        bob_ch.open(&packet),
        Err(Error::Data(DataError::Aead(_)))
    ));
}

#[test]
fn deterministic_handshake_is_byte_exact() {
    let suite = Suite::preferred();
    let alice = Identity::from_seed(&suite, &[0x11u8; 32]).expect("alice");
    let bob = Identity::from_seed(&suite, &[0x22u8; 32]).expect("bob");
    let wall = Tai64n::from_unix(1_700_000_000, 0);

    let opts = HandshakeOptions::new().with_sender_index(42);
    let (_, msg1) =
        Initiator::start_deterministic(suite, &alice, &bob.public(), &opts, wall, &[0x33u8; 32])
            .expect("first");
    let (_, msg2) =
        Initiator::start_deterministic(suite, &alice, &bob.public(), &opts, wall, &[0x33u8; 32])
            .expect("second");
    assert_eq!(msg1, msg2);
}

#[test]
fn in_memory_tunnel_routes_ipv4_packet() {
    let suite = Suite::preferred();
    let alice = Identity::generate(&suite).expect("alice");
    let bob = Identity::generate(&suite).expect("bob");
    let alice_pub = alice.public();
    let bob_pub = bob.public();

    let alice_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 51001).into();
    let bob_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 51002).into();

    let mut alice_tun = Tunnel::builder(suite, alice)
        .peer(
            PeerConfig::new("bob", bob_pub)
                .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()])
                .with_endpoint(bob_addr),
        )
        .build()
        .expect("alice tunnel");

    let mut bob_tun = Tunnel::builder(suite, bob)
        .peer(
            PeerConfig::new("alice", alice_pub)
                .with_allowed_ips(["10.0.0.1/32".parse::<Prefix>().unwrap()])
                .with_endpoint(alice_addr),
        )
        .build()
        .expect("bob tunnel");

    // Minimal valid IPv4 packet: src 10.0.0.1 -> dst 10.0.0.2, total length 28.
    let mut ip_packet = vec![0u8; 28];
    ip_packet[0] = 0x45;
    ip_packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    ip_packet[9] = 17; // UDP
    ip_packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ip_packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    ip_packet[20..28].copy_from_slice(b"vallum-3");

    let mut to_bob = Vec::new();
    let mut to_alice = Vec::new();
    let mut delivered = Vec::new();

    for action in alice_tun.handle_outbound_ip(ip_packet.clone()) {
        if let Action::Send { bytes, .. } = action {
            to_bob.push(bytes);
        }
    }

    for _ in 0..8 {
        for bytes in to_bob.drain(..) {
            for action in bob_tun.handle_datagram(alice_addr, bytes) {
                match action {
                    Action::Send { bytes, .. } => to_alice.push(bytes),
                    Action::Deliver { packet } => delivered.push(packet),
                    Action::Established { .. } | Action::Refused { .. } => {}
                }
            }
        }
        for bytes in to_alice.drain(..) {
            for action in alice_tun.handle_datagram(bob_addr, bytes) {
                match action {
                    Action::Send { bytes, .. } => to_bob.push(bytes),
                    Action::Deliver { packet } => delivered.push(packet),
                    Action::Established { .. } | Action::Refused { .. } => {}
                }
            }
        }
        if !delivered.is_empty() {
            break;
        }
    }

    assert_eq!(delivered, vec![ip_packet]);
}
