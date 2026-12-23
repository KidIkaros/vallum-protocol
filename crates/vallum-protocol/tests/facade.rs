// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Integration tests for the high-level `vallum-protocol` facade.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[test]
fn system_clock_try_wall_now_succeeds_without_default_features() {
    let clock = vallum_protocol::SystemClock::new();
    let wall = vallum_protocol::SystemClock::try_wall_now().expect("wall clock");
    assert_ne!(wall, vallum_protocol::Tai64n::ZERO);
    let _ = clock.monotonic_ms();
}

#[test]
fn error_codes_and_predicates_classify_failures() {
    use vallum_protocol::sans_io::core::{DataError, HandshakeError};
    use vallum_protocol::{ClockError, EntropyError, Error};

    let replay = Error::from(DataError::Replay {
        counter: 1,
        next: 2,
    });
    assert_eq!(replay.code(), "data.replay");
    assert!(replay.is_replay());
    assert!(!replay.is_auth_failure());
    assert!(!replay.is_rekey_required());
    assert!(!replay.is_retryable());

    let exhausted = Error::from(DataError::CounterExhausted { counter: 100 });
    assert_eq!(exhausted.code(), "data.counter_exhausted");
    assert!(exhausted.is_rekey_required());

    let psk = Error::from(HandshakeError::PskTag);
    assert_eq!(psk.code(), "handshake.psk_tag");
    assert!(psk.is_auth_failure());
    assert!(!psk.is_replay());

    let entropy = Error::from(EntropyError::new("denied"));
    assert_eq!(entropy.code(), "entropy.unavailable");
    assert!(entropy.is_retryable());

    let clock = Error::from(ClockError::new("pre-epoch"));
    assert_eq!(clock.code(), "clock.invalid");
    assert!(clock.is_retryable());

    let pub_line = Error::from(
        vallum_protocol::PeerIdentity::from_public_line("vallum0:0001:ab:-").unwrap_err(),
    );
    assert_eq!(pub_line.code(), "identity.public_line");
}

#[cfg(all(feature = "origin-crypto", feature = "os-rng"))]
mod with_origin_crypto {
    use core::num::NonZeroU32;

    use vallum_protocol::{
        identity, Channel, DeterministicAccept, DeterministicInit, HandshakeConfig, Initiator,
        OsRng, Responder, SharedSecret, Suite, SystemClock, Tai64n, RETAIN_PREVIOUS_EPOCH_MS,
    };

    fn make_channel_pair() -> (
        Suite,
        vallum_protocol::StaticIdentity,
        vallum_protocol::StaticIdentity,
        Channel,
        Channel,
    ) {
        let suite = Suite::preferred();
        let alice = identity::generate(&suite).expect("alice");
        let bob = identity::generate(&suite).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let (init, init_hello) =
            Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub)).expect("start");
        let (resp, resp_hello) =
            Responder::accept(HandshakeConfig::new(suite, &bob, &alice_pub), &init_hello)
                .expect("accept");
        let (alice_ch, init_conf) = init.finish(&resp_hello).expect("finish a");
        let bob_ch = resp.finish(&init_conf).expect("finish b");
        (suite, alice, bob, alice_ch, bob_ch)
    }

    #[test]
    fn channel_handshake_round_trip_and_padding() {
        let (_suite, _alice, _bob, mut alice_ch, mut bob_ch) = make_channel_pair();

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
    fn public_line_round_trips_for_static_and_peer_identities() {
        let suite = Suite::preferred();
        let alice = identity::generate_with_signing(&suite).expect("alice");
        let line = alice.to_public_line(suite.id());
        let (decoded_suite, decoded_peer) =
            vallum_protocol::PeerIdentity::from_public_line(&line).expect("decode");
        assert_eq!(decoded_suite, suite.id());
        assert_eq!(decoded_peer, alice.to_peer());
    }

    #[test]
    fn channel_exposes_suite_id_and_session_indices() {
        let (suite, _alice, _bob, alice_ch, bob_ch) = make_channel_pair();
        assert_eq!(alice_ch.suite_id(), suite.id());
        assert_eq!(bob_ch.suite_id(), suite.id());
        assert_ne!(alice_ch.own_index(), 0);
        assert_ne!(bob_ch.own_index(), 0);
        assert_eq!(alice_ch.own_index(), bob_ch.peer_index());
        assert_eq!(bob_ch.own_index(), alice_ch.peer_index());
        assert_eq!(alice_ch.previous_epoch(), None);
        assert!(!alice_ch.retains_previous());
    }

    #[test]
    fn responder_identify_then_accept_identified_completes_channel() {
        let suite = Suite::preferred();
        let alice = identity::generate(&suite).expect("alice");
        let bob = identity::generate(&suite).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let (init, init_hello) =
            Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub)).expect("start");
        let info = Responder::identify(&suite, &bob, &init_hello).expect("identify");
        assert_eq!(info.suite_id(), suite.id());

        let (resp, resp_hello) =
            Responder::accept_identified(HandshakeConfig::new(suite, &bob, &alice_pub), &info)
                .expect("accept_identified");
        let (mut alice_ch, init_conf) = init.finish(&resp_hello).expect("finish a");
        let mut bob_ch = resp.finish(&init_conf).expect("finish b");

        let pkt = alice_ch.seal(b"single-pass").expect("seal");
        assert_eq!(bob_ch.open(&pkt).expect("open"), b"single-pass");
    }

    #[test]
    fn channel_rekey_advances_epoch_and_accepts_inflight_straggler_until_expired() {
        let (_suite, alice, bob, mut alice_ch, mut bob_ch) = make_channel_pair();
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        // Seal a packet under epoch 0 before bob advances, simulating in-flight arrival after rekey.
        let inflight_epoch0 = alice_ch.seal(b"in-flight-epoch-0").expect("seal epoch 0");

        let rekey_cfg_a = alice_ch
            .rekey_config(&alice, &bob_pub)
            .expect("rekey_config a");
        let rekey_cfg_b = bob_ch
            .rekey_config(&bob, &alice_pub)
            .expect("rekey_config b");
        assert_eq!(rekey_cfg_a.epoch_claim, Some(1));

        let (init, init_hello) = Initiator::start(rekey_cfg_a).expect("rekey start");
        let (resp, resp_hello) = Responder::accept(rekey_cfg_b, &init_hello).expect("rekey accept");

        let now_ms = 10_000;
        let init_conf = init
            .finish_rekey(&mut alice_ch, &resp_hello, now_ms)
            .expect("init finish_rekey");
        let agreed = resp
            .finish_rekey(&mut bob_ch, &init_conf, now_ms)
            .expect("resp finish_rekey");

        assert_eq!(agreed, 1);
        assert_eq!(alice_ch.epoch(), 1);
        assert_eq!(bob_ch.epoch(), 1);
        assert_eq!(bob_ch.previous_epoch(), Some(0));
        assert!(bob_ch.retains_previous());

        // New epoch 1 traffic works in both directions.
        let msg_epoch1 = alice_ch.seal(b"epoch-1").expect("seal epoch 1");
        assert_eq!(bob_ch.open(&msg_epoch1).expect("open epoch 1"), b"epoch-1");

        // In-flight epoch 0 packet still opens during the retention window.
        assert_eq!(
            bob_ch
                .open(&inflight_epoch0)
                .expect("straggler opens while epoch 0 is retained"),
            b"in-flight-epoch-0"
        );

        // Expiring before the retention window closes is a no-op.
        assert!(!bob_ch.expire_previous(now_ms + RETAIN_PREVIOUS_EPOCH_MS - 1));
        assert!(bob_ch.retains_previous());

        // Once the retention window elapses, the superseded epoch is erased.
        assert!(bob_ch.expire_previous(now_ms + RETAIN_PREVIOUS_EPOCH_MS));
        assert!(!bob_ch.retains_previous());
        assert_eq!(bob_ch.previous_epoch(), None);

        // Retire on Alice immediately drops her retained epoch too.
        assert!(alice_ch.retire_previous());
        assert!(!alice_ch.retains_previous());
    }

    #[test]
    fn signed_identity_and_psk_handshake() {
        let suite = Suite::preferred();
        let alice = identity::generate_with_signing(&suite).expect("alice signing id");
        let bob = identity::generate_with_signing(&suite).expect("bob signing id");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();
        let psk = SharedSecret::new([0x5Au8; 32]);

        let cfg_a = HandshakeConfig::new(suite, &alice, &bob_pub)
            .with_psk(psk.clone())
            .with_epoch_claim(7);
        let cfg_b = HandshakeConfig::new(suite, &bob, &alice_pub).with_psk(psk);

        let (initiator, init_hello) = Initiator::start(cfg_a).expect("start");
        let (responder, resp_hello) = Responder::accept(cfg_b, &init_hello).expect("accept");
        let (mut alice_ch, init_conf) = initiator.finish(&resp_hello).expect("finish a");
        let mut bob_ch = responder.finish(&init_conf).expect("finish b");

        assert_eq!(alice_ch.epoch(), 7);
        assert_eq!(bob_ch.epoch(), 7);

        let packet = alice_ch.seal(b"epoch-7 payload").expect("seal");
        assert_eq!(bob_ch.open(&packet).expect("open"), b"epoch-7 payload");
    }

    #[test]
    fn suite_0x0007_decaf448_ed448_signed_handshake() {
        let suite = Suite::PostLatticeDecaf448Dual;
        assert_eq!(suite.id(), 0x0007);
        let alice = identity::generate_with_signing(&suite).expect("alice decaf448 id");
        let bob = identity::generate_with_signing(&suite).expect("bob decaf448 id");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let (initiator, init_hello) =
            Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub)).expect("start");
        let (responder, resp_hello) =
            Responder::accept(HandshakeConfig::new(suite, &bob, &alice_pub), &init_hello)
                .expect("accept");
        let (mut alice_ch, init_conf) = initiator.finish(&resp_hello).expect("finish a");
        let mut bob_ch = responder.finish(&init_conf).expect("finish b");

        assert_eq!(alice_ch.suite_id(), 0x0007);
        assert_eq!(bob_ch.suite_id(), 0x0007);
        assert_eq!(alice_ch.transcript(), bob_ch.transcript());

        let msg = alice_ch.seal(b"decaf448+ed448 payload").expect("seal");
        assert_eq!(bob_ch.open(&msg).expect("open"), b"decaf448+ed448 payload");
    }

    #[test]
    fn psk_mismatch_fails_closed() {
        let suite = Suite::preferred();
        let alice = identity::generate(&suite).expect("alice");
        let bob = identity::generate(&suite).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let cfg_a =
            HandshakeConfig::new(suite, &alice, &bob_pub).with_psk(SharedSecret::new([1u8; 32]));
        let cfg_b =
            HandshakeConfig::new(suite, &bob, &alice_pub).with_psk(SharedSecret::new([2u8; 32]));

        let (_init, init_hello) = Initiator::start(cfg_a).expect("start");
        let err = Responder::accept(cfg_b, &init_hello).expect_err("wrong PSK must fail");
        assert_eq!(err.code(), "handshake.psk_tag");
        assert!(err.is_auth_failure());
    }

    #[test]
    fn replayed_data_packet_is_rejected() {
        let (_suite, _alice, _bob, mut alice_ch, mut bob_ch) = make_channel_pair();
        let packet = alice_ch.seal(b"secret").expect("seal");
        assert_eq!(bob_ch.open(&packet).expect("first open"), b"secret");
        let err = bob_ch.open(&packet).expect_err("replay must fail");
        assert_eq!(err.code(), "data.replay");
        assert!(err.is_replay());
    }

    #[test]
    fn tampered_data_packet_fails_aead() {
        let (_suite, _alice, _bob, mut alice_ch, mut bob_ch) = make_channel_pair();
        let mut packet = alice_ch.seal(b"secret").expect("seal");
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        let err = bob_ch.open(&packet).expect_err("tamper must fail");
        assert_eq!(err.code(), "data.aead");
        assert!(err.is_auth_failure());
    }

    #[test]
    fn deterministic_handshake_round_trip_is_byte_exact() {
        let suite = Suite::preferred();
        let alice =
            vallum_protocol::StaticIdentity::generate(&suite, &[0x11u8; 32]).expect("alice");
        let bob = vallum_protocol::StaticIdentity::generate(&suite, &[0x22u8; 32]).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let init_inputs = DeterministicInit::new(
            NonZeroU32::new(42).unwrap(),
            Tai64n::from_unix(1_700_000_000, 0),
            [0x33u8; 32],
        );
        let accept_inputs = DeterministicAccept::new(NonZeroU32::new(99).unwrap(), [0x44u8; 32]);

        let (init1, hello1) = Initiator::start_deterministic(
            HandshakeConfig::new(suite, &alice, &bob_pub),
            init_inputs,
        )
        .expect("first init");
        let (_init2, hello2) = Initiator::start_deterministic(
            HandshakeConfig::new(suite, &alice, &bob_pub),
            init_inputs,
        )
        .expect("second init");
        assert_eq!(hello1, hello2);

        let (resp1, rhello1) = Responder::accept_deterministic(
            HandshakeConfig::new(suite, &bob, &alice_pub),
            &hello1,
            accept_inputs,
        )
        .expect("first accept");
        let (_resp2, rhello2) = Responder::accept_deterministic(
            HandshakeConfig::new(suite, &bob, &alice_pub),
            &hello2,
            accept_inputs,
        )
        .expect("second accept");
        assert_eq!(rhello1, rhello2);

        let (mut ch_a, conf) = init1.finish(&rhello1).expect("finish a");
        let mut ch_b = resp1.finish(&conf).expect("finish b");
        assert_eq!(ch_a.transcript(), ch_b.transcript());

        let wire = ch_a.seal(b"deterministic").expect("seal");
        assert_eq!(ch_b.open(&wire).expect("open"), b"deterministic");
    }

    #[test]
    fn suite_from_id_rejects_unknown_and_retired_ids() {
        assert!(Suite::from_id(0x0000).is_err());
        assert!(Suite::from_id(0x0005).is_err());
        assert!(Suite::from_id(0xFFFF).is_err());
        assert_eq!(
            Suite::from_id(0x0001).expect("0x0001"),
            Suite::X25519Sntrup761
        );
    }

    #[test]
    fn system_clock_and_os_rng_helpers_succeed() {
        let wall = SystemClock::try_wall_now().expect("wall clock");
        assert_ne!(wall, Tai64n::ZERO);
        let seed_a = OsRng::seed().expect("seed a");
        let seed_b = OsRng::seed().expect("seed b");
        assert_ne!(seed_a, seed_b);
        let _idx = OsRng::session_index().expect("session index");
    }
}

#[cfg(all(feature = "origin-crypto", feature = "os-rng", feature = "tunnel"))]
mod with_tunnel {
    use std::net::{Ipv4Addr, SocketAddr};

    use vallum_protocol::{identity, Action, Event, HostRuntime, PeerConfig, Prefix, Suite};

    fn make_ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut ip_packet = vec![0u8; total];
        ip_packet[0] = 0x45;
        ip_packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip_packet[9] = 17; // UDP
        ip_packet[12..16].copy_from_slice(&src);
        ip_packet[16..20].copy_from_slice(&dst);
        ip_packet[20..].copy_from_slice(payload);
        ip_packet
    }

    #[test]
    fn in_memory_device_routes_ipv4_packet() {
        let suite = Suite::preferred();
        let alice = identity::generate(&suite).expect("alice");
        let bob = identity::generate(&suite).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let alice_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 51001).into();
        let bob_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 51002).into();

        let mut runtime = HostRuntime::new();
        let mut alice_dev = runtime
            .create_device(
                suite,
                alice,
                vec![PeerConfig::new("bob", bob_pub.clone())
                    .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()])
                    .with_endpoint(bob_addr)],
            )
            .expect("alice device");

        let mut bob_dev = runtime
            .create_device(
                suite,
                bob,
                vec![PeerConfig::new("alice", alice_pub.clone())
                    .with_allowed_ips(["10.0.0.1/32".parse::<Prefix>().unwrap()])
                    .with_endpoint(alice_addr)],
            )
            .expect("bob device");

        assert_eq!(alice_dev.local_identity(), alice_pub);
        assert_eq!(bob_dev.local_identity(), bob_pub);

        let ip_packet = make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"vallum-3");
        let mut to_bob = Vec::new();
        let mut to_alice = Vec::new();
        let mut delivered = Vec::new();

        for action in runtime
            .step(
                &mut alice_dev,
                Event::OutboundIp {
                    packet: ip_packet.clone(),
                },
            )
            .expect("outbound")
        {
            if let Action::Send { bytes, .. } = action {
                to_bob.push(bytes);
            }
        }

        for _ in 0..8 {
            for bytes in to_bob.drain(..) {
                for action in runtime
                    .step(
                        &mut bob_dev,
                        Event::Datagram {
                            source: alice_addr,
                            local: bob_addr,
                            bytes,
                        },
                    )
                    .expect("bob datagram")
                {
                    match action {
                        Action::Send { bytes, .. } => to_alice.push(bytes),
                        Action::Deliver { packet } => delivered.push(packet),
                        Action::Established { .. } | Action::Refused { .. } => {}
                        _ => {}
                    }
                }
            }
            for bytes in to_alice.drain(..) {
                for action in runtime
                    .step(
                        &mut alice_dev,
                        Event::Datagram {
                            source: bob_addr,
                            local: alice_addr,
                            bytes,
                        },
                    )
                    .expect("alice datagram")
                {
                    match action {
                        Action::Send { bytes, .. } => to_bob.push(bytes),
                        Action::Deliver { packet } => delivered.push(packet),
                        Action::Established { .. } | Action::Refused { .. } => {}
                        _ => {}
                    }
                }
            }
            if !delivered.is_empty() {
                break;
            }
        }

        assert_eq!(delivered, vec![ip_packet]);
    }

    #[test]
    fn device_rejects_duplicate_peer_and_overlapping_prefixes() {
        let suite = Suite::preferred();
        let local = identity::generate(&suite).expect("local");
        let peer_a = identity::generate(&suite).expect("peer a").to_peer();
        let peer_b = identity::generate(&suite).expect("peer b").to_peer();
        let mut runtime = HostRuntime::new();

        let dup_err = runtime
            .create_device(
                suite,
                identity::generate(&suite).expect("local dup"),
                vec![
                    PeerConfig::new("a1", peer_a.clone()),
                    PeerConfig::new("a2", peer_a.clone()),
                ],
            )
            .expect_err("duplicate peer must fail");
        assert_eq!(dup_err.code(), "config.duplicate_peer");
        assert!(dup_err.is_config_error());

        // ADR-0074: the refused overlap is the identical claim — same
        // length, same block, the shadowing shape. Strict containment
        // (a /32 inside a covering /24) is permitted, because longest-prefix
        // match resolves it deterministically; the cases below pin both
        // halves of the amended rule.
        let overlap_err = runtime
            .create_device(
                suite,
                identity::generate(&suite).expect("local overlap"),
                vec![
                    PeerConfig::new("a", peer_a.clone())
                        .with_allowed_ips(["10.0.0.42/32".parse::<Prefix>().unwrap()]),
                    PeerConfig::new("b", peer_b.clone())
                        .with_allowed_ips(["10.0.0.42/32".parse::<Prefix>().unwrap()]),
                ],
            )
            .expect_err("identical allowed_ips must fail");
        assert_eq!(overlap_err.code(), "config.overlapping_allowed_ips");
        assert!(overlap_err.is_config_error());

        runtime
            .create_device(
                suite,
                local,
                vec![
                    PeerConfig::new("a", peer_a)
                        .with_allowed_ips(["10.0.0.0/24".parse::<Prefix>().unwrap()]),
                    PeerConfig::new("b", peer_b)
                        .with_allowed_ips(["10.0.0.42/32".parse::<Prefix>().unwrap()]),
                ],
            )
            .expect("strict containment is permitted since ADR-0074");
    }
}
