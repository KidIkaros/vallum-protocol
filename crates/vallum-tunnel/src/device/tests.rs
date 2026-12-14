#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::data::pad_target;
use super::handshake::client_bytes;
use super::*;

#[test]
fn client_encoding_distinguishes_address_and_port() {
    let a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let b: SocketAddr = "10.0.0.1:1001".parse().unwrap();
    let c: SocketAddr = "10.0.0.2:1000".parse().unwrap();
    assert_ne!(client_bytes(a), client_bytes(b));
    assert_ne!(client_bytes(a), client_bytes(c));
    assert_ne!(client_bytes(a), client_bytes(c));
    // Same address and port, same encoding — the ciphertext is keyed by it.
    assert_eq!(client_bytes(a), client_bytes(a));
}

#[test]
fn pad_target_takes_the_largest_of_several_machines() {
    let effects = vec![
        Effect {
            machine: 0,
            action: ShapingAction::Pad { target: 512 },
        },
        Effect {
            machine: 1,
            action: ShapingAction::Pad { target: 1400 },
        },
        Effect {
            machine: 2,
            action: ShapingAction::Block { timeout_ms: 10 },
        },
    ];
    assert_eq!(pad_target(&effects), Some(1400));
    assert_eq!(pad_target(&[]), None);
}

/// A deterministic source, acceptable here because the test needs reproducibility
/// rather than unpredictability (`rng.rs` says so explicitly).
struct ZeroRng;

impl Randomness for ZeroRng {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(0);
    }
}

/// A removed peer must not block the next one.
///
/// `replace_peers` wipes the table by marking the rows removed and keeping
/// their slots. Adding a peer then compared the new peer against those dead
/// rows and refused it: the same peer as a duplicate, the same allowed
/// address as an overlap. So after any replacement the tunnel could not
/// accept a peer again - exactly when it needs to.
#[test]
fn a_removed_peer_does_not_block_the_next_one() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let peer = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the peer's identity");

    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![PeerConfig::new("laptop", peer.to_peer())],
        &mut ZeroRng,
        0,
    )
    .expect("device");

    device.remove_all_peers();
    assert_eq!(device.peer_count(), 0, "no live peers remain");

    // The same peer, added again. Before the fix this was refused as a
    // duplicate of the removed row.
    device
        .add_peer(PeerConfig::new("laptop", peer.to_peer()))
        .expect("a removed peer must not block the next one");
    assert_eq!(device.peer_count(), 1);
}

/// A rotation moves the peer's *current* hint, not only its window.
///
/// Measured on the real link: `peer rotate` + `peer finalize` left the daemon
/// with the replaced key's hint, so the rotated peer's handshake resolved to no
/// row and was dropped in silence — the tunnel kept working on its existing
/// session until the next rekey, then never came back. The fresh daemon that
/// reads the same config worked, which is what made it look like a crypto
/// problem instead of a projection that was never rebuilt.
#[test]
fn a_finalized_rotation_resolves_the_new_key_and_forgets_the_old() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let old = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the replaced identity");
    let new = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("the rotated identity");
    let hint_of = |identity: &StaticIdentity| peer_hint(&*suite, identity.public());

    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![PeerConfig::new("laptop", old.to_peer())],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let id = device.peers().next().expect("one peer").0;
    assert_eq!(device.peer_with_hint(&hint_of(&old)), Some((0, 0)));

    assert_eq!(device.rotate_identity(id, new.to_peer()), Ok(true));
    assert_eq!(
        device.peer_with_hint(&hint_of(&new)),
        Some((0, 0)),
        "the new key must resolve while its window is open"
    );
    assert_eq!(
        device.peer_with_hint(&hint_of(&old)),
        Some((0, 1)),
        "the replaced key answers from the window until finalize"
    );

    assert_eq!(device.finalize_identity(id), Ok(true));
    assert_eq!(
        device.peer_with_hint(&hint_of(&new)),
        Some((0, 0)),
        "finalize must leave the rotated key resolvable, not the retired one"
    );
    assert_eq!(
        device.peer_with_hint(&hint_of(&old)),
        None,
        "the retired key must stop resolving when the window closes"
    );
}

/// A runtime rotation's replaced key expires on its own.
///
/// `peer rotate` used to open a window with no `not_after`, so the
/// replaced key stayed accepted until an explicit `peer finalize` - and
/// nothing prompted one. The expiry is the refusal the handshake path
/// already consults; the window just asserts a bound now.
#[test]
fn a_runtime_rotation_window_expires() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let old = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the replaced identity");
    let new = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("the rotated identity");
    let hint_of = |identity: &StaticIdentity| peer_hint(&*suite, identity.public());

    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![PeerConfig::new("laptop", old.to_peer())],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let id = device.peers().next().expect("one peer").0;

    assert_eq!(device.rotate_identity(id, new.to_peer()), Ok(true));
    // Inside the window both keys resolve.
    assert_eq!(device.peer_with_hint(&hint_of(&new)), Some((0, 0)));
    assert_eq!(device.peer_with_hint(&hint_of(&old)), Some((0, 1)));

    // Halfway through the window the replaced key is still admitted.
    assert_eq!(
        device.validity_refusal(0, 1, ROTATION_WINDOW_SECS / 2),
        None
    );
    // Past it, the refusal the handshake path acts on is expiry.
    assert_eq!(
        device.validity_refusal(0, 1, ROTATION_WINDOW_SECS + 1),
        Some(Refusal::IdentityExpired)
    );
    // The new key asserted no window of its own and is never refused.
    assert_eq!(
        device.validity_refusal(0, 0, ROTATION_WINDOW_SECS + 1),
        None
    );
}

#[test]
fn unknown_or_removed_peer_mutations_return_unknown_peer() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let peer = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("peer");
    let rotated = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("rotated");

    let mut device = Device::new(
        suite,
        me,
        vec![PeerConfig::new("laptop", peer.to_peer())],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let id = device.peers().next().expect("one peer").0;
    assert_eq!(device.remove_peer(id), Ok(()));

    assert_eq!(device.remove_peer(id), Err(ConfigError::UnknownPeer));
    assert_eq!(device.set_name(id, "ghost"), Err(ConfigError::UnknownPeer));
    assert_eq!(device.set_endpoint(id, None), Err(ConfigError::UnknownPeer));
    assert_eq!(
        device.set_persistent_keepalive(id, None),
        Err(ConfigError::UnknownPeer)
    );
    assert_eq!(
        device.set_preshared_key(id, None),
        Err(ConfigError::UnknownPeer)
    );
    assert_eq!(
        device.rotate_identity(id, rotated.to_peer()),
        Err(ConfigError::UnknownPeer)
    );
    assert_eq!(device.finalize_identity(id), Err(ConfigError::UnknownPeer));
}

/// Build a data datagram with a bogus sender index and an opaque ciphertext
/// field of `ct_len` bytes. It parses and dispatches as `Data` but resolves to
/// no session — exactly the shape of a stale or spoofed re-init trigger.
fn reinit_trigger(suite_id: u16, ct_len: usize) -> Vec<u8> {
    let header = vallum_core::MessageHeader {
        version: vallum_core::PROTOCOL_VERSION,
        message_type: vallum_core::MessageType::Data,
        suite_id,
        sender_index: 0xDEAD_BEEF,
    };
    let mut builder = vallum_core::MessageBuilder::new(header);
    if ct_len > 0 {
        builder.field(0x0040, &vec![0u8; ct_len]).unwrap(); // DATA_CT
    }
    builder.finish().unwrap()
}

/// Passive re-init reflection is bounded by the device-wide temporal gate, not
/// a per-packet byte ratio: a flood of tiny datagrams from many spoofed sources
/// elicits at most one InitHello per interval across the whole device, so
/// aggregate amplification stays ~InitHello/15s (RFC 8085 §3.1.5 circuit
/// breaker). A per-packet 3x byte gate would instead break legitimate recovery
/// from small packets — the common restart shape — so it is deliberately not
/// used; the temporal gate is the bound.
#[test]
fn a_spoofed_source_flood_cannot_amplify_beyond_the_device_wide_reinit_gate() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let peer = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("peer identity");
    // No `with_endpoint`: the peer is the endpoint-less fallback a spoofed
    // unknown-index datagram would otherwise turn into a reflector.
    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![PeerConfig::new("laptop", peer.to_peer())],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let local: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let sid = suite.suite_id();
    let wall = Tai64n::from_unix(1_700_000_000, 0);

    // Ten different spoofed sources, header-only triggers, all inside one
    // 15s interval: exactly one offer survives the device-wide gate.
    let mut sends = 0;
    for i in 0..10u64 {
        let source: SocketAddr = format!("203.0.113.{}:51820", i + 1).parse().unwrap();
        let actions = device.handle(
            Clock::new(1_000, wall),
            Event::Datagram {
                source,
                local,
                bytes: reinit_trigger(sid, 0),
            },
            &mut ZeroRng,
        );
        sends += actions
            .iter()
            .filter(|a| matches!(a, Action::Send { .. }))
            .count();
    }
    assert_eq!(
        sends, 1,
        "the device-wide gate must grant one offer per interval, whatever the source count"
    );
}

/// ADR-0074: strict containment across peers is permitted — the mesh's
/// whole mechanism. A `/32` host claim inside the full-tunnel peer's `/0`
/// is not a tie, because longest-prefix match resolves it deterministically.
#[test]
fn strict_containment_across_peers_is_permitted() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let server = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the server");
    let laptop = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("the laptop");

    let device = Device::new(
        Arc::clone(&suite),
        me,
        vec![
            PeerConfig::new("server", server.to_peer())
                .with_allowed_ips(["0.0.0.0/0".parse::<Prefix>().unwrap()]),
            PeerConfig::new("mesh/laptop", laptop.to_peer())
                .with_allowed_ips(["10.7.0.4/32".parse::<Prefix>().unwrap()]),
        ],
        &mut ZeroRng,
        0,
    );
    assert!(
        device.is_ok(),
        "a /32 inside the tunnel peer's /0 is the mesh shape, not a conflict: {:?}",
        device.err()
    );
}

/// ADR-0074: identical claims are still refused — same length, same block,
/// a tie longest-prefix match cannot break. This is the shadowing shape the
/// overlap refusal has always existed against, and it does not move.
#[test]
fn identical_claims_across_peers_are_still_refused() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let first = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("first peer");
    let second = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("second peer");

    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![PeerConfig::new("first", first.to_peer())
            .with_allowed_ips(["10.7.0.4/32".parse::<Prefix>().unwrap()])],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let refused = device.add_peer(
        PeerConfig::new("second", second.to_peer())
            .with_allowed_ips(["10.7.0.4/32".parse::<Prefix>().unwrap()]),
    );
    assert!(
        matches!(refused, Err(ConfigError::OverlappingAllowedIps { .. })),
        "an identical claim is still the shadowing shape: {refused:?}"
    );
}

/// ADR-0074: routing under containment is deterministic — the narrower
/// claim wins its address, the broader claim keeps everything else. This
/// is longest-prefix match doing exactly what it has always done.
#[test]
fn containment_routes_narrow_for_the_host_and_broad_for_the_rest() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let server = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the server");
    let laptop = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("the laptop");

    let device = Device::new(
        Arc::clone(&suite),
        me,
        vec![
            PeerConfig::new("server", server.to_peer())
                .with_allowed_ips(["0.0.0.0/0".parse::<Prefix>().unwrap()]),
            PeerConfig::new("mesh/laptop", laptop.to_peer())
                .with_allowed_ips(["10.7.0.4/32".parse::<Prefix>().unwrap()]),
        ],
        &mut ZeroRng,
        0,
    )
    .expect("device");

    let host: std::net::IpAddr = "10.7.0.4".parse().unwrap();
    let elsewhere: std::net::IpAddr = "8.8.8.8".parse().unwrap();
    let narrow = device.route(&host).expect("the host routes");
    let broad = device.route(&elsewhere).expect("the rest routes");
    assert_ne!(
        narrow, broad,
        "host and default traffic resolve to different peers"
    );
    let narrow_name = device
        .peer(super::PeerId::from_index(narrow))
        .map(|c| c.name().to_owned());
    assert_eq!(
        narrow_name.as_deref(),
        Some("mesh/laptop"),
        "the /32 wins its host"
    );
}

/// ADR-0074: the live-update paths follow the same rule — `add` and `set`
/// permit containment and refuse identical claims, exactly as construction.
#[test]
fn live_updates_follow_the_containment_rule() {
    let suite: Arc<dyn CryptoSuite> = Arc::new(vallum_crypto_sdk::Suite::TriHybrid);
    let me = StaticIdentity::generate(&*suite, &[0x01; 32]).expect("our identity");
    let server = StaticIdentity::generate(&*suite, &[0x02; 32]).expect("the server");
    let laptop = StaticIdentity::generate(&*suite, &[0x03; 32]).expect("the laptop");

    let mut device = Device::new(
        Arc::clone(&suite),
        me,
        vec![
            PeerConfig::new("server", server.to_peer())
                .with_allowed_ips(["0.0.0.0/0".parse::<Prefix>().unwrap()]),
            PeerConfig::new("mesh/laptop", laptop.to_peer()),
        ],
        &mut ZeroRng,
        0,
    )
    .expect("device");
    let laptop_id = device
        .peers()
        .find(|(_, c)| c.name() == "mesh/laptop")
        .map(|(id, _)| id)
        .expect("the laptop row");

    // Containment through the live path: permitted.
    device
        .add_allowed_ips(laptop_id, vec!["10.7.0.4/32".parse::<Prefix>().unwrap()])
        .expect("containment is permitted through add_allowed_ips");

    // An identical claim through the live path: still refused.
    let server_id = device
        .peers()
        .find(|(_, c)| c.name() == "server")
        .map(|(id, _)| id)
        .expect("the server row");
    let refused = device.set_allowed_ips(server_id, vec!["10.7.0.4/32".parse::<Prefix>().unwrap()]);
    assert!(
        matches!(refused, Err(ConfigError::OverlappingAllowedIps { .. })),
        "set_allowed_ips still refuses the identical claim: {refused:?}"
    );
}
