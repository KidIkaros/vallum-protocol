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
