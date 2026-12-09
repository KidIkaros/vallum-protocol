#![allow(clippy::expect_used, clippy::unwrap_used)]

use vallum_core::session::*;
use vallum_core::DataError;
use vallum_core::{Role, SessionKeys};
use vallum_crypto::SharedSecret;

fn keys(tag: u8) -> SessionKeys {
    SessionKeys {
        transcript: [tag; 32],
        key: SharedSecret::new([tag.wrapping_add(0x40); 32]),
        confirm_initiator: SharedSecret::new([1u8; 32]),
        confirm_responder: SharedSecret::new([2u8; 32]),
        own_index: u32::from(tag) + 0x1000,
        peer_index: u32::from(tag) + 0x2000,
        // No negotiated epoch: this helper walks the pre-ADR path.
        epoch: None,
    }
}

#[test]
fn open_metadata_names_the_epoch_and_counter_stream_that_opened_the_packet() {
    let suite = vallum_crypto_sdk::Suite::TriHybrid;
    let mirror = |keys: &SessionKeys| SessionKeys {
        transcript: keys.transcript,
        key: keys.key.clone(),
        confirm_initiator: keys.confirm_initiator.clone(),
        confirm_responder: keys.confirm_responder.clone(),
        own_index: keys.peer_index,
        peer_index: keys.own_index,
        epoch: keys.epoch,
    };
    let first_initiator = keys(1);
    let first_responder = mirror(&first_initiator);
    let second_initiator = keys(2);
    let second_responder = mirror(&second_initiator);
    let mut initiator = Session::establish(&suite, &first_initiator, Role::Initiator).unwrap();
    let mut responder = Session::establish(&suite, &first_responder, Role::Responder).unwrap();

    let old_epoch_packet = initiator.seal(&suite, b"old epoch").unwrap();
    initiator
        .advance(&suite, &second_initiator, Role::Initiator, 10)
        .unwrap();
    responder
        .advance(&suite, &second_responder, Role::Responder, 10)
        .unwrap();

    let retained = responder
        .open_with_metadata(&suite, &old_epoch_packet)
        .unwrap();
    assert_eq!(retained.plaintext, b"old epoch");
    assert_eq!(retained.epoch, 0);
    assert_eq!(retained.counter, 0);
    assert!(retained.retained_previous_epoch);

    let current_packet = initiator.seal(&suite, b"current epoch").unwrap();
    let current = responder
        .open_with_metadata(&suite, &current_packet)
        .unwrap();
    assert_eq!(current.plaintext, b"current epoch");
    assert_eq!(current.epoch, 1);
    assert_eq!(current.counter, 0);
    assert!(!current.retained_previous_epoch);
}

#[test]
fn epoch_advances_monotonically() {
    let suite = vallum_crypto_sdk::Suite::TriHybrid;
    let mut session = Session::establish(&suite, &keys(1), Role::Initiator).unwrap();

    assert_eq!(session.epoch(), 0);
    assert_eq!(session.previous_epoch(), None);
    assert_eq!(
        session
            .advance(&suite, &keys(2), Role::Initiator, 0)
            .unwrap(),
        1
    );
    assert_eq!(session.previous_epoch(), Some(0));
    assert_eq!(
        session
            .advance(&suite, &keys(3), Role::Initiator, 10)
            .unwrap(),
        2
    );
    assert_eq!(session.previous_epoch(), Some(1));
}

#[test]
fn a_rapid_rekey_does_not_compound_retention() {
    let suite = vallum_crypto_sdk::Suite::TriHybrid;
    let mut session = Session::establish(&suite, &keys(1), Role::Initiator).unwrap();
    session
        .advance(&suite, &keys(2), Role::Initiator, 0)
        .unwrap();
    session
        .advance(&suite, &keys(3), Role::Initiator, 1)
        .unwrap();

    // Only the epoch we just left is retained; the one before it is gone.
    assert_eq!(session.previous_epoch(), Some(1));
    assert!(session.retains_previous());
}

#[test]
fn a_different_suite_is_refused() {
    use vallum_crypto::CryptoSuite as _;
    let tri = vallum_crypto_sdk::Suite::TriHybrid;
    let single = vallum_crypto_sdk::Suite::X25519Sntrup761;
    let mut session = Session::establish(&tri, &keys(1), Role::Initiator).unwrap();

    assert_eq!(
        session.advance(&single, &keys(2), Role::Initiator, 0),
        Err(DataError::SuiteChanged {
            expected: tri.suite_id(),
            got: single.suite_id(),
        })
    );
}

#[test]
fn expire_previous_is_time_bounded() {
    let suite = vallum_crypto_sdk::Suite::TriHybrid;
    let mut session = Session::establish(&suite, &keys(1), Role::Initiator).unwrap();
    session
        .advance(&suite, &keys(2), Role::Initiator, 1_000)
        .unwrap();

    assert!(!session.expire_previous(1_000));
    assert!(!session.expire_previous(1_000 + RETAIN_PREVIOUS_EPOCH_MS - 1));
    assert!(session.retains_previous());
    assert!(session.expire_previous(1_000 + RETAIN_PREVIOUS_EPOCH_MS));
    assert!(!session.retains_previous());
    assert_eq!(session.previous_epoch(), None);
}

#[test]
fn retire_previous_erases_immediately() {
    let suite = vallum_crypto_sdk::Suite::TriHybrid;
    let mut session = Session::establish(&suite, &keys(1), Role::Initiator).unwrap();
    session
        .advance(&suite, &keys(2), Role::Initiator, 0)
        .unwrap();

    assert!(session.retire_previous());
    assert!(!session.retire_previous());
    assert!(!session.retains_previous());
}
