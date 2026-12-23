// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Property-based tests for `vallum-core::identity` public-line codecs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use vallum_core::{PeerIdentity, PublicLineError, PUBLIC_LINE_TAG};
use vallum_crypto::{KemPublicKey, SignPublicKey};

fn whitespace_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![Just(' '), Just('\n'), Just('\t'), Just('\r')],
        0..=4,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #[test]
    fn public_line_round_trips_with_arbitrary_keys_and_whitespace(
        suite_id in any::<u16>(),
        kem in prop::collection::vec(any::<u8>(), 1..=2048),
        signing in proptest::option::of(prop::collection::vec(any::<u8>(), 1..=2048)),
        ws_before in whitespace_string(),
        ws_after in whitespace_string(),
        split_at in 0usize..=100,
        ws_mid in whitespace_string(),
    ) {
        let peer = match signing {
            Some(sig) => PeerIdentity::with_signing(KemPublicKey::new(kem), SignPublicKey::new(sig)),
            None => PeerIdentity::kem_only(KemPublicKey::new(kem)),
        };

        let line = peer.to_public_line(suite_id);
        prop_assert!(line.starts_with(PUBLIC_LINE_TAG));

        let idx = split_at.min(line.len());
        let (head, tail) = line.split_at(idx);
        let wrapped = format!("{ws_before}{head}{ws_mid}{tail}{ws_after}");

        let (decoded_suite, decoded_peer) =
            PeerIdentity::from_public_line(&wrapped).expect("encoded line must decode");
        prop_assert_eq!(decoded_suite, suite_id);
        prop_assert_eq!(decoded_peer, peer);
    }

    #[test]
    fn from_public_line_never_panics_on_arbitrary_input(s in ".*") {
        let _ = PeerIdentity::from_public_line(&s);
    }

    #[test]
    fn public_line_rejects_wrong_tag(tag in "[a-z0-9]{1,12}".prop_filter("not vallum1", |t| t != PUBLIC_LINE_TAG)) {
        let line = format!("{tag}:0001:abcd:-");
        let err = PeerIdentity::from_public_line(&line).unwrap_err();
        prop_assert_eq!(err, PublicLineError::WrongTag { found: tag });
    }
}
