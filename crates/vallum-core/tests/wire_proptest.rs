// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Property-based tests for `vallum-core::wire` TLV parsing and serialization.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use vallum_core::wire::{
    Message, MessageBuilder, MessageHeader, MessageType, MAX_HANDSHAKE_MESSAGE, PROTOCOL_VERSION,
};

fn arb_message_type() -> impl Strategy<Value = MessageType> {
    prop_oneof![
        Just(MessageType::InitHello),
        Just(MessageType::RespHello),
        Just(MessageType::InitConf),
        Just(MessageType::Data),
        Just(MessageType::IdentityDoc),
        Just(MessageType::CookieReply),
    ]
}

proptest! {
    #[test]
    fn wire_parse_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let _ = Message::parse(&bytes);
    }

    #[test]
    fn wire_builder_round_trips_arbitrary_non_mac_tlvs(
        msg_type in arb_message_type(),
        suite_id in any::<u16>(),
        sender_index in any::<u32>(),
        fields in prop::collection::vec(
            (prop::num::u16::ANY.prop_filter("exclude mac tags", |t| *t != 0x0030 && *t != 0x0031),
             prop::collection::vec(any::<u8>(), 0..=512)),
            0..=12
        )
    ) {
        let header = MessageHeader {
            version: PROTOCOL_VERSION,
            message_type: msg_type,
            suite_id,
            sender_index,
        };
        let mut builder = MessageBuilder::new(header);
        let mut unique = Vec::new();
        for (tag, val) in fields {
            if unique.iter().any(|(t, _): &(u16, Vec<u8>)| *t == tag) {
                continue;
            }
            if builder.field(tag, &val).is_ok() {
                unique.push((tag, val));
            }
        }
        if let Ok(encoded) = builder.finish() {
            prop_assert!(encoded.len() <= MAX_HANDSHAKE_MESSAGE);
            let parsed = Message::parse(&encoded).expect("builder output must parse");
            prop_assert_eq!(parsed.header(), header);
            for (tag, val) in &unique {
                prop_assert_eq!(parsed.get(*tag), Some(val.as_slice()));
            }
        }
    }
}
