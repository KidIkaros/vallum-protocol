// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Property-based tests for `vallum-carrier` codecs (`segment`, `lwo`, `stream`, `ss`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};

use proptest::prelude::*;
use vallum_carrier::lwo::{
    mask_in_place, pad_and_mask_in_place, unmask_and_unpad, unmask_if_lwo, MIN_LWO_LEN,
};
use vallum_carrier::segment::{
    parse as parse_fragment, split_with_budget, Segments, FRAGMENT_HEADER_LEN, MAX_OUTER_DATAGRAM,
};
use vallum_carrier::ss::{derive_ss_key, open_ss_packet, seal_ss_packet, SS_NONCE_LEN};
use vallum_carrier::stream::{frame, FrameReader, MAX_FRAME};
use vallum_core::wire::PROTOCOL_VERSION;
use vallum_crypto::Randomness;
use vallum_crypto_sdk::Suite;

struct StepRng(u32);

impl Randomness for StepRng {
    fn fill(&mut self, out: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        let bytes = self.0.to_be_bytes();
        for (i, b) in out.iter_mut().enumerate() {
            *b = bytes[i % 4];
        }
    }
}

proptest! {
    #[test]
    fn segment_parse_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..=2048)) {
        let _ = parse_fragment(&bytes);
    }

    #[test]
    fn segment_split_and_inbound_round_trip_with_reordering(
        payload in prop::collection::vec(any::<u8>(), 1..=12_000),
        budget in (FRAGMENT_HEADER_LEN + 64)..=MAX_OUTER_DATAGRAM,
        reverse_order in any::<bool>(),
    ) {
        let src: SocketAddr = (Ipv4Addr::LOCALHOST, 51820).into();
        let mut rng = StepRng(10);
        let mut sender = Segments::with_budget(budget);
        let mut receiver = Segments::with_budget(budget);

        let mut datagrams = sender.outbound(payload.clone(), src, &mut rng);
        prop_assert!(datagrams.iter().all(|d| d.len() <= sender.budget_for(src)));
        if reverse_order && datagrams.len() > 1 {
            datagrams.reverse();
        }

        let mut completed = None;
        for (idx, dgram) in datagrams.into_iter().enumerate() {
            let out = receiver.inbound(1_000 + idx as u64, src, dgram);
            if let Some(msg) = out {
                completed = Some(msg);
            }
        }
        prop_assert_eq!(completed, Some(payload));
    }

    #[test]
    fn segment_split_with_budget_always_respects_budget(
        msg_id in any::<u32>(),
        payload in prop::collection::vec(any::<u8>(), 1..=8192),
        budget in (FRAGMENT_HEADER_LEN + 1)..=MAX_OUTER_DATAGRAM,
    ) {
        let frags = split_with_budget(msg_id, &payload, budget).expect("valid split");
        prop_assert!(frags.iter().all(|f| f.len() <= budget));
    }

    #[test]
    fn lwo_unmask_never_panics_on_arbitrary_bytes(mut bytes in prop::collection::vec(any::<u8>(), 0..=2048)) {
        let mut copy = bytes.clone();
        let _ = unmask_if_lwo(&mut bytes);
        let _ = unmask_and_unpad(&mut copy);
    }

    #[test]
    fn lwo_mask_and_pad_round_trip_on_vallum_packets(
        msg_type in prop_oneof![Just(0x01u8), Just(0x02), Just(0x03), Just(0x04), Just(0x06)],
        body in prop::collection::vec(any::<u8>(), MIN_LWO_LEN..=1200),
        use_pad in any::<bool>(),
    ) {
        let mut plain = body;
        plain[0] = PROTOCOL_VERSION;
        plain[1] = msg_type;

        let mut masked = plain.clone();
        if use_pad {
            prop_assert!(pad_and_mask_in_place(&mut masked, MAX_OUTER_DATAGRAM));
            let logical_len = unmask_and_unpad(&mut masked).expect("unmask padded");
            prop_assert_eq!(&masked[..logical_len], plain.as_slice());
        } else {
            prop_assert!(mask_in_place(&mut masked));
            prop_assert!(unmask_if_lwo(&mut masked));
            prop_assert_eq!(masked, plain);
        }
    }

    #[test]
    fn stream_frame_reader_never_panics_and_round_trips_chunked(
        packets in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..=4096), 1..=8),
        chunk_size in 1usize..=64,
    ) {
        let mut wire = Vec::new();
        for pkt in &packets {
            prop_assert!(pkt.len() <= MAX_FRAME);
            wire.extend_from_slice(&frame(pkt).expect("frame"));
        }
        let mut reader = FrameReader::new();
        let mut recovered = Vec::new();
        for chunk in wire.chunks(chunk_size) {
            reader.push(chunk);
            while let Some(pkt) = reader.next_frame().expect("valid frame") {
                recovered.push(pkt);
            }
        }
        prop_assert_eq!(recovered, packets);
        prop_assert_eq!(reader.pending(), 0);
    }

    #[test]
    fn stream_frame_reader_never_panics_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048),
        chunk_size in 1usize..=32,
    ) {
        let mut reader = FrameReader::new();
        for chunk in bytes.chunks(chunk_size) {
            reader.push(chunk);
            if reader.next_frame().is_err() {
                break;
            }
        }
    }

    #[test]
    fn ss_open_never_panics_and_round_trips(
        psk in proptest::option::of("[a-zA-Z0-9_-]{0,32}"),
        nonce in prop::array::uniform24(any::<u8>()),
        plaintext in prop::collection::vec(any::<u8>(), 0..=1500),
        garbage in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let suite = Suite::X25519Sntrup761;
        let key = derive_ss_key(&suite, psk.as_deref());
        let _ = open_ss_packet(&suite, &key, &garbage);

        let sealed = seal_ss_packet(&suite, &key, &nonce, &plaintext).expect("seal");
        prop_assert_eq!(sealed.len(), SS_NONCE_LEN + plaintext.len() + 32);
        prop_assert_eq!(open_ss_packet(&suite, &key, &sealed), Some(plaintext));
    }
}
