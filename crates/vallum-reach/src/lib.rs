// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! # vallum-reach
//!
//! Pure sans-IO zero-trust peer discovery, 3-word pairing, capability
//! compilation, self-certifying DNS fingerprint verification, and blind
//! rendezvous mailbox codecs plus typed direct-path candidate ordering and a
//! sans-IO ICE-lite candidate checklist, wire-facing probe driver, composed exact-path consent freshness and migration validation.
//!
//! This crate depends solely on [`vallum_crypto`] and contains no OS network
//! I/O and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::fmt;

use vallum_crypto::{AeadError, KdfError, KemError, PakeError};

pub mod capability;
pub mod checklist;
pub mod consent_driver;
pub mod dns;
pub mod driver;
pub mod egress;
pub mod exchange;
pub mod freshness;
pub mod mailbox;
pub mod migration;
pub mod migration_driver;
pub mod path;
pub mod phrase;
pub mod presence;
pub mod probe;
pub mod selected;

pub use capability::{
    allocate_p2p_overlay, compile_allowed_ips, P2pOverlay, ReachCapability, DEFAULT_P2P_SUBNET,
    MAX_SERVICE_PORTS,
};
pub use checklist::{
    ChecklistConfig, PairState, PathAction, PathChecklist, PathChecklistStatus, PathPoll,
};
pub use consent_driver::{ConsentDriverAction, ConsentProbeDriver};
pub use dns::{
    format_dns_txt, parse_dns_txt, public_line_fingerprint, verify_public_line, DnsReachRecord,
};
pub use driver::{PathDriverAction, PathProbeDriver};
pub use egress::CandidateEgressPolicy;
pub use exchange::{
    ConfirmationSpark, JoinerPayload, OffererPayload, ReachJoiner, ReachOfferer, ReachOutcome,
    UnconfirmedReachOutcome, MAX_PUBLIC_LINE, MAX_REACH_MSG,
};
pub use freshness::{
    ConsentAction, ConsentConfig, ConsentFreshness, ConsentInspection, ConsentProbeStats,
    ConsentStatus, CONSENT_EXPIRY_MS, MAX_CONSENT_REFRESH_MS, MIN_CONSENT_REFRESH_MS,
};
pub use mailbox::{
    decode_mailbox_request, decode_mailbox_response, encode_mailbox_request,
    encode_mailbox_response, MailboxPutOutcome, MailboxRequest, MailboxResponse, MailboxStore,
    MAX_MAILBOX_PACKET, MAX_MAILBOX_PAYLOAD,
};
pub use migration::{
    MigrationAction, MigrationConfig, MigrationFailure, MigrationFailureReason,
    MigrationInspection, MigrationPhase, MigrationValidator,
};
pub use migration_driver::{MigrationDriverAction, MigrationProbeDriver};
pub use path::{
    ordered_candidate_pairs, CandidatePair, CandidateProvenance, LocalReachCandidate,
    ReachCandidate, ReachRole, MAX_CANDIDATES, MAX_CANDIDATE_PAIRS,
};
pub use phrase::{
    derive_auto_slot, derive_phrase_slot, epoch_window, generate_phrase, lookup_word, parse_phrase,
    word_at, ReachPhrase, SlotCredentials, EPOCH_WINDOW_SECS, MAX_CHANNEL, MIN_CHANNEL, WORDLIST,
};
pub use presence::{
    decode_presence, decode_provision_frame, derive_directional_key, encode_offer, encode_presence,
    encode_provision_frame, PresenceConfig, PresenceDatagram, PresenceEndpoint, PresenceEvent,
    PresenceKey, PresenceLiveness, PresenceMachine, PRESENCE_KEY_LEN, PROVISION_FRAME_LEN,
    PROVISION_MAGIC, PROVISION_TYPE_ROOT_KEY,
};
pub use probe::{
    candidate_pair_id, decode_path_probe, encode_path_probe, encode_path_probe_with_id,
    exact_path_id, verify_path_probe, PathProbe, PathProbeKind, PATH_PROBE_LEN,
    PATH_PROBE_TRANSACTION_LEN,
};
pub use selected::{
    SelectedPathAction, SelectedPathConfig, SelectedPathDriver, SelectedPathStatus,
    SelectedProbePurpose,
};

/// Structured error surfaced by sans-IO Reach operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReachError {
    /// Phrase syntax or wordlist lookup failed.
    InvalidPhrase(&'static str),
    /// Malformed or oversized wire framing.
    WireFormat(&'static str),
    /// `_vallum.<domain>` TXT record malformed or missing required fields.
    InvalidDnsRecord(&'static str),
    /// Advertised DNS fingerprint did not match fetched public line.
    FingerprintMismatch,
    /// Mismatched suite ID across peers.
    SuiteMismatch,
    /// Underlying KEM operation failed.
    Kem(String),
    /// Underlying KDF operation failed.
    Kdf(String),
    /// Underlying password-authenticated key-exchange operation failed.
    Pake(String),
    /// AEAD authentication/seal failed (wrong phrase, tampered packet, or wrong slot).
    Aead(String),
}

impl fmt::Display for ReachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhrase(msg) => write!(f, "invalid reach phrase: {msg}"),
            Self::WireFormat(msg) => write!(f, "reach wire format error: {msg}"),
            Self::InvalidDnsRecord(msg) => write!(f, "invalid DNS reach record: {msg}"),
            Self::FingerprintMismatch => write!(f, "public line fingerprint mismatch"),
            Self::SuiteMismatch => write!(f, "reach suite mismatch"),
            Self::Kem(msg) => write!(f, "reach KEM error: {msg}"),
            Self::Kdf(msg) => write!(f, "reach KDF error: {msg}"),
            Self::Pake(msg) => write!(f, "reach PAKE error: {msg}"),
            Self::Aead(msg) => write!(f, "reach authentication failed: {msg}"),
        }
    }
}

impl std::error::Error for ReachError {}

impl From<KemError> for ReachError {
    fn from(e: KemError) -> Self {
        Self::Kem(e.to_string())
    }
}

impl From<KdfError> for ReachError {
    fn from(e: KdfError) -> Self {
        Self::Kdf(e.to_string())
    }
}

impl From<PakeError> for ReachError {
    fn from(e: PakeError) -> Self {
        Self::Pake(e.to_string())
    }
}

impl From<AeadError> for ReachError {
    fn from(e: AeadError) -> Self {
        Self::Aead(e.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use vallum_crypto::{CryptoSuite, Randomness};
    use vallum_crypto_sdk::Suite;

    use super::*;

    struct DeterministicRng(u64);

    impl Randomness for DeterministicRng {
        fn fill(&mut self, dst: &mut [u8]) {
            for b in dst.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 32) as u8;
            }
        }
    }

    fn test_join_payload() -> JoinerPayload {
        JoinerPayload {
            public_line: "vallum1:0006:aa:-".into(),
            candidates: vec![ReachCandidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                40002,
            ))],
            requested_capability: ReachCapability::Exit,
            device_name: "laptop".into(),
        }
    }

    fn test_offer_payload(suite_id: u16) -> OffererPayload {
        OffererPayload {
            public_line: "vallum1:0006:bb:-".into(),
            candidates: vec![ReachCandidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                51820,
            ))],
            accepted_capability: ReachCapability::MeshOnly {
                subnet: "10.7.0.0/20".into(),
            },
            tunnel_cidr: "10.7.0.1/20".into(),
            peer_ip: "10.7.0.5".into(),
            suite_id,
        }
    }

    #[test]
    fn wordlist_is_256_unique_lowercase_ascii() {
        assert_eq!(WORDLIST.len(), 256);
        let set: HashSet<&str> = WORDLIST.iter().copied().collect();
        assert_eq!(set.len(), 256);
        for w in WORDLIST {
            assert!(!w.is_empty());
            assert!(w.bytes().all(|b| b.is_ascii_lowercase()));
        }
    }

    #[test]
    fn phrase_generation_parsing_and_slots() {
        let mut rng = DeterministicRng(42);
        let phrase = generate_phrase(&mut rng);
        let text = format!("  {}  ", phrase.to_string().to_ascii_uppercase());
        let parsed = parse_phrase(&text).expect("valid phrase");
        assert_eq!(parsed, phrase);

        assert!(parse_phrase("0-amber-falcon").is_err());
        assert!(parse_phrase("100-amber-falcon").is_err());
        assert!(parse_phrase("7-notaword-falcon").is_err());
        assert!(parse_phrase("7-amber").is_err());
        assert!(parse_phrase("7-amber-falcon-extra").is_err());

        let suite = Suite::PostLatticeDual;
        let win = epoch_window(1_733_600_000);
        let s1 = derive_phrase_slot(&suite, &phrase, win).expect("slot");
        let s2 = derive_phrase_slot(&suite, &phrase, win + 1).expect("next slot");
        assert_ne!(s1.slot_id, s2.slot_id);
        assert_eq!(s1.pake_prs(), s2.pake_prs());

        let root = [0x5Au8; 32];
        let a1 = derive_auto_slot(&suite, &root, win).expect("auto slot");
        let a2 = derive_auto_slot(&suite, &root, win).expect("auto slot");
        assert_eq!(a1, a2);
        assert_ne!(a1.slot_id, s1.slot_id);
    }

    #[test]
    fn three_message_exchange_and_path_probes_succeed_and_reject_tamper() {
        let suite = Suite::PostLatticeDual;
        let mut rng_a = DeterministicRng(1001);
        let mut rng_b = DeterministicRng(2002);

        let phrase = generate_phrase(&mut rng_a);
        let win = epoch_window(1_733_600_000);
        let slot_a = derive_phrase_slot(&suite, &phrase, win).expect("slot_a");
        let slot_b = derive_phrase_slot(&suite, &phrase, win).expect("slot_b");

        let join_payload = JoinerPayload {
            public_line: "vallum1:0006:aa:-".into(),
            candidates: vec![ReachCandidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                40002,
            ))],
            requested_capability: ReachCapability::Exit,
            device_name: "laptop".into(),
        };

        // VRC3 wrong-password behavior: the joiner completes CPace locally
        // (no password-specific oracle), but the resulting key is wrong, so
        // the offerer rejects the encrypted M2 payload. Keep the rendezvous
        // slot identical while changing only the PRS, modeling an online guess
        // in the correct mailbox.
        let wrong_phrase = parse_phrase("99-acorn-zebra").unwrap_or(ReachPhrase {
            channel: if phrase.channel == 1 { 2 } else { 1 },
            word1: WORDLIST[0],
            word2: WORDLIST[1],
        });
        let mut wrong_slot = derive_phrase_slot(&suite, &wrong_phrase, win).expect("wrong");
        wrong_slot.slot_id = slot_a.slot_id;
        let (bad_offerer, bad_m1) =
            ReachOfferer::start(&suite, &mut rng_a, &slot_a).expect("bad-case start");
        let (_bad_joiner, bad_m2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &wrong_slot, &bad_m1, &join_payload)
                .expect("wrong password must not abort CPace locally");
        assert!(bad_offerer
            .accept_join(
                &suite,
                &mut rng_a,
                &bad_m2,
                |_| -> Result<OffererPayload, ReachError> {
                    unreachable!("wrong-password M2 must not decrypt")
                },
            )
            .is_err());

        let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot_a).expect("start");
        assert_eq!(&m1[..4], b"VRC3");

        // The relay-shaped 0.3.x layout used VRC2. VRC3 rejects it at the
        // public frame boundary rather than attempting compatibility parsing.
        let mut legacy_m1 = m1.clone();
        legacy_m1[..4].copy_from_slice(b"VRC2");
        assert!(
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot_b, &legacy_m1, &join_payload,)
                .is_err()
        );

        let (joiner, m2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot_b, &m1, &join_payload)
                .expect("accept_offer");
        assert_eq!(&m2[..4], b"VRC3");

        let (out_a, mut m3) = offerer
            .accept_join(&suite, &mut rng_a, &m2, |jp| {
                assert_eq!(jp.device_name, "laptop");
                Ok(OffererPayload {
                    public_line: "vallum1:0006:bb:-".into(),
                    candidates: vec![ReachCandidate::host(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                        51820,
                    ))],
                    accepted_capability: ReachCapability::MeshOnly {
                        subnet: "10.7.0.0/20".into(),
                    },
                    tunnel_cidr: "10.7.0.1/20".into(),
                    peer_ip: "10.7.0.5".into(),
                    suite_id: suite.suite_id(),
                })
            })
            .expect("accept_join");

        // Tamper 1 byte in M3 fails AEAD open in finish() (using a cloned corrupted buffer first)
        let last = m3.len() - 1;
        m3[last] ^= 0x01;
        let bad_m3 = m3.clone();
        m3[last] ^= 0x01;
        // Consume joiner on good M3 after checking error expectation separately via second exchange
        let out_b = joiner.finish(&suite, &m3).expect("finish");
        assert_eq!(out_a.confirmation(), out_b.confirmation());
        let out_a = out_a.confirm_match();
        let out_b = out_b.confirm_match();

        assert_eq!(out_a.session_key, out_b.session_key);
        assert_eq!(out_a.path_key, out_b.path_key);
        assert_eq!(out_a.role, ReachRole::Offerer);
        assert_eq!(out_b.role, ReachRole::Joiner);
        assert_eq!(out_a.peer_public_line, "vallum1:0006:aa:-");
        assert_eq!(out_b.peer_public_line, "vallum1:0006:bb:-");
        assert_eq!(out_b.assigned_ip, "10.7.0.5");

        // Verify tampered M3 is rejected on a fresh joiner
        let (offerer2, m1_2) = ReachOfferer::start(&suite, &mut rng_a, &slot_a).expect("start2");
        let (joiner2, m2_2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot_b, &m1_2, &join_payload)
                .expect("accept2");
        let _ = offerer2;
        let _ = m2_2;
        assert!(joiner2.finish(&suite, &bad_m3).is_err());

        // VRP2 challenge/response round-trip, direction separation, wrong-pair
        // rejection, wrong-transaction rejection, and one-bit tamper rejection.
        let pair = CandidatePair::new(out_b.peer_candidates[0], out_a.peer_candidates[0]);
        let transaction = [0x11u8; PATH_PROBE_TRANSACTION_LEN];
        let challenge = encode_path_probe(
            &suite,
            &out_a.path_key,
            ReachRole::Offerer,
            PathProbeKind::Challenge,
            &transaction,
            &pair,
        )
        .expect("encode challenge");
        let decoded = decode_path_probe(&suite, &out_b.path_key, ReachRole::Offerer, &challenge)
            .expect("challenge authenticates for offerer sender role");
        assert_eq!(decoded.kind, PathProbeKind::Challenge);
        assert_eq!(decoded.transaction, transaction);
        assert_eq!(
            decoded.pair_id,
            candidate_pair_id(&suite, &pair).expect("pair id")
        );
        assert!(
            decode_path_probe(&suite, &out_b.path_key, ReachRole::Joiner, &challenge,).is_none()
        );

        let mut wrong_kind = challenge;
        wrong_kind[4] = 0x7f;
        assert!(
            decode_path_probe(&suite, &out_b.path_key, ReachRole::Offerer, &wrong_kind,).is_none()
        );

        let response = encode_path_probe(
            &suite,
            &out_b.path_key,
            ReachRole::Joiner,
            PathProbeKind::Response,
            &transaction,
            &pair,
        )
        .expect("encode response");
        assert!(verify_path_probe(
            &suite,
            &out_a.path_key,
            ReachRole::Joiner,
            PathProbeKind::Response,
            &transaction,
            &pair,
            &response,
        ));

        let mut wrong_pair = pair;
        wrong_pair.joiner.address.set_port(40003);
        assert!(!verify_path_probe(
            &suite,
            &out_a.path_key,
            ReachRole::Joiner,
            PathProbeKind::Response,
            &transaction,
            &wrong_pair,
            &response,
        ));
        let wrong_transaction = [0x12u8; PATH_PROBE_TRANSACTION_LEN];
        assert!(!verify_path_probe(
            &suite,
            &out_a.path_key,
            ReachRole::Joiner,
            PathProbeKind::Response,
            &wrong_transaction,
            &pair,
            &response,
        ));
        let mut tampered = response;
        tampered[PATH_PROBE_LEN - 1] ^= 0x01;
        assert!(
            decode_path_probe(&suite, &out_a.path_key, ReachRole::Joiner, &tampered,).is_none()
        );
    }

    #[test]
    fn auto_slot_vrc3_roundtrip_and_public_wire_layout() {
        let suite = Suite::PostLatticeDual;
        let mut rng_a = DeterministicRng(3003);
        let mut rng_b = DeterministicRng(4004);
        let root = [0x77u8; 32];
        let win = epoch_window(1_733_600_000);
        let slot_a = derive_auto_slot(&suite, &root, win).expect("auto slot a");
        let slot_b = derive_auto_slot(&suite, &root, win).expect("auto slot b");

        let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot_a).expect("start");
        assert_eq!(&m1[..4], b"VRC3");
        assert_eq!(u16::from_be_bytes([m1[31], m1[32]]), 56);
        assert_eq!(
            m1.len(),
            31 + 2 + 56 + 2 + suite.sizes().kem_pk,
            "M1 public wire layout drifted"
        );

        let (joiner, m2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot_b, &m1, &test_join_payload())
                .expect("accept_offer");
        assert_eq!(&m2[..4], b"VRC3");
        assert_eq!(u16::from_be_bytes([m2[29], m2[30]]), 56);

        let (out_a, m3) = offerer
            .accept_join(&suite, &mut rng_a, &m2, |_| {
                Ok(test_offer_payload(suite.suite_id()))
            })
            .expect("accept_join");
        assert_eq!(&m3[..4], b"VRC3");
        let out_b = joiner.finish(&suite, &m3).expect("finish");
        assert_eq!(out_a.confirmation(), out_b.confirmation());
        let out_a = out_a.confirm_match();
        let out_b = out_b.confirm_match();
        assert_eq!(out_a.session_key, out_b.session_key);
    }

    #[test]
    fn window_mismatch_and_identity_cpace_shares_fail_closed() {
        let suite = Suite::PostLatticeDual;
        let mut rng_a = DeterministicRng(5005);
        let mut rng_b = DeterministicRng(6006);
        let mut phrase_rng = DeterministicRng(42);
        let phrase = generate_phrase(&mut phrase_rng);
        let win = epoch_window(1_733_600_000);
        let slot = derive_phrase_slot(&suite, &phrase, win).expect("slot");
        let next_slot = derive_phrase_slot(&suite, &phrase, win + 1).expect("next slot");

        // Same phrase in the wrong rotation window means a different CPace sid:
        // the joiner completes locally, but the offerer cannot open M2.
        let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start");
        let (_wrong_window_joiner, wrong_window_m2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &next_slot, &m1, &test_join_payload())
                .expect("wrong window must not abort CPace locally");
        assert!(offerer
            .accept_join(&suite, &mut rng_a, &wrong_window_m2, |_| {
                Ok(test_offer_payload(suite.suite_id()))
            })
            .is_err());

        // The identity share in M1 is an invalid CPace peer input and must be
        // rejected by the joiner before payload encryption can even be attempted.
        let (_offerer_i1, mut m1_identity) =
            ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start identity m1");
        for b in &mut m1_identity[33..33 + 56] {
            *b = 0;
        }
        assert!(ReachJoiner::accept_offer(
            &suite,
            &mut rng_b,
            &slot,
            &m1_identity,
            &test_join_payload(),
        )
        .is_err());

        // The identity share in M2 is rejected by the offerer with the same
        // uninformative authentication failure shape as other CPace failures.
        let (offerer2, m1_good) =
            ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start good");
        let (_joiner2, mut m2_identity) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot, &m1_good, &test_join_payload())
                .expect("accept good m1");
        for b in &mut m2_identity[31..31 + 56] {
            *b = 0;
        }
        assert!(offerer2
            .accept_join(&suite, &mut rng_a, &m2_identity, |_| {
                Ok(test_offer_payload(suite.suite_id()))
            })
            .is_err());

        // Substitution with a different *validly encoded* CPace share must
        // also fail closed. This separates transcript/key binding from mere
        // invalid-encoding rejection: the joiner can complete CPace locally,
        // but it completes it with the wrong initiator share and therefore
        // cannot authenticate to the original offerer.
        let (offerer3, m1_original) =
            ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start original");
        let (_decoy_offerer, decoy_m1) =
            ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start decoy");
        let mut substituted_m1 = m1_original.clone();
        substituted_m1[33..33 + 56].copy_from_slice(&decoy_m1[33..33 + 56]);
        let (_substituted_joiner, substituted_m2) = ReachJoiner::accept_offer(
            &suite,
            &mut rng_b,
            &slot,
            &substituted_m1,
            &test_join_payload(),
        )
        .expect("valid substituted share must not be rejected as an encoding");
        assert!(offerer3
            .accept_join(&suite, &mut rng_a, &substituted_m2, |_| {
                Ok(test_offer_payload(suite.suite_id()))
            })
            .is_err());
    }

    #[test]
    fn typed_candidates_round_trip_and_reject_ambiguous_wire_input() {
        let candidates = vec![
            ReachCandidate::host("192.0.2.10:40000".parse().expect("addr")),
            ReachCandidate::server_observed("198.51.100.20:40001".parse().expect("addr")),
            ReachCandidate::configured("203.0.113.30:40002".parse().expect("addr")),
            ReachCandidate::port_mapped("203.0.113.31:40003".parse().expect("addr")),
        ];
        let mut encoded = Vec::new();
        crate::path::write_candidates(&candidates, &mut encoded).expect("encode candidates");
        let mut off = 0usize;
        let decoded = crate::path::read_candidates(&encoded, &mut off).expect("decode candidates");
        assert_eq!(decoded, candidates);
        assert_eq!(off, encoded.len());

        // Unknown provenance tags are not forward-compatible extension space:
        // they are rejected so a peer cannot smuggle unknown candidate semantics.
        let bad = vec![1u8, 0x99, 0x04, 192, 0, 2, 1, 0x9c, 0x40];
        let mut off = 0usize;
        assert!(crate::path::read_candidates(&bad, &mut off).is_err());

        // IPv6 scope/flow state cannot be represented in the candidate wire
        // format, and v4-mapped IPv6 would make family-pairing semantics ambiguous.
        for rejected in [
            "[fe80::1%3]:40010",
            "[::ffff:192.0.2.9]:40010",
            "127.0.0.1:40010",
            "[::1]:40010",
        ] {
            assert!(crate::path::write_candidates(
                &[ReachCandidate::host(
                    rejected.parse().expect("rejected addr")
                )],
                &mut Vec::new(),
            )
            .is_err());
        }

        // The same socket may not be repeated under different provenance labels.
        let dup = "198.51.100.44:4444".parse().expect("dup addr");
        let mut encoded = Vec::new();
        assert!(crate::path::write_candidates(
            &[
                ReachCandidate::host(dup),
                ReachCandidate::server_observed(dup),
            ],
            &mut encoded,
        )
        .is_err());
    }

    #[test]
    fn candidate_pair_ordering_is_deterministic_family_filtered_and_role_oriented() {
        let offerer_host = ReachCandidate::host("192.0.2.1:40001".parse().expect("addr"));
        let offerer_observed =
            ReachCandidate::server_observed("198.51.100.1:40001".parse().expect("addr"));
        let offerer_v6 = ReachCandidate::host("[2001:db8::1]:40001".parse().expect("addr"));
        let joiner_host = ReachCandidate::host("192.0.2.2:40002".parse().expect("addr"));
        let joiner_configured =
            ReachCandidate::configured("203.0.113.2:40002".parse().expect("addr"));
        let joiner_v6 = ReachCandidate::host("[2001:db8::2]:40002".parse().expect("addr"));

        let offerer = [offerer_observed, offerer_host, offerer_v6];
        let joiner = [joiner_configured, joiner_host, joiner_v6];
        let forward = ordered_candidate_pairs(&offerer, &joiner).expect("pairs");
        let reversed_input = ordered_candidate_pairs(
            &[offerer_v6, offerer_host, offerer_observed],
            &[joiner_v6, joiner_host, joiner_configured],
        )
        .expect("pairs reversed input");
        assert_eq!(forward, reversed_input);

        assert!(forward
            .iter()
            .all(|pair| pair.offerer.address.is_ipv4() == pair.joiner.address.is_ipv4()));
        assert_eq!(
            forward.len(),
            5,
            "four IPv4 combinations plus one IPv6 pair"
        );

        let first = forward[0];
        assert_eq!(first.offerer.provenance, CandidateProvenance::Host);
        assert_eq!(first.joiner.provenance, CandidateProvenance::Host);
        for pair in forward.windows(2) {
            assert!(pair[0].priority() >= pair[1].priority());
        }

        let oriented = CandidatePair::new(offerer_host, joiner_configured);
        let incorrectly_swapped = CandidatePair::new(joiner_configured, offerer_host);
        assert_ne!(
            oriented.priority(),
            incorrectly_swapped.priority(),
            "pair priority is role-oriented; both peers must keep offerer/joiner order"
        );
    }

    #[test]
    fn candidate_pair_ordering_is_capped_at_protocol_limit() {
        let offerer: Vec<_> = (0..11u16)
            .map(|i| {
                ReachCandidate::host(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, i as u8 + 1)),
                    40_000 + i,
                ))
            })
            .collect();
        let joiner: Vec<_> = (0..11u16)
            .map(|i| {
                ReachCandidate::host(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, i as u8 + 1)),
                    41_000 + i,
                ))
            })
            .collect();
        let pairs = ordered_candidate_pairs(&offerer, &joiner).expect("pairs");
        assert_eq!(pairs.len(), crate::path::MAX_CANDIDATE_PAIRS);
    }

    #[test]
    fn authenticated_payload_fields_are_semantically_validated() {
        let suite = Suite::PostLatticeDual;
        let root = [0x77u8; 32];
        let win = epoch_window(1_733_600_000);
        let slot = derive_auto_slot(&suite, &root, win).expect("slot");

        let mut rng_a = DeterministicRng(1111);
        let mut rng_b = DeterministicRng(2222);
        let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start");

        let mut bad_join = test_join_payload();
        bad_join.public_line = "vallum1:0006:aa:\"".into();
        assert!(ReachJoiner::accept_offer(&suite, &mut rng_b, &slot, &m1, &bad_join).is_err());

        let mut bad_join = test_join_payload();
        bad_join.candidates[0].address.set_port(0);
        assert!(ReachJoiner::accept_offer(&suite, &mut rng_b, &slot, &m1, &bad_join).is_err());

        let (_joiner, m2) =
            ReachJoiner::accept_offer(&suite, &mut rng_b, &slot, &m1, &test_join_payload())
                .expect("valid join payload");
        let mut bad_offer = test_offer_payload(suite.suite_id());
        bad_offer.tunnel_cidr = "10.7.0.1/20\"[evil]".into();
        assert!(offerer
            .accept_join(&suite, &mut rng_a, &m2, |_| Ok(bad_offer))
            .is_err());

        assert!(compile_allowed_ips(
            &ReachCapability::MeshOnly {
                subnet: "10.7.0.0/20\"[evil]".into(),
            },
            false,
            "10.7.0.5",
        )
        .is_err());
        assert!(compile_allowed_ips(
            &ReachCapability::ServicePort {
                subnet: "10.7.0.0/20".into(),
                ports: vec![0],
            },
            false,
            "10.7.0.5",
        )
        .is_err());
        assert!(compile_allowed_ips(&ReachCapability::Exit, true, "10.7.0.5\"[evil]").is_err());
    }

    #[test]
    fn malformed_vrc3_public_framing_is_rejected() {
        let suite = Suite::PostLatticeDual;
        let mut rng_a = DeterministicRng(7001);
        let mut rng_b = DeterministicRng(8002);
        let mut phrase_rng = DeterministicRng(42);
        let phrase = generate_phrase(&mut phrase_rng);
        let win = epoch_window(1_733_600_000);
        let slot = derive_phrase_slot(&suite, &phrase, win).expect("slot");
        let (_offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start");

        for len in [0usize, 4, 10, 31, 33, m1.len() - 1] {
            assert!(
                ReachJoiner::accept_offer(
                    &suite,
                    &mut rng_b,
                    &slot,
                    &m1[..len],
                    &test_join_payload(),
                )
                .is_err(),
                "truncated M1 length {len} accepted"
            );
        }

        let mut bad_len = m1.clone();
        bad_len[32] = 55;
        assert!(ReachJoiner::accept_offer(
            &suite,
            &mut rng_b,
            &slot,
            &bad_len,
            &test_join_payload(),
        )
        .is_err());
    }

    #[test]
    fn phrase_channel_rejection_sampling_rejects_out_of_range_bytes() {
        struct SeqRng<'a> {
            bytes: &'a [u8],
        }
        impl Randomness for SeqRng<'_> {
            fn fill(&mut self, dst: &mut [u8]) {
                for b in dst {
                    assert!(!self.bytes.is_empty());
                    *b = self.bytes[0];
                    self.bytes = &self.bytes[1..];
                }
            }
        }

        // 255 and 198 are rejected; 197 is accepted and maps to channel 99.
        let mut rng = SeqRng {
            bytes: &[255, 198, 197, 0, 1],
        };
        let phrase = generate_phrase(&mut rng);
        assert_eq!(phrase.channel, 99);
        assert!(rng.bytes.is_empty());
    }

    #[test]
    fn mailbox_store_is_first_write_wins_and_burns_stage_three() {
        let slot_id = [0x42; 32];
        let mut store = MailboxStore::new(2);
        assert_eq!(
            store.put(slot_id, 1, b"one".to_vec()).unwrap(),
            MailboxPutOutcome::Stored
        );
        assert_eq!(
            store.put(slot_id, 1, b"one".to_vec()).unwrap(),
            MailboxPutOutcome::Retried
        );
        assert_eq!(
            store.put(slot_id, 1, b"evil".to_vec()).unwrap(),
            MailboxPutOutcome::Conflict
        );
        assert_eq!(store.get(&slot_id, 1).unwrap(), Some(b"one".to_vec()));

        store.put(slot_id, 3, b"final".to_vec()).unwrap();
        assert_eq!(store.get(&slot_id, 3).unwrap(), Some(b"final".to_vec()));
        assert!(store.is_empty(), "fetching stage 3 burns the slot");
    }

    #[test]
    fn dns_and_mailbox_and_capability_compilers() {
        let suite = Suite::PostLatticeDual;
        let line = "vallum1:0006:abcd:def0";
        let fp = public_line_fingerprint(&suite, line);
        let txt = format_dns_txt(&fp, "vpn.example.com:51820");
        let mut rec = parse_dns_txt(&txt).expect("parse txt");
        assert_eq!(rec.endpoint, "vpn.example.com:51820");
        verify_public_line(&suite, line, &rec).expect("verify");
        rec.fingerprint[0] ^= 0x01;
        assert_eq!(
            verify_public_line(&suite, line, &rec),
            Err(ReachError::FingerprintMismatch)
        );

        let put = MailboxRequest::Put {
            slot_id: [0x22; 32],
            stage: 1,
            payload: vec![1, 2, 3, 4],
        };
        assert_eq!(
            decode_mailbox_request(&encode_mailbox_request(&put).unwrap()).unwrap(),
            put
        );
        for resp in [
            MailboxResponse::Payload(vec![9, 8, 7]),
            MailboxResponse::Conflict,
        ] {
            assert_eq!(
                decode_mailbox_response(&encode_mailbox_response(&resp).unwrap()).unwrap(),
                resp
            );
        }

        assert_eq!(
            compile_allowed_ips(&ReachCapability::Exit, true, "10.7.0.5").expect("offerer compile"),
            vec!["10.7.0.5/32"]
        );
        assert_eq!(
            compile_allowed_ips(&ReachCapability::Exit, false, "10.7.0.5").expect("joiner compile"),
            vec!["0.0.0.0/0", "::/0"]
        );
        assert_eq!(
            compile_allowed_ips(
                &ReachCapability::MeshOnly {
                    subnet: "10.7.0.0/20".into(),
                },
                false,
                "10.7.0.5",
            )
            .expect("mesh compile"),
            vec!["10.7.0.0/20"]
        );
        assert_eq!(
            compile_allowed_ips(
                &ReachCapability::ServicePort {
                    subnet: "10.7.0.1/32".into(),
                    ports: vec![2222, 5432],
                },
                false,
                "10.7.0.5",
            )
            .expect("service compile"),
            vec!["10.7.0.1/32"]
        );
    }

    #[test]
    fn large_dual_hybrid_public_line_round_trip() {
        let suite = Suite::PostLatticeDual;
        let mut rng_a = DeterministicRng(7007);
        let mut rng_b = DeterministicRng(8008);
        let phrase = generate_phrase(&mut rng_a);
        let win = epoch_window(1_733_600_000);
        let slot = derive_phrase_slot(&suite, &phrase, win).expect("slot");

        // Suite 0x0006/0x0007 signed vallum1: lines are ~10.7 KB (~11 KB)
        let joiner_line = format!("vallum1:0006:{}:-", "a".repeat(11_000));
        let offerer_line = format!("vallum1:0006:{}:-", "b".repeat(11_000));

        let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot).expect("start");
        let join_payload = JoinerPayload {
            public_line: joiner_line.clone(),
            candidates: vec![ReachCandidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                45000,
            ))],
            requested_capability: ReachCapability::MeshOnly {
                subnet: "10.7.0.0/20".into(),
            },
            device_name: "laptop".into(),
        };
        let (joiner, m2) = ReachJoiner::accept_offer(&suite, &mut rng_b, &slot, &m1, &join_payload)
            .expect("accept_offer");
        assert!(m2.len() <= MAX_REACH_MSG);

        let put_m2 = MailboxRequest::Put {
            slot_id: slot.slot_id,
            stage: 2,
            payload: m2.clone(),
        };
        let enc_m2 = encode_mailbox_request(&put_m2).expect("encode put m2");
        assert!(enc_m2.len() <= MAX_MAILBOX_PACKET);
        assert_eq!(decode_mailbox_request(&enc_m2).expect("decode"), put_m2);

        let (out_a, m3) = offerer
            .accept_join(&suite, &mut rng_a, &m2, |_| {
                Ok(OffererPayload {
                    public_line: offerer_line.clone(),
                    candidates: vec![ReachCandidate::host(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                        51820,
                    ))],
                    accepted_capability: ReachCapability::MeshOnly {
                        subnet: "10.7.0.0/20".into(),
                    },
                    tunnel_cidr: "10.7.0.1/20".into(),
                    peer_ip: "10.7.0.5".into(),
                    suite_id: suite.suite_id(),
                })
            })
            .expect("accept_join");
        assert!(m3.len() <= MAX_REACH_MSG);

        let out_b = joiner.finish(&suite, &m3).expect("finish");
        assert_eq!(out_a.confirmation(), out_b.confirmation());
        let out_a = out_a.confirm_match();
        let out_b = out_b.confirm_match();
        assert_eq!(out_a.session_key, out_b.session_key);
        assert_eq!(out_a.peer_public_line, joiner_line);
        assert_eq!(out_b.peer_public_line, offerer_line);
    }

    #[test]
    fn allocate_p2p_overlay_carves_distinct_host_addresses_v4_and_v6() {
        let v4 = allocate_p2p_overlay(DEFAULT_P2P_SUBNET).expect("default v4");
        assert_eq!(v4.subnet, "10.77.0.0/24");
        assert_eq!(v4.offerer_cidr, "10.77.0.1/24");
        assert_eq!(v4.joiner_ip, "10.77.0.2");
        assert_eq!(v4.joiner_cidr, "10.77.0.2/24");

        // Host bits in the input CIDR are normalized to the network base.
        let normalized = allocate_p2p_overlay("10.77.0.99/24").expect("normalized v4");
        assert_eq!(normalized, v4);

        // /30 is the smallest IPv4 subnet with two usable hosts (.1 and .2).
        let tight_v4 = allocate_p2p_overlay("10.77.0.4/30").expect("/30 v4");
        assert_eq!(tight_v4.subnet, "10.77.0.4/30");
        assert_eq!(tight_v4.offerer_cidr, "10.77.0.5/30");
        assert_eq!(tight_v4.joiner_ip, "10.77.0.6");
        assert_eq!(tight_v4.joiner_cidr, "10.77.0.6/30");

        let v6 = allocate_p2p_overlay("fd00:77::9/64").expect("v6");
        assert_eq!(v6.subnet, "fd00:77::/64");
        assert_eq!(v6.offerer_cidr, "fd00:77::1/64");
        assert_eq!(v6.joiner_ip, "fd00:77::2");
        assert_eq!(v6.joiner_cidr, "fd00:77::2/64");
    }

    #[test]
    fn allocate_p2p_overlay_rejects_unusable_or_narrow_subnets() {
        for bad in [
            "10.77.0.0/31",
            "10.77.0.1/32",
            "10.77.0.0/0",
            "127.0.0.0/24",
            "224.0.0.0/24",
            "fd00:77::/127",
            "fd00:77::1/128",
            "fd00:77::/0",
            "not-a-cidr",
        ] {
            assert!(
                allocate_p2p_overlay(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }
}
