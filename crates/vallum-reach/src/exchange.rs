// SPDX-License-Identifier: Apache-2.0

//! 3-message ephemeral hybrid PQ-KEM + CPace Reach pairing state machine and
//! hole-punch probes.
//!
//! VRC2 replaces VRC1's directly phrase-derived bootstrap key with a pinned
//! CPace-decaf448/SHAKE-256 exchange. CPace shares and KEM public values are
//! public handshake values; payloads remain encrypted only after the CPace
//! intermediate session key and hybrid KEM secret have been combined. This
//! avoids exposing a password-verifier ciphertext that can be brute-forced
//! offline.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use vallum_crypto::kem::derive_combined_key;
use vallum_crypto::{
    frame, scrub, CryptoSuite, KemPublicKey, KemRole, KemSecretKey, PakeRole, PakeSession,
    PakeSessionKey, Randomness, KEM_ENCAPS_RANDOMNESS, PAKE_RANDOMNESS, PAKE_SHARE_SIZE,
};

use crate::capability::{read_capability, read_str_u16, write_capability, ReachCapability};
use crate::phrase::{word_at, SlotCredentials};
use crate::ReachError;

const WIRE_MAGIC: &[u8; 4] = b"VRC2";
const PUNCH_MAGIC: &[u8; 4] = b"VRP1";

const STAGE_M1: u8 = 0x01;
const STAGE_M2: u8 = 0x02;
const STAGE_M3: u8 = 0x03;

/// Maximum encoded size of any Reach handshake message.
pub const MAX_REACH_MSG: usize = 32_768;
/// Maximum endpoint candidates advertised by a peer.
pub const MAX_CANDIDATES: usize = 16;
/// Maximum `vallum1:` public-key line length.
pub const MAX_PUBLIC_LINE: usize = 16_384;

const NONCE_LEN: usize = 24;

/// Payload sent by the joining peer inside `M2` (encrypted under `ss1` + CPace key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinerPayload {
    /// Joiner's `vallum1:` public identity line.
    pub public_line: String,
    /// Joiner's local and STUN-mapped `SocketAddr` candidates.
    pub candidates: Vec<SocketAddr>,
    /// Requested ZTNA capability role.
    pub requested_capability: ReachCapability,
    /// Human-readable device label.
    pub device_name: String,
}

/// Payload sent by the offering peer inside `M3` (encrypted under full 2-KEM + CPace key schedule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffererPayload {
    /// Offerer's `vallum1:` public identity line.
    pub public_line: String,
    /// Offerer's local, explicit, and STUN-mapped `SocketAddr` candidates.
    pub candidates: Vec<SocketAddr>,
    /// Accepted/compiled ZTNA capability role.
    pub accepted_capability: ReachCapability,
    /// Tunnel overlay CIDR (e.g. `"10.7.0.1/20"`).
    pub tunnel_cidr: String,
    /// Tunnel IP assigned to the joiner (e.g. `"10.7.0.5"`).
    pub peer_ip: String,
    /// Active Vallum suite identifier.
    pub suite_id: u16,
    /// Optional relay server hint shared between peers.
    pub relay_hint: Option<SocketAddr>,
}

/// Human-verifiable 4-digit + 2-word out-of-band confirmation derived from the final transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationSpark {
    /// Zero-padded 4-digit code (`"0000"..="9999"`).
    pub digits: String,
    /// Two matching words from the Reach wordlist.
    pub words: (&'static str, &'static str),
}

impl fmt::Display for ConfirmationSpark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({} {})", self.digits, self.words.0, self.words.1)
    }
}

/// Completed Reach exchange result holding peer metadata and derived traversal keys.
#[derive(Clone, PartialEq, Eq)]
pub struct ReachOutcome {
    /// 32-byte authenticated session key for pairing confirmation or follow-on sealing.
    pub session_key: [u8; 32],
    /// 32-byte key used to authenticate `VRP1` UDP hole-punch probes.
    pub punch_key: [u8; 32],
    /// 16-byte ephemeral opaque-relay allocation token (`VRR1`).
    pub relay_token: [u8; 16],
    /// Short out-of-band confirmation string.
    pub confirmation: ConfirmationSpark,
    /// Authenticated peer `vallum1:` public line.
    pub peer_public_line: String,
    /// Authenticated peer candidate addresses.
    pub peer_candidates: Vec<SocketAddr>,
    /// Negotiated ZTNA capability.
    pub capability: ReachCapability,
    /// Tunnel overlay CIDR.
    pub tunnel_cidr: String,
    /// Tunnel IP assigned for the joining side.
    pub assigned_ip: String,
    /// Negotiated suite identifier.
    pub suite_id: u16,
    /// Optional relay server address.
    pub relay_hint: Option<SocketAddr>,
}

impl Drop for ReachOutcome {
    fn drop(&mut self) {
        scrub(&mut self.session_key);
        scrub(&mut self.punch_key);
        scrub(&mut self.relay_token);
    }
}

impl fmt::Debug for ReachOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachOutcome")
            .field("session_key", &"[REDACTED]")
            .field("punch_key", &"[REDACTED]")
            .field("confirmation", &self.confirmation)
            .field("peer_candidates", &self.peer_candidates)
            .field("capability", &self.capability)
            .field("tunnel_cidr", &self.tunnel_cidr)
            .field("assigned_ip", &self.assigned_ip)
            .field("suite_id", &self.suite_id)
            .field("relay_hint", &self.relay_hint)
            .finish()
    }
}

/// Sans-IO state machine for the offering peer (`M1` out → `M2` in → `M3` out).
pub struct ReachOfferer {
    suite_id: u16,
    slot_id: [u8; 32],
    pake: Box<dyn PakeSession>,
    epk: KemPublicKey,
    esk: KemSecretKey,
    nonce1: [u8; NONCE_LEN],
}

impl fmt::Debug for ReachOfferer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachOfferer")
            .field("suite_id", &self.suite_id)
            .field("slot_id", &self.slot_id)
            .finish_non_exhaustive()
    }
}

impl ReachOfferer {
    /// Start a new Reach offer over `slot` and return `(state, M1)`.
    ///
    /// VRC2 `M1` is a public handshake value containing the CPace initiator
    /// share and ephemeral hybrid-KEM public key. It is not encrypted under a
    /// password-derived key; authentication is established after the CPace
    /// responder share arrives in `M2`.
    pub fn start(
        suite: &dyn CryptoSuite,
        rng: &mut dyn Randomness,
        slot: &SlotCredentials,
    ) -> Result<(Self, Vec<u8>), ReachError> {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let keygen_res = suite.kem_keygen(&seed, KemRole::Ephemeral);
        scrub(&mut seed);
        let (epk, esk) = keygen_res?;

        let mut nonce1 = [0u8; NONCE_LEN];
        rng.fill(&mut nonce1);

        let ci = pake_ci(suite.suite_id());
        let mut pake_randomness = [0u8; PAKE_RANDOMNESS];
        rng.fill(&mut pake_randomness);
        let pake_res = suite.pake_start(
            PakeRole::Initiator,
            slot.pake_prs(),
            &ci,
            &slot.slot_id,
            &pake_randomness,
        );
        scrub(&mut pake_randomness);
        let pake = pake_res?;
        let ya = pake.public_share();

        let mut m1 = Vec::with_capacity(4 + 1 + 2 + NONCE_LEN + 2 + ya.len() + 2 + epk.len());
        m1.extend_from_slice(WIRE_MAGIC);
        m1.push(STAGE_M1);
        m1.extend_from_slice(&suite.suite_id().to_be_bytes());
        m1.extend_from_slice(&nonce1);
        push_slice_u16(&mut m1, &ya, "CPace share overflow")?;
        push_slice_u16(&mut m1, epk.as_bytes(), "offerer public key overflow")?;

        Ok((
            Self {
                suite_id: suite.suite_id(),
                slot_id: slot.slot_id,
                pake,
                epk,
                esk,
                nonce1,
            },
            m1,
        ))
    }

    /// Process `M2` from the joining peer, invoke `build_reply` to construct policy/reply data,
    /// and emit `(outcome, M3)`.
    pub fn accept_join<F>(
        self,
        suite: &dyn CryptoSuite,
        rng: &mut dyn Randomness,
        m2: &[u8],
        build_reply: F,
    ) -> Result<(ReachOutcome, Vec<u8>), ReachError>
    where
        F: FnOnce(&JoinerPayload) -> Result<OffererPayload, ReachError>,
    {
        if suite.suite_id() != self.suite_id {
            return Err(ReachError::SuiteMismatch);
        }
        let (nonce2, yb_bytes, ct1, jpk_bytes, sealed_join) = parse_m2(m2)?;
        let expected_pk = suite.sizes().kem_pk;
        let expected_ct = suite.sizes().kem_ct;
        if yb_bytes.len() != PAKE_SHARE_SIZE {
            return Err(ReachError::WireFormat("M2 CPace share length mismatch"));
        }
        if ct1.len() != expected_ct || jpk_bytes.len() != expected_pk {
            return Err(ReachError::WireFormat("M2 KEM field length mismatch"));
        }
        let yb: [u8; PAKE_SHARE_SIZE] = yb_bytes
            .try_into()
            .map_err(|_| ReachError::WireFormat("M2 CPace share length mismatch"))?;

        let Self {
            slot_id,
            pake,
            epk,
            esk,
            nonce1,
            ..
        } = self;
        let ya = pake.public_share();
        let mut pake_key = complete_pake(suite, &slot_id, pake, &yb, &nonce1, &nonce2)?;

        let ss1 = suite.kem_decaps(&esk, ct1)?;
        let tr1 = transcript_tr1(
            suite,
            &slot_id,
            suite.suite_id(),
            &nonce1,
            &ya,
            epk.as_bytes(),
            &nonce2,
            &yb,
            ct1,
            jpk_bytes,
        );
        let k2_res = derive_k2(suite, &tr1, &ss1, &pake_key);
        scrub(&mut pake_key);
        let mut k2 = k2_res?;

        let mut aad2 = Vec::with_capacity(32 + NONCE_LEN);
        aad2.extend_from_slice(&tr1);
        aad2.extend_from_slice(&nonce2);
        let plain_join = suite.aead_open(&k2, &nonce2, &aad2, sealed_join)?;
        let joiner_payload = decode_joiner_payload(&plain_join)?;

        let reply = build_reply(&joiner_payload)?;

        let jpk = KemPublicKey::new(jpk_bytes.to_vec());
        let mut enc_rand = [0u8; KEM_ENCAPS_RANDOMNESS];
        rng.fill(&mut enc_rand);
        let enc2_res = suite.kem_encaps(&jpk, &enc_rand);
        scrub(&mut enc_rand);
        let enc2 = enc2_res?;

        let mut nonce3 = [0u8; NONCE_LEN];
        rng.fill(&mut nonce3);

        let tr2 = transcript_tr2(suite, &tr1, enc2.ciphertext.as_bytes(), &nonce2, &nonce3);
        let root_res = derive_root(suite, &tr2, &k2, &enc2.shared_secrets);
        scrub(&mut k2);
        let mut root = root_res?;
        let final_res = (|| {
            let mut k3 = derive_stage_key(suite, &root, b"vallum:reach:m3:v2")?;

            let sealed_reply_res: Result<Vec<u8>, ReachError> = (|| {
                let plain_reply = encode_offerer_payload(&reply)?;
                let mut aad3 = Vec::with_capacity(32 + NONCE_LEN);
                aad3.extend_from_slice(&tr2);
                aad3.extend_from_slice(&nonce3);
                Ok(suite.aead_seal(&k3, &nonce3, &aad3, &plain_reply)?)
            })();
            scrub(&mut k3);
            let sealed_reply = sealed_reply_res?;

            let ct2_len = u16::try_from(enc2.ciphertext.len())
                .map_err(|_| ReachError::WireFormat("ct2 overflow"))?;
            let sealed_len = u16::try_from(sealed_reply.len())
                .map_err(|_| ReachError::WireFormat("sealed M3 overflow"))?;

            let mut m3 = Vec::with_capacity(
                4 + 1 + NONCE_LEN + 2 + enc2.ciphertext.len() + 2 + sealed_reply.len(),
            );
            m3.extend_from_slice(WIRE_MAGIC);
            m3.push(STAGE_M3);
            m3.extend_from_slice(&nonce3);
            m3.extend_from_slice(&ct2_len.to_be_bytes());
            m3.extend_from_slice(enc2.ciphertext.as_bytes());
            m3.extend_from_slice(&sealed_len.to_be_bytes());
            m3.extend_from_slice(&sealed_reply);

            let outcome = finalize_outcome(
                suite,
                &root,
                joiner_payload.public_line,
                joiner_payload.candidates,
                reply.accepted_capability,
                reply.tunnel_cidr,
                reply.peer_ip,
                reply.suite_id,
                reply.relay_hint,
            )?;
            Ok::<(ReachOutcome, Vec<u8>), ReachError>((outcome, m3))
        })();
        scrub(&mut root);
        let (outcome, m3) = final_res?;
        Ok((outcome, m3))
    }
}

/// Sans-IO state machine for the joining peer (`M1` in → `M2` out → `M3` in).
pub struct ReachJoiner {
    suite_id: u16,
    tr1: [u8; 32],
    nonce2: [u8; NONCE_LEN],
    k2: [u8; 32],
    jsk: KemSecretKey,
}

impl Drop for ReachJoiner {
    fn drop(&mut self) {
        scrub(&mut self.k2);
    }
}

impl fmt::Debug for ReachJoiner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachJoiner")
            .field("suite_id", &self.suite_id)
            .finish()
    }
}

impl ReachJoiner {
    /// Accept `M1` from the offerer under `slot` and produce `(state, M2)`.
    pub fn accept_offer(
        suite: &dyn CryptoSuite,
        rng: &mut dyn Randomness,
        slot: &SlotCredentials,
        m1: &[u8],
        payload: &JoinerPayload,
    ) -> Result<(Self, Vec<u8>), ReachError> {
        let (suite_id, nonce1, ya_bytes, offer_pk_bytes) = parse_m1(m1)?;
        if suite_id != suite.suite_id() {
            return Err(ReachError::SuiteMismatch);
        }
        if ya_bytes.len() != PAKE_SHARE_SIZE {
            return Err(ReachError::WireFormat("M1 CPace share length mismatch"));
        }
        if offer_pk_bytes.len() != suite.sizes().kem_pk {
            return Err(ReachError::WireFormat("offerer public key size mismatch"));
        }
        let ya: [u8; PAKE_SHARE_SIZE] = ya_bytes
            .try_into()
            .map_err(|_| ReachError::WireFormat("M1 CPace share length mismatch"))?;
        let offer_pk = KemPublicKey::new(offer_pk_bytes.to_vec());

        // Complete the cheap CPace verification step before hybrid-KEM keygen
        // and encapsulation. Wrong passwords deliberately do not fail here, but
        // malformed/identity shares do, so Dragonblood-style invalid inputs are
        // rejected before the expensive post-quantum work.
        let mut nonce2 = [0u8; NONCE_LEN];
        rng.fill(&mut nonce2);

        let ci = pake_ci(suite_id);
        let mut pake_randomness = [0u8; PAKE_RANDOMNESS];
        rng.fill(&mut pake_randomness);
        let pake_res = suite.pake_start(
            PakeRole::Responder,
            slot.pake_prs(),
            &ci,
            &slot.slot_id,
            &pake_randomness,
        );
        scrub(&mut pake_randomness);
        let pake = pake_res?;
        let yb = pake.public_share();
        let mut pake_key = complete_pake(suite, &slot.slot_id, pake, &ya, &nonce2, &nonce1)?;

        let mut join_seed = [0u8; 32];
        rng.fill(&mut join_seed);
        let keygen_res = suite.kem_keygen(&join_seed, KemRole::Ephemeral);
        scrub(&mut join_seed);
        let (jpk, jsk) = keygen_res?;

        let mut enc_rand = [0u8; KEM_ENCAPS_RANDOMNESS];
        rng.fill(&mut enc_rand);
        let enc1_res = suite.kem_encaps(&offer_pk, &enc_rand);
        scrub(&mut enc_rand);
        let enc1 = enc1_res?;

        let tr1 = transcript_tr1(
            suite,
            &slot.slot_id,
            suite_id,
            &nonce1,
            &ya,
            offer_pk.as_bytes(),
            &nonce2,
            &yb,
            enc1.ciphertext.as_bytes(),
            jpk.as_bytes(),
        );
        let k2_res = derive_k2(suite, &tr1, &enc1.shared_secrets, &pake_key);
        scrub(&mut pake_key);
        let k2 = k2_res?;

        let plain_join = encode_joiner_payload(payload)?;
        let mut aad2 = Vec::with_capacity(32 + NONCE_LEN);
        aad2.extend_from_slice(&tr1);
        aad2.extend_from_slice(&nonce2);
        let sealed_join = suite.aead_seal(&k2, &nonce2, &aad2, &plain_join)?;

        let ct1_len = u16::try_from(enc1.ciphertext.len())
            .map_err(|_| ReachError::WireFormat("ct1 overflow"))?;
        let jpk_len =
            u16::try_from(jpk.len()).map_err(|_| ReachError::WireFormat("jpk overflow"))?;
        let sealed_len = u16::try_from(sealed_join.len())
            .map_err(|_| ReachError::WireFormat("sealed M2 overflow"))?;

        let mut m2 = Vec::with_capacity(
            4 + 1
                + NONCE_LEN
                + 2
                + yb.len()
                + 2
                + enc1.ciphertext.len()
                + 2
                + jpk.len()
                + 2
                + sealed_join.len(),
        );
        m2.extend_from_slice(WIRE_MAGIC);
        m2.push(STAGE_M2);
        m2.extend_from_slice(&nonce2);
        m2.extend_from_slice(&(yb.len() as u16).to_be_bytes());
        m2.extend_from_slice(&yb);
        m2.extend_from_slice(&ct1_len.to_be_bytes());
        m2.extend_from_slice(enc1.ciphertext.as_bytes());
        m2.extend_from_slice(&jpk_len.to_be_bytes());
        m2.extend_from_slice(jpk.as_bytes());
        m2.extend_from_slice(&sealed_len.to_be_bytes());
        m2.extend_from_slice(&sealed_join);
        if m2.len() > MAX_REACH_MSG {
            return Err(ReachError::WireFormat("M2 exceeds max size"));
        }

        Ok((
            Self {
                suite_id,
                tr1,
                nonce2,
                k2,
                jsk,
            },
            m2,
        ))
    }

    /// Finish the exchange using `M3` from the offerer, returning [`ReachOutcome`].
    pub fn finish(self, suite: &dyn CryptoSuite, m3: &[u8]) -> Result<ReachOutcome, ReachError> {
        if suite.suite_id() != self.suite_id {
            return Err(ReachError::SuiteMismatch);
        }
        let (nonce3, ct2, sealed_reply) = parse_m3(m3)?;
        if ct2.len() != suite.sizes().kem_ct {
            return Err(ReachError::WireFormat("M3 ciphertext size mismatch"));
        }

        let ss2 = suite.kem_decaps(&self.jsk, ct2)?;
        let tr2 = transcript_tr2(suite, &self.tr1, ct2, &self.nonce2, &nonce3);
        let mut root = derive_root(suite, &tr2, &self.k2, &ss2)?;
        let mut k3 = derive_stage_key(suite, &root, b"vallum:reach:m3:v2")?;

        let mut aad3 = Vec::with_capacity(32 + NONCE_LEN);
        aad3.extend_from_slice(&tr2);
        aad3.extend_from_slice(&nonce3);
        let outcome_res = (|| {
            let plain_reply_res = suite.aead_open(&k3, &nonce3, &aad3, sealed_reply);
            scrub(&mut k3);
            let plain_reply = plain_reply_res?;

            let reply = decode_offerer_payload(&plain_reply)?;
            finalize_outcome(
                suite,
                &root,
                reply.public_line,
                reply.candidates,
                reply.accepted_capability,
                reply.tunnel_cidr,
                reply.peer_ip,
                reply.suite_id,
                reply.relay_hint,
            )
        })();
        scrub(&mut root);
        outcome_res
    }
}

/// Encode an authenticated 36-byte hole-punch probe (`VRP1 || nonce(16) || tag(16)`).
pub fn encode_punch_probe(
    suite: &dyn CryptoSuite,
    punch_key: &[u8; 32],
    nonce: &[u8; 16],
) -> [u8; 36] {
    let input = frame(&[punch_key, nonce]);
    let digest = suite.hash(b"vallum:reach:punch:v1", &input);
    let mut out = [0u8; 36];
    out[..4].copy_from_slice(PUNCH_MAGIC);
    out[4..20].copy_from_slice(nonce);
    out[20..36].copy_from_slice(&digest[..16]);
    out
}

/// Verify an incoming 36-byte hole-punch probe against `punch_key` in constant time.
pub fn verify_punch_probe(suite: &dyn CryptoSuite, punch_key: &[u8; 32], datagram: &[u8]) -> bool {
    if datagram.len() != 36 || &datagram[..4] != PUNCH_MAGIC {
        return false;
    }
    let nonce = &datagram[4..20];
    let expected = suite.hash(b"vallum:reach:punch:v1", &frame(&[punch_key, nonce]));
    let mut diff = 0u8;
    for (&a, &b) in datagram[20..36].iter().zip(expected[..16].iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn pake_ci(suite_id: u16) -> Vec<u8> {
    frame(&[
        b"vallum:reach:pake:v2",
        &suite_id.to_be_bytes(),
        b"offerer",
        b"joiner",
    ])
}

fn derive_pake_key(
    suite: &dyn CryptoSuite,
    slot_id: &[u8; 32],
    isk: &PakeSessionKey,
) -> Result<[u8; 32], ReachError> {
    let mut out = [0u8; 32];
    suite.kdf(
        slot_id,
        isk.as_bytes(),
        b"vallum:reach:pake-key:v2",
        &mut out,
    )?;
    Ok(out)
}

fn complete_pake(
    suite: &dyn CryptoSuite,
    slot_id: &[u8; 32],
    pake: Box<dyn PakeSession>,
    peer_share: &[u8; PAKE_SHARE_SIZE],
    own_ad: &[u8],
    peer_ad: &[u8],
) -> Result<[u8; 32], ReachError> {
    let isk = pake.complete(peer_share, own_ad, peer_ad)?;
    derive_pake_key(suite, slot_id, &isk)
}

#[allow(clippy::too_many_arguments)]
fn transcript_tr1(
    suite: &dyn CryptoSuite,
    slot_id: &[u8; 32],
    suite_id: u16,
    nonce1: &[u8; NONCE_LEN],
    ya: &[u8],
    offer_pk: &[u8],
    nonce2: &[u8; NONCE_LEN],
    yb: &[u8],
    ct1: &[u8],
    jpk: &[u8],
) -> [u8; 32] {
    let encoded = frame(&[
        slot_id,
        &suite_id.to_be_bytes(),
        nonce1,
        ya,
        offer_pk,
        nonce2,
        yb,
        ct1,
        jpk,
    ]);
    suite.hash(b"vallum:reach:tr1:v2", &encoded)
}

fn transcript_tr2(
    suite: &dyn CryptoSuite,
    tr1: &[u8; 32],
    ct2: &[u8],
    nonce2: &[u8; NONCE_LEN],
    nonce3: &[u8; NONCE_LEN],
) -> [u8; 32] {
    let encoded = frame(&[tr1, ct2, nonce2, nonce3]);
    suite.hash(b"vallum:reach:tr2:v2", &encoded)
}

fn derive_k2(
    suite: &dyn CryptoSuite,
    tr1: &[u8; 32],
    ss1: &[vallum_crypto::SharedSecret],
    pake_key: &[u8; 32],
) -> Result<[u8; 32], ReachError> {
    let mut kem_key = [0u8; 32];
    derive_combined_key(suite, tr1, ss1, b"vallum:reach:kem1:v2", &mut kem_key)?;
    let mut k2 = [0u8; 32];
    let res = suite.kdf(pake_key, &kem_key, b"vallum:reach:k2:v2", &mut k2);
    scrub(&mut kem_key);
    res?;
    Ok(k2)
}

fn derive_root(
    suite: &dyn CryptoSuite,
    tr2: &[u8; 32],
    k2: &[u8; 32],
    ss2: &[vallum_crypto::SharedSecret],
) -> Result<[u8; 32], ReachError> {
    let mut kem_key = [0u8; 32];
    derive_combined_key(suite, tr2, ss2, b"vallum:reach:kem2:v2", &mut kem_key)?;
    let mut root = [0u8; 32];
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(k2);
    ikm[32..].copy_from_slice(&kem_key);
    let res = suite.kdf(tr2, &ikm, b"vallum:reach:root:v2", &mut root);
    scrub(&mut kem_key);
    scrub(&mut ikm);
    res?;
    Ok(root)
}

fn derive_stage_key(
    suite: &dyn CryptoSuite,
    root: &[u8; 32],
    info: &[u8],
) -> Result<[u8; 32], ReachError> {
    let mut out = [0u8; 32];
    suite.kdf(&[], root, info, &mut out)?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn finalize_outcome(
    suite: &dyn CryptoSuite,
    root: &[u8; 32],
    peer_public_line: String,
    peer_candidates: Vec<SocketAddr>,
    capability: ReachCapability,
    tunnel_cidr: String,
    assigned_ip: String,
    suite_id: u16,
    relay_hint: Option<SocketAddr>,
) -> Result<ReachOutcome, ReachError> {
    let session_key = derive_stage_key(suite, root, b"vallum:reach:sess:v2")?;
    let punch_key = derive_stage_key(suite, root, b"vallum:reach:punchkey:v2")?;
    let mut relay_token = [0u8; 16];
    suite.kdf(&[], root, b"vallum:reach:relaytok:v2", &mut relay_token)?;
    let mut sas = [0u8; 4];
    suite.kdf(&[], root, b"vallum:reach:sas:v2", &mut sas)?;
    let code = u16::from_be_bytes([sas[0], sas[1]]) % 10_000;
    let confirmation = ConfirmationSpark {
        digits: format!("{code:04}"),
        words: (word_at(sas[2]), word_at(sas[3])),
    };
    Ok(ReachOutcome {
        session_key,
        punch_key,
        relay_token,
        confirmation,
        peer_public_line,
        peer_candidates,
        capability,
        tunnel_cidr,
        assigned_ip,
        suite_id,
        relay_hint,
    })
}

type ParsedM1<'a> = (u16, [u8; NONCE_LEN], &'a [u8], &'a [u8]);

fn parse_m1(m1: &[u8]) -> Result<ParsedM1<'_>, ReachError> {
    if m1.len() > MAX_REACH_MSG
        || m1.len() < 4 + 1 + 2 + NONCE_LEN + 2
        || &m1[..4] != WIRE_MAGIC
        || m1[4] != STAGE_M1
    {
        return Err(ReachError::WireFormat("invalid M1 header"));
    }
    let suite_id = u16::from_be_bytes([m1[5], m1[6]]);
    let mut nonce1 = [0u8; NONCE_LEN];
    nonce1.copy_from_slice(&m1[7..31]);
    let mut off = 31usize;
    let ya = read_slice_u16(m1, &mut off)?;
    let offer_pk = read_slice_u16(m1, &mut off)?;
    if off != m1.len() {
        return Err(ReachError::WireFormat("trailing bytes in M1"));
    }
    Ok((suite_id, nonce1, ya, offer_pk))
}

type ParsedM2<'a> = ([u8; NONCE_LEN], &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn parse_m2(m2: &[u8]) -> Result<ParsedM2<'_>, ReachError> {
    if m2.len() > MAX_REACH_MSG
        || m2.len() < 4 + 1 + NONCE_LEN + 2
        || &m2[..4] != WIRE_MAGIC
        || m2[4] != STAGE_M2
    {
        return Err(ReachError::WireFormat("invalid M2 header"));
    }
    let mut nonce2 = [0u8; NONCE_LEN];
    nonce2.copy_from_slice(&m2[5..29]);
    let mut off = 29usize;
    let yb = read_slice_u16(m2, &mut off)?;
    let ct1 = read_slice_u16(m2, &mut off)?;
    let jpk = read_slice_u16(m2, &mut off)?;
    let sealed = read_slice_u16(m2, &mut off)?;
    if off != m2.len() {
        return Err(ReachError::WireFormat("trailing bytes in M2"));
    }
    Ok((nonce2, yb, ct1, jpk, sealed))
}

type ParsedM3<'a> = ([u8; NONCE_LEN], &'a [u8], &'a [u8]);

fn parse_m3(m3: &[u8]) -> Result<ParsedM3<'_>, ReachError> {
    if m3.len() > MAX_REACH_MSG
        || m3.len() < 4 + 1 + NONCE_LEN + 2
        || &m3[..4] != WIRE_MAGIC
        || m3[4] != STAGE_M3
    {
        return Err(ReachError::WireFormat("invalid M3 header"));
    }
    let mut nonce3 = [0u8; NONCE_LEN];
    nonce3.copy_from_slice(&m3[5..29]);
    let mut off = 29usize;
    let ct2 = read_slice_u16(m3, &mut off)?;
    let sealed = read_slice_u16(m3, &mut off)?;
    if off != m3.len() {
        return Err(ReachError::WireFormat("trailing bytes in M3"));
    }
    Ok((nonce3, ct2, sealed))
}

fn push_slice_u16(out: &mut Vec<u8>, bytes: &[u8], err: &'static str) -> Result<(), ReachError> {
    let len = u16::try_from(bytes.len()).map_err(|_| ReachError::WireFormat(err))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_slice_u16<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8], ReachError> {
    let lb = buf
        .get(*off..*off + 2)
        .ok_or(ReachError::WireFormat("truncated slice length"))?;
    *off += 2;
    let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
    let slice = buf
        .get(*off..*off + len)
        .ok_or(ReachError::WireFormat("truncated slice body"))?;
    *off += len;
    Ok(slice)
}

fn encode_joiner_payload(p: &JoinerPayload) -> Result<Vec<u8>, ReachError> {
    let mut out = Vec::with_capacity(256);
    write_str_u16(&p.public_line, MAX_PUBLIC_LINE, &mut out)?;
    write_candidates(&p.candidates, &mut out)?;
    write_capability(&p.requested_capability, &mut out)?;
    write_str_u16(&p.device_name, 128, &mut out)?;
    Ok(out)
}

fn decode_joiner_payload(raw: &[u8]) -> Result<JoinerPayload, ReachError> {
    let mut off = 0usize;
    let public_line = read_str_u16(raw, &mut off)?;
    if public_line.len() > MAX_PUBLIC_LINE {
        return Err(ReachError::WireFormat("public_line too long"));
    }
    let candidates = read_candidates(raw, &mut off)?;
    let requested_capability = read_capability(raw, &mut off)?;
    let device_name = read_str_u16(raw, &mut off)?;
    if off != raw.len() {
        return Err(ReachError::WireFormat("trailing bytes in JoinerPayload"));
    }
    Ok(JoinerPayload {
        public_line,
        candidates,
        requested_capability,
        device_name,
    })
}

fn encode_offerer_payload(p: &OffererPayload) -> Result<Vec<u8>, ReachError> {
    let mut out = Vec::with_capacity(256);
    write_str_u16(&p.public_line, MAX_PUBLIC_LINE, &mut out)?;
    write_candidates(&p.candidates, &mut out)?;
    write_capability(&p.accepted_capability, &mut out)?;
    write_str_u16(&p.tunnel_cidr, 64, &mut out)?;
    write_str_u16(&p.peer_ip, 64, &mut out)?;
    out.extend_from_slice(&p.suite_id.to_be_bytes());
    match p.relay_hint {
        None => out.push(0x00),
        Some(addr) => {
            out.push(0x01);
            write_sockaddr(addr, &mut out);
        }
    }
    Ok(out)
}

fn decode_offerer_payload(raw: &[u8]) -> Result<OffererPayload, ReachError> {
    let mut off = 0usize;
    let public_line = read_str_u16(raw, &mut off)?;
    if public_line.len() > MAX_PUBLIC_LINE {
        return Err(ReachError::WireFormat("public_line too long"));
    }
    let candidates = read_candidates(raw, &mut off)?;
    let accepted_capability = read_capability(raw, &mut off)?;
    let tunnel_cidr = read_str_u16(raw, &mut off)?;
    let peer_ip = read_str_u16(raw, &mut off)?;
    let sb = raw
        .get(off..off + 2)
        .ok_or(ReachError::WireFormat("truncated suite_id"))?;
    off += 2;
    let suite_id = u16::from_be_bytes([sb[0], sb[1]]);
    let has_relay = *raw
        .get(off)
        .ok_or(ReachError::WireFormat("truncated relay flag"))?;
    off += 1;
    let relay_hint = match has_relay {
        0x00 => None,
        0x01 => Some(read_sockaddr(raw, &mut off)?),
        _ => return Err(ReachError::WireFormat("invalid relay flag")),
    };
    if off != raw.len() {
        return Err(ReachError::WireFormat("trailing bytes in OffererPayload"));
    }
    Ok(OffererPayload {
        public_line,
        candidates,
        accepted_capability,
        tunnel_cidr,
        peer_ip,
        suite_id,
        relay_hint,
    })
}

fn write_str_u16(s: &str, max_len: usize, out: &mut Vec<u8>) -> Result<(), ReachError> {
    let b = s.as_bytes();
    if b.len() > max_len {
        return Err(ReachError::WireFormat("string exceeds maximum length"));
    }
    let len = u16::try_from(b.len()).map_err(|_| ReachError::WireFormat("string length u16"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn write_candidates(cands: &[SocketAddr], out: &mut Vec<u8>) -> Result<(), ReachError> {
    if cands.len() > MAX_CANDIDATES {
        return Err(ReachError::WireFormat("too many candidates"));
    }
    out.push(cands.len() as u8);
    for &addr in cands {
        write_sockaddr(addr, out);
    }
    Ok(())
}

fn read_candidates(raw: &[u8], off: &mut usize) -> Result<Vec<SocketAddr>, ReachError> {
    let count = *raw
        .get(*off)
        .ok_or(ReachError::WireFormat("truncated candidate count"))? as usize;
    *off += 1;
    if count > MAX_CANDIDATES {
        return Err(ReachError::WireFormat("too many candidates"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_sockaddr(raw, off)?);
    }
    Ok(out)
}

fn write_sockaddr(addr: SocketAddr, out: &mut Vec<u8>) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x04);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.push(0x06);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
}

fn read_sockaddr(raw: &[u8], off: &mut usize) -> Result<SocketAddr, ReachError> {
    let fam = *raw
        .get(*off)
        .ok_or(ReachError::WireFormat("truncated addr family"))?;
    *off += 1;
    match fam {
        0x04 => {
            let b = raw
                .get(*off..*off + 6)
                .ok_or(ReachError::WireFormat("truncated IPv4 candidate"))?;
            *off += 6;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x06 => {
            let b = raw
                .get(*off..*off + 18)
                .ok_or(ReachError::WireFormat("truncated IPv6 candidate"))?;
            *off += 18;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => Err(ReachError::WireFormat("unknown addr family")),
    }
}
