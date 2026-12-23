// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! 3-message ephemeral hybrid PQ-KEM + CPace Reach pairing state machine.
//!
//! VRC2 replaced VRC1's directly phrase-derived bootstrap key with a pinned
//! CPace-decaf448/SHAKE-256 exchange. VRC3 preserves that CPace + hybrid-KEM
//! authentication structure while removing the experimental relay token/hint
//! surface from the encrypted payload schema. CPace shares and KEM public
//! values are public handshake values; payloads remain encrypted only after
//! the CPace intermediate session key and hybrid KEM secret have been combined.
//! This avoids exposing a password-verifier ciphertext that can be brute-forced
//! offline.

use core::fmt;

use vallum_crypto::kem::derive_combined_key;
use vallum_crypto::{
    frame, scrub, CryptoSuite, KemPublicKey, KemRole, KemSecretKey, PakeRole, PakeSession,
    PakeSessionKey, Randomness, KEM_ENCAPS_RANDOMNESS, PAKE_RANDOMNESS, PAKE_SHARE_SIZE,
};

use crate::capability::{
    read_capability, read_str_u16, validate_cidr_text, validate_ip_text, write_capability,
    ReachCapability,
};
use crate::path::{read_candidates, write_candidates, ReachCandidate, ReachRole};
use crate::phrase::{word_at, SlotCredentials};
use crate::ReachError;

const WIRE_MAGIC: &[u8; 4] = b"VRC3";

const STAGE_M1: u8 = 0x01;
const STAGE_M2: u8 = 0x02;
const STAGE_M3: u8 = 0x03;

/// Maximum encoded size of any Reach handshake message.
pub const MAX_REACH_MSG: usize = 32_768;
/// Maximum `vallum1:` public-key line length.
pub const MAX_PUBLIC_LINE: usize = 16_384;

const NONCE_LEN: usize = 24;

/// Payload sent by the joining peer inside `M2` (encrypted under `ss1` + CPace key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinerPayload {
    /// Joiner's `vallum1:` public identity line.
    pub public_line: String,
    /// Joiner's typed direct-path candidates.
    pub candidates: Vec<ReachCandidate>,
    /// Requested overlay reachability scope. This describes Vallum connectivity
    /// only; host routing, DNS, firewall, or service installation decisions are
    /// application behavior outside the protocol exchange.
    pub requested_capability: ReachCapability,
    /// Human-readable device label.
    pub device_name: String,
}

/// Payload sent by the offering peer inside `M3` (encrypted under full 2-KEM + CPace key schedule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffererPayload {
    /// Offerer's `vallum1:` public identity line.
    pub public_line: String,
    /// Offerer's typed direct-path candidates.
    pub candidates: Vec<ReachCandidate>,
    /// Accepted overlay reachability scope. This does not by itself install
    /// host routes, DNS, firewall rules, or VPN service configuration.
    pub accepted_capability: ReachCapability,
    /// Vallum overlay interface CIDR (e.g. `"10.7.0.1/20"`).
    pub tunnel_cidr: String,
    /// Vallum overlay IP assigned to the joiner (e.g. `"10.7.0.5"`).
    pub peer_ip: String,
    /// Active Vallum suite identifier.
    pub suite_id: u16,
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
    /// 32-byte key used to authenticate `VRP2` direct-path probes.
    pub path_key: [u8; 32],
    /// 32-byte pairwise presence key — ADR-0075 key continuity for `VRL1`
    /// LAN beacons, derived from the pairing transcript at completion.
    /// Full 256 bits, never truncated; continuity across sessions is the
    /// point, so session rekeys never touch it — re-pairing rotates.
    pub presence_key: [u8; 32],
    /// Short out-of-band confirmation string.
    pub confirmation: ConfirmationSpark,
    /// Role this peer occupied in the Reach exchange.
    pub role: ReachRole,
    /// Authenticated peer `vallum1:` public line.
    pub peer_public_line: String,
    /// Authenticated typed peer candidates.
    pub peer_candidates: Vec<ReachCandidate>,
    /// Negotiated overlay reachability scope.
    pub capability: ReachCapability,
    /// Tunnel overlay CIDR.
    pub tunnel_cidr: String,
    /// Tunnel IP assigned for the joining side.
    pub assigned_ip: String,
    /// Negotiated suite identifier.
    pub suite_id: u16,
}

impl Drop for ReachOutcome {
    fn drop(&mut self) {
        scrub(&mut self.session_key);
        scrub(&mut self.path_key);
        scrub(&mut self.presence_key);
    }
}

impl fmt::Debug for ReachOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachOutcome")
            .field("session_key", &"[REDACTED]")
            .field("path_key", &"[REDACTED]")
            .field("presence_key", &"[REDACTED]")
            .field("confirmation", &self.confirmation)
            .field("role", &self.role)
            .field("peer_candidates", &self.peer_candidates)
            .field("capability", &self.capability)
            .field("tunnel_cidr", &self.tunnel_cidr)
            .field("assigned_ip", &self.assigned_ip)
            .field("suite_id", &self.suite_id)
            .finish()
    }
}

/// A completed Reach exchange whose secrets are still gated behind human confirmation.
///
/// The type deliberately exposes only the confirmation spark. Session keys,
/// path keys, peer metadata, and enrollment material become
/// available only when the caller explicitly consumes the wrapper through
/// [`UnconfirmedReachOutcome::confirm_match`]. For phrase pairing that call
/// must mean a human compared the spark out-of-band. Auto-Reach may make the
/// same call immediately because its PRS is already a high-entropy vault-root
/// secret rather than a human password.
///
/// This cannot prove what a human did; it makes bypassing the confirmation
/// step impossible to do accidentally through the normal API.
pub struct UnconfirmedReachOutcome {
    outcome: ReachOutcome,
}

impl UnconfirmedReachOutcome {
    fn new(outcome: ReachOutcome) -> Self {
        Self { outcome }
    }

    /// Human-verifiable confirmation spark for out-of-band comparison.
    pub fn confirmation(&self) -> &ConfirmationSpark {
        &self.outcome.confirmation
    }

    /// Confirm that the local and remote sparks matched and release the outcome.
    ///
    /// Phrase-mode callers must invoke this only after affirmative human
    /// verification. Auto-Reach callers may invoke it immediately because the
    /// high-entropy vault root already supplies mutual authentication.
    pub fn confirm_match(self) -> ReachOutcome {
        self.outcome
    }

    /// Reject the pairing without releasing any key material or peer metadata.
    pub fn reject(self) {}
}

impl fmt::Debug for UnconfirmedReachOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnconfirmedReachOutcome")
            .field("confirmation", &self.outcome.confirmation)
            .finish_non_exhaustive()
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
    /// VRC3 `M1` is a public handshake value containing the CPace initiator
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
    ///
    /// `build_reply` must be side-effect-free with respect to enrollment: persistent
    /// config writes, UAPI peer insertion, firewall changes, and service activation
    /// must happen only after the caller confirms and consumes the returned outcome.
    pub fn accept_join<F>(
        self,
        suite: &dyn CryptoSuite,
        rng: &mut dyn Randomness,
        m2: &[u8],
        build_reply: F,
    ) -> Result<(UnconfirmedReachOutcome, Vec<u8>), ReachError>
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
            let mut k3 = derive_stage_key(suite, &root, b"vallum:reach:m3:v3")?;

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
                ReachRole::Offerer,
                reply.accepted_capability,
                reply.tunnel_cidr,
                reply.peer_ip,
                reply.suite_id,
            )?;
            Ok::<(UnconfirmedReachOutcome, Vec<u8>), ReachError>((
                UnconfirmedReachOutcome::new(outcome),
                m3,
            ))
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

    /// Finish the exchange using `M3` from the offerer, returning a confirmation-gated outcome.
    pub fn finish(
        self,
        suite: &dyn CryptoSuite,
        m3: &[u8],
    ) -> Result<UnconfirmedReachOutcome, ReachError> {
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
        let mut k3 = derive_stage_key(suite, &root, b"vallum:reach:m3:v3")?;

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
                ReachRole::Joiner,
                reply.accepted_capability,
                reply.tunnel_cidr,
                reply.peer_ip,
                reply.suite_id,
            )
            .map(UnconfirmedReachOutcome::new)
        })();
        scrub(&mut root);
        outcome_res
    }
}

fn pake_ci(suite_id: u16) -> Vec<u8> {
    frame(&[
        b"vallum:reach:pake:v3",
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
        b"vallum:reach:pake-key:v3",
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
    suite.hash(b"vallum:reach:tr1:v3", &encoded)
}

fn transcript_tr2(
    suite: &dyn CryptoSuite,
    tr1: &[u8; 32],
    ct2: &[u8],
    nonce2: &[u8; NONCE_LEN],
    nonce3: &[u8; NONCE_LEN],
) -> [u8; 32] {
    let encoded = frame(&[tr1, ct2, nonce2, nonce3]);
    suite.hash(b"vallum:reach:tr2:v3", &encoded)
}

fn derive_k2(
    suite: &dyn CryptoSuite,
    tr1: &[u8; 32],
    ss1: &[vallum_crypto::SharedSecret],
    pake_key: &[u8; 32],
) -> Result<[u8; 32], ReachError> {
    let mut kem_key = [0u8; 32];
    derive_combined_key(suite, tr1, ss1, b"vallum:reach:kem1:v3", &mut kem_key)?;
    let mut k2 = [0u8; 32];
    let res = suite.kdf(pake_key, &kem_key, b"vallum:reach:k2:v3", &mut k2);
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
    derive_combined_key(suite, tr2, ss2, b"vallum:reach:kem2:v3", &mut kem_key)?;
    let mut root = [0u8; 32];
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(k2);
    ikm[32..].copy_from_slice(&kem_key);
    let res = suite.kdf(tr2, &ikm, b"vallum:reach:root:v3", &mut root);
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
    peer_candidates: Vec<ReachCandidate>,
    role: ReachRole,
    capability: ReachCapability,
    tunnel_cidr: String,
    assigned_ip: String,
    suite_id: u16,
) -> Result<ReachOutcome, ReachError> {
    let session_key = derive_stage_key(suite, root, b"vallum:reach:sess:v3")?;
    let path_key = derive_stage_key(suite, root, b"vallum:reach:pathkey:v3")?;
    let presence_key = derive_stage_key(suite, root, b"vallum:reach:presence:v1")?;
    let mut sas = [0u8; 4];
    suite.kdf(&[], root, b"vallum:reach:sas:v3", &mut sas)?;
    let code = u16::from_be_bytes([sas[0], sas[1]]) % 10_000;
    let confirmation = ConfirmationSpark {
        digits: format!("{code:04}"),
        words: (word_at(sas[2]), word_at(sas[3])),
    };
    Ok(ReachOutcome {
        session_key,
        path_key,
        presence_key,
        confirmation,
        role,
        peer_public_line,
        peer_candidates,
        capability,
        tunnel_cidr,
        assigned_ip,
        suite_id,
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
    validate_public_line(&p.public_line)?;
    validate_device_name(&p.device_name)?;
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
    validate_public_line(&public_line)?;
    let candidates = read_candidates(raw, &mut off)?;
    let requested_capability = read_capability(raw, &mut off)?;
    let device_name = read_str_u16(raw, &mut off)?;
    validate_device_name(&device_name)?;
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
    validate_public_line(&p.public_line)?;
    validate_cidr_text(&p.tunnel_cidr)?;
    validate_ip_text(&p.peer_ip)?;
    if p.suite_id == 0 {
        return Err(ReachError::WireFormat("suite id zero is invalid"));
    }
    let mut out = Vec::with_capacity(256);
    write_str_u16(&p.public_line, MAX_PUBLIC_LINE, &mut out)?;
    write_candidates(&p.candidates, &mut out)?;
    write_capability(&p.accepted_capability, &mut out)?;
    write_str_u16(&p.tunnel_cidr, 64, &mut out)?;
    write_str_u16(&p.peer_ip, 64, &mut out)?;
    out.extend_from_slice(&p.suite_id.to_be_bytes());
    Ok(out)
}

fn decode_offerer_payload(raw: &[u8]) -> Result<OffererPayload, ReachError> {
    let mut off = 0usize;
    let public_line = read_str_u16(raw, &mut off)?;
    validate_public_line(&public_line)?;
    let candidates = read_candidates(raw, &mut off)?;
    let accepted_capability = read_capability(raw, &mut off)?;
    let tunnel_cidr = read_str_u16(raw, &mut off)?;
    let peer_ip = read_str_u16(raw, &mut off)?;
    validate_cidr_text(&tunnel_cidr)?;
    validate_ip_text(&peer_ip)?;
    let sb = raw
        .get(off..off + 2)
        .ok_or(ReachError::WireFormat("truncated suite_id"))?;
    off += 2;
    let suite_id = u16::from_be_bytes([sb[0], sb[1]]);
    if suite_id == 0 {
        return Err(ReachError::WireFormat("suite id zero is invalid"));
    }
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
    })
}

fn validate_public_line(line: &str) -> Result<(), ReachError> {
    if line.len() > MAX_PUBLIC_LINE {
        return Err(ReachError::WireFormat("public_line too long"));
    }
    // `vallum1` lines are canonical hex/colon text. Enforcing the structural
    // shape here keeps quotes, whitespace, and TOML/control characters out of
    // downstream host configuration even when the authenticated peer is hostile.
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 4 || fields[0] != "vallum1" {
        return Err(ReachError::WireFormat("invalid vallum1 public line shape"));
    }
    let suite = fields[1];
    if suite.is_empty() || suite.len() > 4 || !suite.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReachError::WireFormat("invalid public line suite field"));
    }
    let even_hex = |text: &str| {
        !text.is_empty()
            && text.len().is_multiple_of(2)
            && text.bytes().all(|b| b.is_ascii_hexdigit())
    };
    if !even_hex(fields[2]) {
        return Err(ReachError::WireFormat("invalid public line KEM hex"));
    }
    if fields[3] != "-" && !even_hex(fields[3]) {
        return Err(ReachError::WireFormat("invalid public line signing hex"));
    }
    Ok(())
}

fn validate_device_name(name: &str) -> Result<(), ReachError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ReachError::WireFormat("invalid device name length"));
    }
    if name.chars().any(char::is_control) {
        return Err(ReachError::WireFormat(
            "device name contains control characters",
        ));
    }
    Ok(())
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
