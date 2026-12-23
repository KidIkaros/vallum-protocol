// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! `VRP2` authenticated direct-path challenge/response probe codecs.
//!
//! These probes are wire primitives for the ICE-lite path manager described by
//! ADR-0063. A probe is bound to the exact role-oriented candidate pair through
//! a pair identifier, to the probe direction through the sender's exchange
//! role, and to an unpredictable single-use transaction identifier. The codec
//! authenticates those values, but it does **not** by itself provide replay
//! protection, retransmission, anti-amplification budgeting, consent freshness,
//! or outer-tuple validation. The path manager must consume transactions at
//! most once, expire them, and accept responses only on the exact UDP tuple
//! that carried the outstanding challenge.

use vallum_crypto::{frame, CryptoSuite};

use crate::path::{
    validate_candidate_address, write_candidate_identity, write_sockaddr, CandidatePair, ReachRole,
};
use crate::ReachError;

const PROBE_MAGIC: &[u8; 4] = b"VRP2";
const TAG_LEN: usize = 32;
const PAIR_ID_LEN: usize = 16;

/// Length in bytes of a `VRP2` probe datagram.
pub const PATH_PROBE_LEN: usize = 4 + 1 + PATH_PROBE_TRANSACTION_LEN + PAIR_ID_LEN + TAG_LEN;
/// Length in bytes of an unpredictable path-probe transaction identifier.
pub const PATH_PROBE_TRANSACTION_LEN: usize = 16;

const TRANSACTION_OFF: usize = 5;
const PAIR_ID_OFF: usize = TRANSACTION_OFF + PATH_PROBE_TRANSACTION_LEN;
const TAG_OFF: usize = PAIR_ID_OFF + PAIR_ID_LEN;

/// Probe message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbeKind {
    /// Request proof that the peer can receive and answer on this candidate pair.
    Challenge,
    /// Request controlled-side selection of an already valid candidate pair.
    Nomination,
    /// Answer to a previously issued challenge or nomination transaction.
    Response,
}

impl PathProbeKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Challenge => 0x01,
            Self::Nomination => 0x03,
            Self::Response => 0x02,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0x01 => Some(Self::Challenge),
            0x03 => Some(Self::Nomination),
            0x02 => Some(Self::Response),
            _ => None,
        }
    }
}

/// A decoded and authenticated `VRP2` probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProbe {
    /// Challenge or response kind.
    pub kind: PathProbeKind,
    /// Unpredictable transaction identifier chosen by the challenger.
    pub transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
    /// Role-oriented candidate-pair identifier.
    pub pair_id: [u8; PAIR_ID_LEN],
}

/// Compute the public identifier for one exact role-oriented candidate pair.
///
/// The identifier commits to both socket addresses and their provenance labels
/// without publishing those candidate details in every probe. Both peers can
/// compute the same value because the pair is oriented by exchange role rather
/// than by local/remote perspective.
pub fn candidate_pair_id(
    suite: &dyn CryptoSuite,
    pair: &CandidatePair,
) -> Result<[u8; PAIR_ID_LEN], ReachError> {
    validate_pair(pair)?;
    let mut offerer = Vec::with_capacity(20);
    let mut joiner = Vec::with_capacity(20);
    write_candidate_identity(&pair.offerer, &mut offerer);
    write_candidate_identity(&pair.joiner, &mut joiner);
    let digest = suite.hash(b"vallum:reach:pathpair:v2", &frame(&[&offerer, &joiner]));
    let mut out = [0u8; PAIR_ID_LEN];
    out.copy_from_slice(&digest[..PAIR_ID_LEN]);
    Ok(out)
}

/// Compute a domain-separated identifier for one exact post-selection path.
///
/// This is intentionally different from [`candidate_pair_id`]: migration or
/// freshness tuples need not correspond to any advertised candidate. The tuple
/// is challenger-local (`local`, `remote`), not exchange-role oriented. Peers
/// cannot generally share one exact-path identifier after NAT rebinding because
/// each may observe a different public mapping; exact-path responses therefore
/// echo the identifier opaquely. `epoch` binds the identifier to the caller's
/// validation/session epoch.
pub fn exact_path_id(
    suite: &dyn CryptoSuite,
    epoch: u64,
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Result<[u8; PAIR_ID_LEN], ReachError> {
    validate_candidate_address(local)?;
    validate_candidate_address(remote)?;
    if local.is_ipv4() != remote.is_ipv4() {
        return Err(ReachError::WireFormat("exact-path families differ"));
    }
    let mut a = Vec::with_capacity(20);
    let mut b = Vec::with_capacity(20);
    write_sockaddr(local, &mut a);
    write_sockaddr(remote, &mut b);
    let digest = suite.hash(
        b"vallum:reach:exactpath:v1",
        &frame(&[&epoch.to_be_bytes(), &a, &b]),
    );
    let mut out = [0u8; PAIR_ID_LEN];
    out.copy_from_slice(&digest[..PAIR_ID_LEN]);
    Ok(out)
}

/// Encode a `VRP2` probe with an already computed domain-separated path identifier.
///
/// Initial candidate validation should normally use [`encode_path_probe`],
/// which derives the candidate-pair identifier. This lower-level constructor is
/// for post-selection exact-path freshness/migration probes whose identifier
/// was derived with [`exact_path_id`]. Callers must never mix those identifier
/// domains.
pub fn encode_path_probe_with_id(
    suite: &dyn CryptoSuite,
    path_key: &[u8; 32],
    sender_role: ReachRole,
    kind: PathProbeKind,
    transaction: &[u8; PATH_PROBE_TRANSACTION_LEN],
    pair_id: &[u8; PAIR_ID_LEN],
) -> Result<[u8; PATH_PROBE_LEN], ReachError> {
    let tag = probe_tag(suite, path_key, sender_role, kind, transaction, pair_id)?;
    let mut out = [0u8; PATH_PROBE_LEN];
    out[..4].copy_from_slice(PROBE_MAGIC);
    out[4] = kind.tag();
    out[TRANSACTION_OFF..PAIR_ID_OFF].copy_from_slice(transaction);
    out[PAIR_ID_OFF..TAG_OFF].copy_from_slice(pair_id);
    out[TAG_OFF..PATH_PROBE_LEN].copy_from_slice(&tag);
    Ok(out)
}

/// Encode a `VRP2` probe authenticated under the Reach path key.
///
/// `sender_role` is the exchange role of the peer emitting this datagram. The
/// transaction must be unpredictable, single-use, and chosen by the challenger;
/// response transactions echo the challenge transaction.
pub fn encode_path_probe(
    suite: &dyn CryptoSuite,
    path_key: &[u8; 32],
    sender_role: ReachRole,
    kind: PathProbeKind,
    transaction: &[u8; PATH_PROBE_TRANSACTION_LEN],
    pair: &CandidatePair,
) -> Result<[u8; PATH_PROBE_LEN], ReachError> {
    let pair_id = candidate_pair_id(suite, pair)?;
    encode_path_probe_with_id(suite, path_key, sender_role, kind, transaction, &pair_id)
}

/// Decode and authenticate a `VRP2` probe.
///
/// `sender_role` must be the exchange role of the peer that sent the datagram.
/// Authentication, malformed framing, unknown kinds, and tag mismatches all
/// return `None`; callers must not distinguish them on the wire. A successful
/// return does not mean the probe is fresh or belongs to an outstanding pair:
/// the path manager must still enforce transaction uniqueness/expiry, expected
/// kind, expected pair identifier, and exact outer UDP tuple.
pub fn decode_path_probe(
    suite: &dyn CryptoSuite,
    path_key: &[u8; 32],
    sender_role: ReachRole,
    datagram: &[u8],
) -> Option<PathProbe> {
    if datagram.len() != PATH_PROBE_LEN || &datagram[..4] != PROBE_MAGIC {
        return None;
    }
    let kind = PathProbeKind::from_tag(datagram[4])?;
    let mut transaction = [0u8; PATH_PROBE_TRANSACTION_LEN];
    transaction.copy_from_slice(&datagram[TRANSACTION_OFF..PAIR_ID_OFF]);
    let mut pair_id = [0u8; PAIR_ID_LEN];
    pair_id.copy_from_slice(&datagram[PAIR_ID_OFF..TAG_OFF]);
    let Ok(expected) = probe_tag(suite, path_key, sender_role, kind, &transaction, &pair_id) else {
        return None;
    };
    if !ct_eq32(&expected, &datagram[TAG_OFF..PATH_PROBE_LEN]) {
        return None;
    }
    Some(PathProbe {
        kind,
        transaction,
        pair_id,
    })
}

/// Verify a probe against one expected kind, transaction, and candidate pair.
///
/// This is the response-validation helper for an outstanding transaction. It
/// returns false if the datagram authenticates for a different pair identifier,
/// even though such a datagram may still be a valid probe for some other pair.
pub fn verify_path_probe(
    suite: &dyn CryptoSuite,
    path_key: &[u8; 32],
    sender_role: ReachRole,
    expected_kind: PathProbeKind,
    expected_transaction: &[u8; PATH_PROBE_TRANSACTION_LEN],
    expected_pair: &CandidatePair,
    datagram: &[u8],
) -> bool {
    let Ok(expected_pair_id) = candidate_pair_id(suite, expected_pair) else {
        return false;
    };
    let Some(probe) = decode_path_probe(suite, path_key, sender_role, datagram) else {
        return false;
    };
    probe.kind == expected_kind
        && probe.transaction == *expected_transaction
        && probe.pair_id == expected_pair_id
}

fn probe_tag(
    suite: &dyn CryptoSuite,
    path_key: &[u8; 32],
    sender_role: ReachRole,
    kind: PathProbeKind,
    transaction: &[u8; PATH_PROBE_TRANSACTION_LEN],
    pair_id: &[u8; PAIR_ID_LEN],
) -> Result<[u8; TAG_LEN], ReachError> {
    // HKDF/HMAC-shaped extraction is the authentication primitive here. A
    // plain secret-prefix hash would depend on implementation-specific hash
    // properties rather than the suite's explicit KDF contract.
    let mut out = [0u8; TAG_LEN];
    suite.kdf(
        pair_id,
        path_key,
        &frame(&[
            b"vallum:reach:pathprobe:v2",
            &[kind.tag()],
            transaction,
            &[sender_role.tag()],
        ]),
        &mut out,
    )?;
    Ok(out)
}

fn validate_pair(pair: &CandidatePair) -> Result<(), ReachError> {
    validate_candidate_address(pair.offerer.address)?;
    validate_candidate_address(pair.joiner.address)?;
    if pair.offerer.address.is_ipv4() != pair.joiner.address.is_ipv4() {
        return Err(ReachError::WireFormat(
            "candidate pair address families differ",
        ));
    }
    Ok(())
}

fn ct_eq32(expected: &[u8; TAG_LEN], got: &[u8]) -> bool {
    if got.len() != TAG_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in expected.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use vallum_crypto_sdk::Suite;

    use super::*;

    #[test]
    fn exact_path_identifier_probe_round_trips_in_separate_domain() {
        let suite = Suite::PostLatticeDual;
        let key = [9u8; 32];
        let local = "192.0.2.1:4000".parse().expect("local");
        let remote = "192.0.2.2:4000".parse().expect("remote");
        let id = exact_path_id(&suite, 0, local, remote).expect("id");
        let tx = [7u8; PATH_PROBE_TRANSACTION_LEN];
        let bytes = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Joiner,
            PathProbeKind::Challenge,
            &tx,
            &id,
        )
        .expect("encode");
        let decoded = decode_path_probe(&suite, &key, ReachRole::Joiner, &bytes).expect("decode");
        assert_eq!(decoded.transaction, tx);
        assert_eq!(decoded.pair_id, id);
    }
}
