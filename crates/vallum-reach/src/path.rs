// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Direct-path candidate provenance and deterministic candidate-pair ordering.
//!
//! Reach candidates describe endpoints where the peer itself may be reached.
//! They are never relay allocations or application forwarding nodes. The
//! ordering here is only an initial probing order: it does not prove that a
//! path is valid, and it is not a substitute for authenticated path checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::ReachError;

/// Maximum endpoint candidates advertised by a peer.
pub const MAX_CANDIDATES: usize = 16;

/// Maximum candidate pairs retained in one ordered direct-path checklist.
pub const MAX_CANDIDATE_PAIRS: usize = 100;

/// Which role a peer occupied in the Reach pairing exchange.
///
/// Roles remain useful after pairing because candidate pairs are ordered and
/// authenticated in role orientation (`offerer`, `joiner`). They do not imply
/// that one peer is a server in the application sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReachRole {
    /// The peer that emitted Reach `M1` and final `M3`.
    Offerer,
    /// The peer that answered with Reach `M2`.
    Joiner,
}

impl ReachRole {
    /// The opposite exchange role.
    pub const fn peer(self) -> Self {
        match self {
            Self::Offerer => Self::Joiner,
            Self::Joiner => Self::Offerer,
        }
    }

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Offerer => 0x01,
            Self::Joiner => 0x02,
        }
    }
}

/// How a candidate endpoint was discovered or supplied.
///
/// Provenance is self-asserted by the authenticated peer. It is useful for
/// ordering and diagnostics, but it is not evidence that the candidate is
/// reachable or safe to use. Reachability must still be established by an
/// authenticated probe on the candidate pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CandidateProvenance {
    /// An address assigned to one of the peer's local interfaces.
    Host,
    /// An address/port observed by a rendezvous, STUN-like, or equivalent server.
    ServerObserved,
    /// A static endpoint supplied by local operator configuration or an administrative control plane.
    Configured,
    /// An explicit NAT mapping obtained through NAT-PMP, PCP, UPnP, or equivalent host policy.
    PortMapped,
}

impl CandidateProvenance {
    /// ICE-shaped type preference used for deterministic candidate priority.
    ///
    /// This is probe ordering only, not a reachability claim.
    pub const fn type_preference(self) -> u32 {
        match self {
            Self::Host => 126,
            Self::Configured => 120,
            Self::PortMapped => 110,
            Self::ServerObserved => 100,
        }
    }

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Host => 0x01,
            Self::ServerObserved => 0x02,
            Self::Configured => 0x03,
            Self::PortMapped => 0x04,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Result<Self, ReachError> {
        match tag {
            0x01 => Ok(Self::Host),
            0x02 => Ok(Self::ServerObserved),
            0x03 => Ok(Self::Configured),
            0x04 => Ok(Self::PortMapped),
            _ => Err(ReachError::WireFormat("unknown candidate provenance tag")),
        }
    }
}

/// A typed direct-path candidate endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReachCandidate {
    /// UDP socket address where the peer believes it may be reached.
    pub address: SocketAddr,
    /// How the peer discovered or obtained the endpoint.
    pub provenance: CandidateProvenance,
    /// Host-assigned local preference. Higher values are preferred among
    /// candidates of the same provenance. This affects probe ordering only.
    pub local_preference: u16,
}

impl ReachCandidate {
    /// Construct a candidate with explicit provenance.
    pub const fn new(address: SocketAddr, provenance: CandidateProvenance) -> Self {
        Self {
            address,
            provenance,
            local_preference: u16::MAX,
        }
    }

    /// Return this candidate with an explicit local preference.
    pub const fn with_local_preference(mut self, local_preference: u16) -> Self {
        self.local_preference = local_preference;
        self
    }

    /// ICE-shaped positive candidate priority.
    pub const fn priority(&self) -> u32 {
        (self.provenance.type_preference() << 24) | ((self.local_preference as u32) << 8)
    }

    /// Construct a host-interface candidate.
    pub const fn host(address: SocketAddr) -> Self {
        Self::new(address, CandidateProvenance::Host)
    }

    /// Construct a server-observed candidate.
    pub const fn server_observed(address: SocketAddr) -> Self {
        Self::new(address, CandidateProvenance::ServerObserved)
    }

    /// Construct a statically/administratively configured candidate.
    pub const fn configured(address: SocketAddr) -> Self {
        Self::new(address, CandidateProvenance::Configured)
    }

    /// Construct an explicit NAT port-mapping candidate.
    pub const fn port_mapped(address: SocketAddr) -> Self {
        Self::new(address, CandidateProvenance::PortMapped)
    }
}

/// Private host-side binding between an advertised candidate and the local
/// base socket address from which probes/traffic are actually sent.
///
/// The base is local inventory only and is never encoded into the Reach wire
/// candidate list. For host candidates it is normally identical to the
/// advertised address; for server-observed, configured, or port-mapped
/// candidates it records the local correspondence required for probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalReachCandidate {
    /// Candidate advertised to the peer.
    pub advertised: ReachCandidate,
    /// Local base address/socket identity used to send and receive probes.
    pub base: SocketAddr,
}

impl LocalReachCandidate {
    /// Construct local inventory after validating both socket addresses.
    pub fn new(advertised: ReachCandidate, base: SocketAddr) -> Result<Self, ReachError> {
        validate_candidate_address(advertised.address)?;
        validate_candidate_address(base)?;
        if advertised.address.is_ipv4() != base.is_ipv4() {
            return Err(ReachError::WireFormat("candidate base family differs"));
        }
        Ok(Self { advertised, base })
    }
}

/// One role-oriented direct candidate pair.
///
/// The pair is stored in exchange roles (`offerer`, `joiner`) so both peers
/// can compute the same ordering even though each peer sees one side as local
/// and the other as remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidatePair {
    /// Candidate belonging to the offering peer.
    pub offerer: ReachCandidate,
    /// Candidate belonging to the joining peer.
    pub joiner: ReachCandidate,
}

impl CandidatePair {
    /// Construct a role-oriented candidate pair.
    pub const fn new(offerer: ReachCandidate, joiner: ReachCandidate) -> Self {
        Self { offerer, joiner }
    }

    /// Deterministic ICE-shaped pair priority. The offerer is controlling.
    pub fn priority(&self) -> u64 {
        let g = u64::from(self.offerer.priority());
        let d = u64::from(self.joiner.priority());
        (1_u64 << 32) * g.min(d) + 2 * g.max(d) + u64::from(g > d)
    }
}

/// Build all same-address-family candidate pairs in deterministic descending priority order.
///
/// Candidate lists are capped at [`MAX_CANDIDATES`], validated, and required
/// to contain unique socket addresses. Duplicate addresses with conflicting
/// provenance are rejected rather than silently canonicalized because they
/// make diagnostics and pair identity ambiguous.
pub fn ordered_candidate_pairs(
    offerer_candidates: &[ReachCandidate],
    joiner_candidates: &[ReachCandidate],
) -> Result<Vec<CandidatePair>, ReachError> {
    validate_candidate_set(offerer_candidates)?;
    validate_candidate_set(joiner_candidates)?;

    let mut pairs = Vec::new();
    for &offerer in offerer_candidates {
        for &joiner in joiner_candidates {
            if offerer.address.is_ipv4() == joiner.address.is_ipv4() {
                pairs.push(CandidatePair::new(offerer, joiner));
            }
        }
    }
    pairs.sort_by(|a, b| {
        b.priority()
            .cmp(&a.priority())
            .then_with(|| (a.offerer, a.joiner).cmp(&(b.offerer, b.joiner)))
    });
    pairs.truncate(MAX_CANDIDATE_PAIRS);
    Ok(pairs)
}

pub(crate) fn validate_candidate_set(candidates: &[ReachCandidate]) -> Result<(), ReachError> {
    if candidates.len() > MAX_CANDIDATES {
        return Err(ReachError::WireFormat("too many candidates"));
    }
    for (index, candidate) in candidates.iter().enumerate() {
        validate_candidate_address(candidate.address)?;
        if candidates[..index]
            .iter()
            .any(|other| other.address == candidate.address)
        {
            return Err(ReachError::WireFormat("duplicate candidate address"));
        }
    }
    Ok(())
}

pub(crate) fn validate_candidate_address(addr: SocketAddr) -> Result<(), ReachError> {
    if addr.port() == 0 {
        return Err(ReachError::WireFormat("candidate port zero is invalid"));
    }
    let ip = addr.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(ReachError::WireFormat("candidate IP is not unicast"));
    }
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_broadcast() || v4.ip().is_loopback() => {
            return Err(ReachError::WireFormat(
                "candidate IPv4 broadcast/loopback is invalid",
            ));
        }
        SocketAddr::V6(v6) if v6.flowinfo() != 0 || v6.scope_id() != 0 => {
            return Err(ReachError::WireFormat(
                "candidate IPv6 flow/scope is not representable",
            ));
        }
        _ => {}
    }
    if let IpAddr::V6(v6) = ip {
        if v6.is_loopback() {
            return Err(ReachError::WireFormat("candidate IPv6 loopback is invalid"));
        }
        if v6.is_unicast_link_local() {
            return Err(ReachError::WireFormat(
                "candidate IPv6 link-local requires a scope",
            ));
        }
        if v6.to_ipv4_mapped().is_some() {
            return Err(ReachError::WireFormat(
                "candidate IPv4-mapped IPv6 is ambiguous",
            ));
        }
    }
    Ok(())
}

pub(crate) fn write_candidates(
    candidates: &[ReachCandidate],
    out: &mut Vec<u8>,
) -> Result<(), ReachError> {
    validate_candidate_set(candidates)?;
    out.push(candidates.len() as u8);
    for candidate in candidates {
        write_candidate(candidate, out);
    }
    Ok(())
}

pub(crate) fn read_candidates(
    raw: &[u8],
    off: &mut usize,
) -> Result<Vec<ReachCandidate>, ReachError> {
    let count = *raw
        .get(*off)
        .ok_or(ReachError::WireFormat("truncated candidate count"))? as usize;
    *off += 1;
    if count > MAX_CANDIDATES {
        return Err(ReachError::WireFormat("too many candidates"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_candidate(raw, off)?);
    }
    validate_candidate_set(&out)?;
    Ok(out)
}

pub(crate) fn write_candidate(candidate: &ReachCandidate, out: &mut Vec<u8>) {
    out.push(candidate.provenance.tag());
    out.extend_from_slice(&candidate.local_preference.to_be_bytes());
    write_sockaddr(candidate.address, out);
}

pub(crate) fn write_candidate_identity(candidate: &ReachCandidate, out: &mut Vec<u8>) {
    out.push(candidate.provenance.tag());
    write_sockaddr(candidate.address, out);
}

pub(crate) fn read_candidate(raw: &[u8], off: &mut usize) -> Result<ReachCandidate, ReachError> {
    let tag = *raw
        .get(*off)
        .ok_or(ReachError::WireFormat("truncated candidate provenance"))?;
    *off += 1;
    let provenance = CandidateProvenance::from_tag(tag)?;
    let pref = raw
        .get(*off..*off + 2)
        .ok_or(ReachError::WireFormat("truncated candidate preference"))?;
    *off += 2;
    let local_preference = u16::from_be_bytes([pref[0], pref[1]]);
    let address = read_sockaddr(raw, off)?;
    Ok(ReachCandidate::new(address, provenance).with_local_preference(local_preference))
}

pub(crate) fn write_sockaddr(addr: SocketAddr, out: &mut Vec<u8>) {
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
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            validate_candidate_address(addr)?;
            Ok(addr)
        }
        0x06 => {
            let b = raw
                .get(*off..*off + 18)
                .ok_or(ReachError::WireFormat("truncated IPv6 candidate"))?;
            *off += 18;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port);
            validate_candidate_address(addr)?;
            Ok(addr)
        }
        _ => Err(ReachError::WireFormat("unknown addr family")),
    }
}
