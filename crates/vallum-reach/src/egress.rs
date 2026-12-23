// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Egress scope policy for peer-advertised candidates.
//!
//! Shape validation (the wire-format checks in [`crate::path`]) rejects
//! candidates that cannot be probed at all: loopback, multicast, broadcast,
//! unspecified, v4-mapped. Scope policy is a separate, deployment-local
//! question recorded in ADR-0070: a shape-valid RFC1918/CGNAT/ULA candidate is
//! exactly what a LAN mesh *should* probe, but an internet-facing deployment
//! may not want authenticated peers steering even bounded, consent-checked
//! probes at internal address space.
//!
//! The policy therefore applies at the ingestion boundary — the peer's
//! advertised candidate set, before checklist construction — and never on the
//! wire. It is a filter, not a rejection: a dual-homed peer advertising both
//! private and global candidates keeps its global ones. Filtering to empty is
//! honest: the checklist finds no compatible pair and reports no direct path,
//! which is exactly what an internet-facing deployment wants instead of
//! probing internal hosts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::path::ReachCandidate;

/// Local egress policy for peer-advertised candidate scope (ADR-0070).
///
/// The default is [`Allow`](Self::Allow): Vallum is a LAN/mesh tunnel first,
/// and the reference host pairs over RFC1918 addresses. `GlobalOnly` is the
/// internet-facing posture; per ADR-0070 flipping the *default* is an operator
/// decision, and this type exists so that decision is a configuration flip
/// rather than a code change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CandidateEgressPolicy {
    /// Probe any shape-valid candidate. Correct for LAN/mesh deployments.
    #[default]
    Allow,
    /// Probe only plausibly global unicast candidates; drop private, shared
    /// (CGNAT), link-local, unique-local, documentation, benchmarking,
    /// discard, and reserved scopes from the peer's advertised set.
    GlobalOnly,
}

impl CandidateEgressPolicy {
    /// Whether a probe toward `addr` is permitted under this policy.
    ///
    /// This is scope policy only: shape-invalid candidates are rejected on
    /// ingestion before policy is ever consulted, and `Allow` does not rescue
    /// them.
    pub fn allows(self, addr: SocketAddr) -> bool {
        match self {
            Self::Allow => true,
            Self::GlobalOnly => is_plausibly_global(addr.ip()),
        }
    }

    /// The peer-advertised candidate set with disallowed scopes removed.
    ///
    /// Order and provenance are preserved. An empty result is not an error:
    /// it means the peer offered nothing this deployment may probe.
    pub fn filter(self, candidates: &[ReachCandidate]) -> Vec<ReachCandidate> {
        candidates
            .iter()
            .copied()
            .filter(|candidate| self.allows(candidate.address))
            .collect()
    }
}

/// Whether `ip` is plausibly globally routable unicast.
///
/// The non-global list follows the IANA special-purpose address registries
/// (RFC 6890 lineage) conservatively: entries whose forwardability is at all
/// ambiguous are treated as non-global. For an egress filter the cost of a
/// false positive (declining to probe, e.g., the two global anycast /32s
/// inside 192.0.0.0/24) is a missed candidate, while the cost of a false
/// negative is a probe steered at internal space — so the classification errs
/// toward exclusion.
fn is_plausibly_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_plausibly_global_v4(v4),
        IpAddr::V6(v6) => is_plausibly_global_v6(v6),
    }
}

fn is_plausibly_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    if ip.is_private()                        // 10/8, 172.16/12, 192.168/16 (RFC 1918)
        || ip.is_loopback()                   // 127/8
        || ip.is_link_local()                 // 169.254/16
        || ip.is_broadcast()                  // 255.255.255.255
        || ip.is_multicast()                  // 224/4
        || ip.is_unspecified()                // 0.0.0.0
        || ip.is_documentation()              // 192.0.2/24, 198.51.100/24, 203.0.113/24
        // The remaining special-purpose ranges have no stable stdlib helper;
        // the octet patterns are spelled out so the classification stays
        // auditable against the IANA registry.
        || (a == 100 && (64..=127).contains(&b))  // 100.64/10 CGNAT (RFC 6598)
        || (a == 198 && (18..=19).contains(&b))   // 198.18/15 benchmarking (RFC 2544)
        || a >= 240                               // 240/4 reserved (includes broadcast)
        || a == 0
        // 0/8 "this network" beyond the unspecified address
        || (a == 192 && b == 0)
    {
        // 192.0.0/24 IETF protocol assignments; the two global anycast /32s
        // inside it are acceptable collateral (see above)
        return false;
    }
    // 192.88.99/24, deprecated 6to4 relay anycast (RFC 7526)
    if a == 192 && b == 88 {
        return false;
    }
    true
}

fn is_plausibly_global_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback()                       // ::1
        || ip.is_unspecified()                // ::
        || ip.is_multicast()                  // ff00::/8
        || ip.is_unicast_link_local()         // fe80::/10
        || ip.is_unique_local()               // fc00::/7
        || ip.to_ipv4_mapped().is_some()
    {
        return false;
    }
    let segments = ip.segments();
    // 2001:db8::/32 documentation (RFC 3849); no stable stdlib helper
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }
    // 100::/64 discard-only (RFC 6666)
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return false;
    }
    true
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::path::CandidateProvenance;

    fn candidate(octets: [u8; 4]) -> ReachCandidate {
        ReachCandidate::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 51820),
            CandidateProvenance::Host,
        )
    }

    #[test]
    fn allow_policy_permits_every_shape_valid_scope() {
        let policy = CandidateEgressPolicy::Allow;
        for octets in [
            [10, 0, 0, 1],
            [100, 64, 0, 1],
            [192, 168, 1, 1],
            [8, 8, 8, 8],
        ] {
            assert!(policy.allows(candidate(octets).address));
        }
    }

    #[test]
    fn global_only_rejects_private_shared_and_link_local_v4() {
        let policy = CandidateEgressPolicy::GlobalOnly;
        for octets in [
            [10, 0, 0, 1],      // RFC 1918
            [172, 16, 0, 1],    // RFC 1918
            [172, 31, 255, 1],  // RFC 1918 edge
            [192, 168, 1, 1],   // RFC 1918
            [100, 64, 0, 1],    // CGNAT
            [100, 127, 255, 1], // CGNAT edge
            [169, 254, 1, 1],   // link-local
            [192, 0, 2, 1],     // TEST-NET-1
            [198, 51, 100, 1],  // TEST-NET-2
            [203, 0, 113, 1],   // TEST-NET-3
            [198, 18, 0, 1],    // benchmarking
            [198, 19, 255, 1],  // benchmarking edge
            [240, 0, 0, 1],     // reserved
            [192, 0, 0, 9],     // IETF protocol assignments (global anycast collateral)
            [192, 88, 99, 1],   // deprecated 6to4 anycast
            [0, 1, 2, 3],       // this-network
        ] {
            assert!(
                !policy.allows(candidate(octets).address),
                "{octets:?} must not be global"
            );
        }
    }

    #[test]
    fn global_only_rejects_ula_and_non_forwardable_v6() {
        let policy = CandidateEgressPolicy::GlobalOnly;
        for ip in [
            "fd00::1",         // ULA
            "fc00::1",         // ULA edge
            "fe80::1",         // link-local
            "2001:db8::1",     // documentation
            "100::1",          // discard-only
            "::ffff:10.0.0.1", // v4-mapped (already shape-invalid; belt and braces)
        ] {
            let addr = SocketAddr::new(ip.parse().expect("egress test fixture"), 51820);
            assert!(!policy.allows(addr), "{ip} must not be global");
        }
    }

    #[test]
    fn global_only_permits_plausibly_global_unicast() {
        let policy = CandidateEgressPolicy::GlobalOnly;
        for octets in [
            [8, 8, 8, 8],
            [1, 1, 1, 1],
            [203, 0, 114, 1],
            [172, 32, 0, 1],
        ] {
            assert!(policy.allows(candidate(octets).address));
        }
        let v6 = SocketAddr::new(
            "2606:4700:4700::1111".parse().expect("egress test fixture"),
            51820,
        );
        assert!(policy.allows(v6));
    }

    #[test]
    fn filter_preserves_order_and_drops_only_disallowed() {
        let lan = candidate([192, 168, 1, 5]);
        let global_a = candidate([8, 8, 8, 8]);
        let cgnat = candidate([100, 64, 0, 5]);
        let global_b = candidate([1, 1, 1, 1]);
        let set = vec![lan, global_a, cgnat, global_b];

        let filtered = CandidateEgressPolicy::GlobalOnly.filter(&set);
        assert_eq!(filtered, vec![global_a, global_b]);
        assert_eq!(CandidateEgressPolicy::Allow.filter(&set), set);
    }

    #[test]
    fn filtering_a_pure_private_set_to_empty_is_honest() {
        let set = vec![candidate([10, 0, 0, 1]), candidate([192, 168, 0, 1])];
        assert!(CandidateEgressPolicy::GlobalOnly.filter(&set).is_empty());
    }
}
