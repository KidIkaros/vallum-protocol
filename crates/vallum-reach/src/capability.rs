// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Least-privilege ZTNA capability offers and `allowed_ips` compilation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ReachError;

/// Default peer-to-peer overlay subnet when neither side specifies one.
pub const DEFAULT_P2P_SUBNET: &str = "10.77.0.0/24";

/// Deterministic two-peer overlay address assignment carved from a single CIDR.
///
/// The offerer takes the first host address (`.1` / `::1`) and the joiner
/// takes the second (`.2` / `::2`). Using this helper avoids assigning the
/// subnet's network address (`.0`) to the offering workstation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pOverlay {
    /// Canonical truncated subnet CIDR (e.g. `"10.77.0.0/24"`).
    pub subnet: String,
    /// Offerer's interface CIDR (e.g. `"10.77.0.1/24"`).
    pub offerer_cidr: String,
    /// Joiner's bare overlay IP (e.g. `"10.77.0.2"`), matching [`crate::OffererPayload::peer_ip`].
    pub joiner_ip: String,
    /// Joiner's interface CIDR (e.g. `"10.77.0.2/24"`).
    pub joiner_cidr: String,
}

/// Carve a two-peer overlay assignment from `subnet_cidr`.
///
/// Any host bits in `subnet_cidr` are masked off to derive the canonical
/// subnet; the offerer receives `+1` and the joiner receives `+2`. Requires
/// at least two usable host addresses (`/1`..=`/30` for IPv4, `/1`..=`/126`
/// for IPv6) on a routable unicast prefix.
pub fn allocate_p2p_overlay(subnet_cidr: &str) -> Result<P2pOverlay, ReachError> {
    let (ip, prefix) = parse_cidr_parts(subnet_cidr)?;
    match ip {
        IpAddr::V4(v4) => {
            if !(1..=30).contains(&prefix) {
                return Err(ReachError::WireFormat(
                    "P2P IPv4 subnet prefix must be between /1 and /30",
                ));
            }
            let mask = u32::MAX << (32 - prefix);
            let net = u32::from(v4) & mask;
            let net_ip = Ipv4Addr::from(net);
            let offerer_ip = Ipv4Addr::from(net.wrapping_add(1));
            let joiner_ip = Ipv4Addr::from(net.wrapping_add(2));
            validate_overlay_ip(IpAddr::V4(net_ip))?;
            validate_overlay_ip(IpAddr::V4(offerer_ip))?;
            validate_overlay_ip(IpAddr::V4(joiner_ip))?;
            Ok(P2pOverlay {
                subnet: format!("{net_ip}/{prefix}"),
                offerer_cidr: format!("{offerer_ip}/{prefix}"),
                joiner_ip: joiner_ip.to_string(),
                joiner_cidr: format!("{joiner_ip}/{prefix}"),
            })
        }
        IpAddr::V6(v6) => {
            if !(1..=126).contains(&prefix) {
                return Err(ReachError::WireFormat(
                    "P2P IPv6 subnet prefix must be between /1 and /126",
                ));
            }
            let mask = u128::MAX << (128 - prefix);
            let net = u128::from(v6) & mask;
            let net_ip = Ipv6Addr::from(net);
            let offerer_ip = Ipv6Addr::from(net.wrapping_add(1));
            let joiner_ip = Ipv6Addr::from(net.wrapping_add(2));
            validate_overlay_ip(IpAddr::V6(net_ip))?;
            validate_overlay_ip(IpAddr::V6(offerer_ip))?;
            validate_overlay_ip(IpAddr::V6(joiner_ip))?;
            Ok(P2pOverlay {
                subnet: format!("{net_ip}/{prefix}"),
                offerer_cidr: format!("{offerer_ip}/{prefix}"),
                joiner_ip: joiner_ip.to_string(),
                joiner_cidr: format!("{joiner_ip}/{prefix}"),
            })
        }
    }
}

/// Maximum number of TCP/UDP ports declared in a `ServicePort` capability.
pub const MAX_SERVICE_PORTS: usize = 32;

/// Explicit access capability negotiated during a Reach pairing exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReachCapability {
    /// Full-tunnel internet egress (`0.0.0.0/0`, `::/0` on the joiner side).
    Exit,
    /// Reachability scoped strictly to a tunnel/overlay subnet.
    MeshOnly {
        /// Routed CIDR subnet (e.g. `"10.7.0.0/20"`).
        subnet: String,
    },
    /// Reachability scoped to a subnet plus explicit service ports.
    ServicePort {
        /// Routed CIDR subnet.
        subnet: String,
        /// Allowed TCP/UDP destination ports.
        ports: Vec<u16>,
    },
}

/// Compile a negotiated [`ReachCapability`] into per-peer `allowed_ips` strings.
///
/// The offerer/server side routes only the peer's assigned tunnel IP (`/32` or
/// `/128`) so a joining peer can never claim arbitrary internet routes.
pub fn compile_allowed_ips(
    cap: &ReachCapability,
    is_offerer: bool,
    peer_tunnel_ip: &str,
) -> Result<Vec<String>, ReachError> {
    if is_offerer {
        if peer_tunnel_ip.contains('/') {
            validate_cidr_text(peer_tunnel_ip)?;
            return Ok(vec![peer_tunnel_ip.to_string()]);
        }
        let ip = validate_ip_text(peer_tunnel_ip)?;
        let suffix = if ip.is_ipv6() { "/128" } else { "/32" };
        return Ok(vec![format!("{peer_tunnel_ip}{suffix}")]);
    }

    match cap {
        ReachCapability::Exit => Ok(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]),
        ReachCapability::MeshOnly { subnet } => {
            validate_cidr_text(subnet)?;
            Ok(vec![subnet.clone()])
        }
        ReachCapability::ServicePort { subnet, ports } => {
            validate_cidr_text(subnet)?;
            validate_ports(ports)?;
            Ok(vec![subnet.clone()])
        }
    }
}

pub(crate) fn write_capability(cap: &ReachCapability, out: &mut Vec<u8>) -> Result<(), ReachError> {
    match cap {
        ReachCapability::Exit => out.push(0x01),
        ReachCapability::MeshOnly { subnet } => {
            validate_cidr_text(subnet)?;
            let b = subnet.as_bytes();
            let len =
                u16::try_from(b.len()).map_err(|_| ReachError::WireFormat("subnet too long"))?;
            out.push(0x02);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(b);
        }
        ReachCapability::ServicePort { subnet, ports } => {
            validate_ports(ports)?;
            validate_cidr_text(subnet)?;
            let b = subnet.as_bytes();
            let len =
                u16::try_from(b.len()).map_err(|_| ReachError::WireFormat("subnet too long"))?;
            out.push(0x03);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(b);
            out.push(ports.len() as u8);
            for &port in ports {
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
    Ok(())
}

pub(crate) fn read_capability(
    input: &[u8],
    off: &mut usize,
) -> Result<ReachCapability, ReachError> {
    let tag = *input
        .get(*off)
        .ok_or(ReachError::WireFormat("truncated capability tag"))?;
    *off += 1;
    match tag {
        0x01 => Ok(ReachCapability::Exit),
        0x02 => {
            let subnet = read_str_u16(input, off)?;
            validate_cidr_text(&subnet)?;
            Ok(ReachCapability::MeshOnly { subnet })
        }
        0x03 => {
            let subnet = read_str_u16(input, off)?;
            validate_cidr_text(&subnet)?;
            let count = *input
                .get(*off)
                .ok_or(ReachError::WireFormat("truncated port count"))?
                as usize;
            *off += 1;
            if count > MAX_SERVICE_PORTS {
                return Err(ReachError::WireFormat("too many service ports"));
            }
            let mut ports = Vec::with_capacity(count);
            for _ in 0..count {
                let bytes = input
                    .get(*off..*off + 2)
                    .ok_or(ReachError::WireFormat("truncated port"))?;
                *off += 2;
                ports.push(u16::from_be_bytes([bytes[0], bytes[1]]));
            }
            validate_ports(&ports)?;
            Ok(ReachCapability::ServicePort { subnet, ports })
        }
        _ => Err(ReachError::WireFormat("unknown capability tag")),
    }
}

fn validate_ports(ports: &[u16]) -> Result<(), ReachError> {
    if ports.len() > MAX_SERVICE_PORTS {
        return Err(ReachError::WireFormat("too many service ports"));
    }
    if ports.contains(&0) {
        return Err(ReachError::WireFormat("service port zero is invalid"));
    }
    for (index, port) in ports.iter().enumerate() {
        if ports[..index].contains(port) {
            return Err(ReachError::WireFormat("duplicate service port"));
        }
    }
    Ok(())
}

pub(crate) fn validate_cidr_text(text: &str) -> Result<(), ReachError> {
    let _ = parse_cidr_parts(text)?;
    Ok(())
}

fn parse_cidr_parts(text: &str) -> Result<(IpAddr, u8), ReachError> {
    if text.len() > 64 {
        return Err(ReachError::WireFormat("CIDR text too long"));
    }
    let (ip_text, prefix_text) = text
        .split_once('/')
        .ok_or(ReachError::WireFormat("CIDR missing prefix"))?;
    if prefix_text.contains('/') || prefix_text.is_empty() {
        return Err(ReachError::WireFormat("invalid CIDR prefix"));
    }
    let ip: IpAddr = ip_text
        .parse()
        .map_err(|_| ReachError::WireFormat("invalid CIDR address"))?;
    validate_overlay_ip(ip)?;
    if !prefix_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReachError::WireFormat("invalid CIDR prefix digits"));
    }
    let prefix: u8 = prefix_text
        .parse()
        .map_err(|_| ReachError::WireFormat("invalid CIDR prefix number"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(ReachError::WireFormat("CIDR prefix too long"));
    }
    Ok((ip, prefix))
}

pub(crate) fn validate_ip_text(text: &str) -> Result<IpAddr, ReachError> {
    if text.len() > 64 {
        return Err(ReachError::WireFormat("IP text too long"));
    }
    let ip: IpAddr = text
        .parse()
        .map_err(|_| ReachError::WireFormat("invalid IP address"))?;
    validate_overlay_ip(ip)?;
    Ok(ip)
}

pub(crate) fn validate_overlay_ip(ip: IpAddr) -> Result<(), ReachError> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(ReachError::WireFormat(
            "overlay/candidate IP is not unicast",
        ));
    }
    match ip {
        IpAddr::V4(v4) if v4.is_broadcast() || v4.is_loopback() => Err(ReachError::WireFormat(
            "overlay/candidate IPv4 is not routable unicast",
        )),
        IpAddr::V6(v6) if v6.is_loopback() => Err(ReachError::WireFormat(
            "overlay/candidate IPv6 is not routable unicast",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn read_str_u16(input: &[u8], off: &mut usize) -> Result<String, ReachError> {
    let len_b = input
        .get(*off..*off + 2)
        .ok_or(ReachError::WireFormat("truncated string length"))?;
    *off += 2;
    let len = u16::from_be_bytes([len_b[0], len_b[1]]) as usize;
    let bytes = input
        .get(*off..*off + len)
        .ok_or(ReachError::WireFormat("truncated string body"))?;
    *off += len;
    core::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| ReachError::WireFormat("invalid UTF-8 string"))
}
