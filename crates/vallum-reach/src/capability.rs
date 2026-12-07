// SPDX-License-Identifier: Apache-2.0

//! Least-privilege ZTNA capability offers and `allowed_ips` compilation.

use crate::ReachError;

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
) -> Vec<String> {
    if is_offerer {
        if peer_tunnel_ip.contains('/') {
            return vec![peer_tunnel_ip.to_string()];
        }
        let suffix = if peer_tunnel_ip.contains(':') {
            "/128"
        } else {
            "/32"
        };
        return vec![format!("{peer_tunnel_ip}{suffix}")];
    }

    match cap {
        ReachCapability::Exit => vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
        ReachCapability::MeshOnly { subnet } => vec![subnet.clone()],
        ReachCapability::ServicePort { subnet, .. } => vec![subnet.clone()],
    }
}

pub(crate) fn write_capability(cap: &ReachCapability, out: &mut Vec<u8>) -> Result<(), ReachError> {
    match cap {
        ReachCapability::Exit => out.push(0x01),
        ReachCapability::MeshOnly { subnet } => {
            let b = subnet.as_bytes();
            let len =
                u16::try_from(b.len()).map_err(|_| ReachError::WireFormat("subnet too long"))?;
            out.push(0x02);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(b);
        }
        ReachCapability::ServicePort { subnet, ports } => {
            if ports.len() > MAX_SERVICE_PORTS {
                return Err(ReachError::WireFormat("too many service ports"));
            }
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
            Ok(ReachCapability::MeshOnly { subnet })
        }
        0x03 => {
            let subnet = read_str_u16(input, off)?;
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
            Ok(ReachCapability::ServicePort { subnet, ports })
        }
        _ => Err(ReachError::WireFormat("unknown capability tag")),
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
