// SPDX-License-Identifier: Apache-2.0

//! Two Layer-3 `Tunnel` endpoints exchanging an IPv4 packet entirely in memory.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};

use vallum_protocol::{Action, Identity, PeerConfig, Prefix, Suite, Tunnel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let suite = Suite::preferred();
    let alice = Identity::generate(&suite)?;
    let bob = Identity::generate(&suite)?;
    let alice_pub = alice.public();
    let bob_pub = bob.public();

    let alice_ep: SocketAddr = (Ipv4Addr::LOCALHOST, 51821).into();
    let bob_ep: SocketAddr = (Ipv4Addr::LOCALHOST, 51822).into();

    let mut alice_tun = Tunnel::builder(suite, alice)
        .peer(
            PeerConfig::new("bob", bob_pub)
                .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>()?])
                .with_endpoint(bob_ep),
        )
        .build()?;

    let mut bob_tun = Tunnel::builder(suite, bob)
        .peer(
            PeerConfig::new("alice", alice_pub)
                .with_allowed_ips(["10.0.0.1/32".parse::<Prefix>()?])
                .with_endpoint(alice_ep),
        )
        .build()?;

    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[20..28].copy_from_slice(b"inmemory");

    let mut wire_to_bob: VecDeque<Vec<u8>> = alice_tun
        .handle_outbound_ip(packet.clone())
        .into_iter()
        .filter_map(|a| match a {
            Action::Send { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect();
    let mut wire_to_alice: VecDeque<Vec<u8>> = VecDeque::new();

    for _ in 0..8 {
        while let Some(datagram) = wire_to_bob.pop_front() {
            for action in bob_tun.handle_datagram(alice_ep, datagram) {
                match action {
                    Action::Send { bytes, .. } => wire_to_alice.push_back(bytes),
                    Action::Deliver { packet: delivered } => {
                        println!(
                            "Bob delivered {} bytes (matches={})",
                            delivered.len(),
                            delivered == packet
                        );
                        return Ok(());
                    }
                    Action::Established { peer, epoch, .. } => {
                        println!("Bob established session with {peer} at epoch {epoch}");
                    }
                    Action::Refused { peer, reason } => {
                        return Err(format!("Bob refused {peer}: {reason:?}").into());
                    }
                }
            }
        }
        while let Some(datagram) = wire_to_alice.pop_front() {
            for action in alice_tun.handle_datagram(bob_ep, datagram) {
                match action {
                    Action::Send { bytes, .. } => wire_to_bob.push_back(bytes),
                    Action::Established { peer, epoch, .. } => {
                        println!("Alice established session with {peer} at epoch {epoch}");
                    }
                    Action::Deliver { .. } | Action::Refused { .. } => {}
                }
            }
        }
    }

    Err("tunnel did not deliver packet within expected rounds".into())
}
