// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Two Layer-3 `Device` endpoints exchanging an IPv4 packet entirely in memory via `HostRuntime`.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};

use vallum_protocol::{identity, Action, Event, HostRuntime, PeerConfig, Prefix, Suite};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let suite = Suite::preferred();
    let alice = identity::generate(&suite)?;
    let bob = identity::generate(&suite)?;
    let alice_pub = alice.to_peer();
    let bob_pub = bob.to_peer();

    let alice_ep: SocketAddr = (Ipv4Addr::LOCALHOST, 51821).into();
    let bob_ep: SocketAddr = (Ipv4Addr::LOCALHOST, 51822).into();

    let mut runtime = HostRuntime::new();

    let mut alice_dev = runtime.create_device(
        suite,
        alice,
        vec![PeerConfig::new("bob", bob_pub)
            .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>()?])
            .with_endpoint(bob_ep)],
    )?;

    let mut bob_dev = runtime.create_device(
        suite,
        bob,
        vec![PeerConfig::new("alice", alice_pub.clone())
            .with_allowed_ips(["10.0.0.1/32".parse::<Prefix>()?])
            .with_endpoint(alice_ep)],
    )?;
    assert_eq!(alice_dev.local_identity(), alice_pub);

    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[20..28].copy_from_slice(b"inmemory");

    let mut wire_to_bob: VecDeque<Vec<u8>> = runtime
        .step(
            &mut alice_dev,
            Event::OutboundIp {
                packet: packet.clone(),
            },
        )?
        .into_iter()
        .filter_map(|a| match a {
            Action::Send { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect();
    let mut wire_to_alice: VecDeque<Vec<u8>> = VecDeque::new();

    for _ in 0..8 {
        while let Some(datagram) = wire_to_bob.pop_front() {
            for action in runtime.step(
                &mut bob_dev,
                Event::Datagram {
                    source: alice_ep,
                    local: bob_ep,
                    bytes: datagram,
                },
            )? {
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
                    _ => {}
                }
            }
        }
        while let Some(datagram) = wire_to_alice.pop_front() {
            for action in runtime.step(
                &mut alice_dev,
                Event::Datagram {
                    source: bob_ep,
                    local: alice_ep,
                    bytes: datagram,
                },
            )? {
                match action {
                    Action::Send { bytes, .. } => wire_to_bob.push_back(bytes),
                    Action::Established { peer, epoch, .. } => {
                        println!("Alice established session with {peer} at epoch {epoch}");
                    }
                    Action::Deliver { .. } | Action::Refused { .. } => {}
                    _ => {}
                }
            }
        }
    }

    Err("tunnel did not deliver packet within expected rounds".into())
}
