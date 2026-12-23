// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Direct peer-to-peer Reach pairing followed by `VRP2` path validation and a
//! post-quantum `Channel` exchange — no server or third party in the loop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use vallum_protocol::reach::{
    allocate_p2p_overlay, candidate_pair_id, derive_phrase_slot, epoch_window, generate_phrase,
    ordered_candidate_pairs, JoinerPayload, OffererPayload, PathChecklist, PathChecklistStatus,
    PathDriverAction, PathProbeDriver, ReachCandidate, ReachCapability, ReachJoiner, ReachOfferer,
    ReachRole, DEFAULT_P2P_SUBNET, PATH_PROBE_LEN,
};
use vallum_protocol::{
    identity, CryptoSuite, HandshakeConfig, Initiator, OsRng, PeerIdentity, Responder,
    SharedSecret, Suite,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let suite = Suite::preferred();
    let mut rng = OsRng::new();

    // 1. Each workstation has a long-term Vallum identity.
    let desktop = identity::generate(&suite)?;
    let laptop = identity::generate(&suite)?;
    let desktop_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 51820);
    let laptop_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 44321);

    // 2. Three-word CPace phrase pairing (VRC3) + deterministic P2P overlay (.1 / .2).
    let phrase = generate_phrase(&mut rng);
    let slot = derive_phrase_slot(&suite, &phrase, epoch_window(1_733_600_000))?;
    let overlay = allocate_p2p_overlay(DEFAULT_P2P_SUBNET)?;

    let (offerer, m1) = ReachOfferer::start(&suite, &mut rng, &slot)?;
    let (joiner, m2) = ReachJoiner::accept_offer(
        &suite,
        &mut rng,
        &slot,
        &m1,
        &JoinerPayload {
            public_line: laptop.to_public_line(suite.suite_id()),
            candidates: vec![ReachCandidate::host(laptop_addr)],
            requested_capability: ReachCapability::ServicePort {
                subnet: overlay.subnet.clone(),
                ports: vec![8000],
            },
            device_name: "laptop".to_owned(),
        },
    )?;
    let (unconfirmed_desktop, m3) = offerer.accept_join(&suite, &mut rng, &m2, |_| {
        Ok(OffererPayload {
            public_line: desktop.to_public_line(suite.suite_id()),
            candidates: vec![ReachCandidate::host(desktop_addr)],
            accepted_capability: ReachCapability::ServicePort {
                subnet: overlay.subnet.clone(),
                ports: vec![8000],
            },
            tunnel_cidr: overlay.offerer_cidr.clone(),
            peer_ip: overlay.joiner_ip.clone(),
            suite_id: suite.suite_id(),
        })
    })?;
    let unconfirmed_laptop = joiner.finish(&suite, &m3)?;

    // Out-of-band confirmation spark matches on both workstations.
    assert_eq!(
        unconfirmed_desktop.confirmation(),
        unconfirmed_laptop.confirmation()
    );
    println!(
        "paired via phrase `{phrase}` — confirmation spark: {}",
        unconfirmed_desktop.confirmation()
    );
    let desktop_out = unconfirmed_desktop.confirm_match();
    let laptop_out = unconfirmed_laptop.confirm_match();

    // 3. Authenticated direct-path validation (VRP2) over the exchanged candidates.
    let pairs = ordered_candidate_pairs(
        &[ReachCandidate::host(desktop_addr)],
        &desktop_out.peer_candidates,
    )?;
    let pair_ids: Vec<[u8; 16]> = pairs
        .iter()
        .map(|p| candidate_pair_id(&suite, p))
        .collect::<Result<_, _>>()?;

    let mut desktop_driver = PathProbeDriver::new(
        &suite,
        SharedSecret::new(desktop_out.path_key),
        PathChecklist::new(
            ReachRole::Offerer,
            pairs.clone(),
            pair_ids.clone(),
            vec![desktop_addr; pairs.len()],
        )?,
    )?;
    let mut laptop_driver = PathProbeDriver::new(
        &suite,
        SharedSecret::new(laptop_out.path_key),
        PathChecklist::new(
            ReachRole::Joiner,
            pairs.clone(),
            pair_ids,
            vec![laptop_addr; pairs.len()],
        )?,
    )?;

    let mut now_ms = 0u64;
    let mut to_laptop: Vec<[u8; PATH_PROBE_LEN]> = Vec::new();
    let mut to_desktop: Vec<[u8; PATH_PROBE_LEN]> = Vec::new();
    for act in desktop_driver.start(&mut rng, now_ms)? {
        if let PathDriverAction::SendProbe { bytes, .. } = act {
            to_laptop.push(bytes);
        }
    }
    for act in laptop_driver.start(&mut rng, now_ms)? {
        if let PathDriverAction::SendProbe { bytes, .. } = act {
            to_desktop.push(bytes);
        }
    }
    for _ in 0..16 {
        for pkt in to_laptop.drain(..) {
            for act in
                laptop_driver.on_datagram(laptop_addr, desktop_addr, &pkt, &mut rng, now_ms)?
            {
                if let PathDriverAction::SendProbe { bytes, .. } = act {
                    to_desktop.push(bytes);
                }
            }
        }
        for pkt in to_desktop.drain(..) {
            for act in
                desktop_driver.on_datagram(desktop_addr, laptop_addr, &pkt, &mut rng, now_ms)?
            {
                if let PathDriverAction::SendProbe { bytes, .. } = act {
                    to_laptop.push(bytes);
                }
            }
        }
        if matches!(
            desktop_driver.status(),
            PathChecklistStatus::Selected { .. }
        ) && matches!(laptop_driver.status(), PathChecklistStatus::Selected { .. })
        {
            break;
        }
        now_ms += 50;
        for act in desktop_driver.poll(&mut rng, now_ms)? {
            if let PathDriverAction::SendProbe { bytes, .. } = act {
                to_laptop.push(bytes);
            }
        }
        for act in laptop_driver.poll(&mut rng, now_ms)? {
            if let PathDriverAction::SendProbe { bytes, .. } = act {
                to_desktop.push(bytes);
            }
        }
    }
    assert!(matches!(
        desktop_driver.status(),
        PathChecklistStatus::Selected { .. }
    ));
    assert!(matches!(
        laptop_driver.status(),
        PathChecklistStatus::Selected { .. }
    ));
    println!(
        "direct path validated: desktop {} <-> laptop {}",
        desktop_out.tunnel_cidr, laptop_out.assigned_ip
    );

    // 4. Establish the post-quantum Channel using the Reach-authenticated identities.
    let (_, peer_desktop) = PeerIdentity::from_public_line(&laptop_out.peer_public_line)?;
    let (_, peer_laptop) = PeerIdentity::from_public_line(&desktop_out.peer_public_line)?;

    let (init, init_hello) = Initiator::start(HandshakeConfig::new(suite, &laptop, &peer_desktop))?;
    let (resp, resp_hello) = Responder::accept(
        HandshakeConfig::new(suite, &desktop, &peer_laptop),
        &init_hello,
    )?;
    let (mut laptop_chan, init_conf) = init.finish(&resp_hello)?;
    let mut desktop_chan = resp.finish(&init_conf)?;

    let wire = laptop_chan.seal(b"POST /v1/chat/completions")?;
    let plain = desktop_chan.open(&wire)?;
    assert_eq!(plain, b"POST /v1/chat/completions");
    println!("encrypted channel carried {} bytes cleanly", plain.len());
    Ok(())
}
