// SPDX-License-Identifier: Apache-2.0

//! The reference host: one complete Vallum peer, composed exactly the way a
//! downstream integrator would compose it.
//!
//! Phases: pairing over rendezvous or copy-paste, direct-path validation over
//! real UDP, then a tunnel session with consent freshness and validated
//! roaming. Nothing here touches library internals; every building block is
//! the public sans-IO API a product would use.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vallum_protocol::reach::{
    candidate_pair_id, compile_allowed_ips, derive_phrase_slot, epoch_window, generate_phrase,
    ordered_candidate_pairs, parse_phrase, PathChecklist, PathChecklistStatus, PathDriverAction,
    PathProbeDriver, ReachCandidate, ReachRole, SelectedPathAction, SelectedPathDriver,
    PATH_PROBE_LEN,
};
use vallum_protocol::tunnel::{Action, Clock, Device, Event, PeerConfig, PeerId};
use vallum_protocol::Randomness;
use vallum_protocol::{
    CryptoSuite, OsRng, PeerIdentity, Prefix, SharedSecret, StaticIdentity, Suite, Tai64n,
};

use crate::mux::Mux;
use crate::pairing::{self, Transport};
use crate::Args;
use crate::DemoError;

/// Which half of the pairing this peer plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Create the offer.
    Offer,
    /// Answer the offer.
    Join,
}

/// Everything one peer run needs, flattened from CLI arguments.
pub struct PeerOptions {
    /// Local UDP bind address.
    pub bind: Option<SocketAddr>,
    /// Advertised candidate address.
    pub advertise: Option<SocketAddr>,
    /// Rendezvous server, unless copy-paste.
    pub rendezvous: Option<SocketAddr>,
    /// Joiner-supplied phrase; the offerer may also pin one.
    pub phrase: Option<String>,
    /// Copy-paste transport instead of rendezvous.
    pub copy_paste: bool,
    /// Rebind the data socket this long after establishment.
    pub rebind_ms: Option<u64>,
    /// Overall demo deadline.
    pub bench_ms: u64,
    /// Log prefix, so loopback mode can tell the peers apart.
    pub label: String,
    /// Skip the interactive confirmation ceremony (loopback mode).
    pub auto_confirm: bool,
    /// The peer is expected to roam: completion requires validating it.
    pub expect_roaming: bool,
    /// Exit once the showcase goal is met (loopback/CI). Manual peers run
    /// to the deadline so the operator can watch the whole session.
    pub auto_exit: bool,
}

impl PeerOptions {
    /// Build options from parsed CLI arguments.
    pub fn from_args(args: &Args) -> Self {
        Self {
            bind: args.bind,
            advertise: args.advertise,
            rendezvous: args.rendezvous,
            phrase: args.phrase.clone(),
            copy_paste: args.copy_paste,
            rebind_ms: args.rebind_ms,
            bench_ms: args.bench_ms,
            label: "peer".to_string(),
            auto_confirm: false,
            expect_roaming: false,
            auto_exit: false,
        }
    }
}

fn say(label: &str, message: impl AsRef<str>) {
    println!("[{label}] {}", message.as_ref());
    let _ = std::io::stdout().flush();
}

/// Run one peer to completion (or demo deadline).
pub fn run(role: PeerRole, options: PeerOptions) -> Result<(), DemoError> {
    let label = options.label.as_str();
    let suite = Suite::preferred();
    let mut rng = OsRng::new();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(options.bench_ms);
    let now_ms = move || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    // ── identity ────────────────────────────────────────────────
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    let identity = StaticIdentity::generate(&suite, &seed)
        .map_err(|err| DemoError::new(format!("identity generation failed: {err}")))?;
    vallum_protocol::sans_io::crypto::scrub(&mut seed);
    let public_line = identity.to_public_line(suite.suite_id());

    // ── sockets and candidates ──────────────────────────────────
    let mux = Mux::new();
    let bind = options
        .bind
        .unwrap_or_else(|| SocketAddr::new(primary_ipv4(), 0));
    let bound = mux.bind(bind)?;
    let advertise = options.advertise.unwrap_or(bound);
    say(
        label,
        format!("bound on {bound}, advertising candidate {advertise}"),
    );
    let candidates = vec![ReachCandidate::host(advertise)];

    // ── pairing ─────────────────────────────────────────────────
    let transport = if options.copy_paste {
        Transport::CopyPaste
    } else {
        let server = options
            .rendezvous
            .ok_or_else(|| DemoError::new("pairing needs --rendezvous <addr> or --copy-paste"))?;
        Transport::Mailbox { server }
    };

    let phrase = match (&role, &options.phrase) {
        (_, Some(text)) => {
            parse_phrase(text).map_err(|err| DemoError::new(format!("invalid phrase: {err}")))?
        }
        (PeerRole::Offer, None) => {
            let phrase = generate_phrase(&mut rng);
            say(label, format!("pairing phrase: {phrase}"));
            say(label, "share it with the joiner out-of-band");
            phrase
        }
        (PeerRole::Join, None) => {
            return Err(DemoError::new("joining needs --phrase <num>-<word>-<word>"));
        }
    };
    let window = epoch_window(unix_secs());
    let slot = derive_phrase_slot(&suite, &phrase, window)
        .map_err(|err| DemoError::new(format!("slot derivation failed: {err}")))?;

    let unconfirmed = match role {
        PeerRole::Offer => pairing::offer(
            &suite,
            &mut rng,
            &slot,
            transport,
            public_line,
            candidates.clone(),
            deadline,
        )?,
        PeerRole::Join => pairing::join(
            &suite,
            &mut rng,
            &slot,
            transport,
            public_line,
            candidates.clone(),
            deadline,
        )?,
    };

    // ── confirmation ceremony ───────────────────────────────────
    say(
        label,
        format!("confirmation spark: {}", unconfirmed.confirmation()),
    );
    if !options.auto_confirm {
        println!("[{label}] does the peer show the same spark? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() {
            unconfirmed.reject();
            return Err(DemoError::new("cannot read confirmation"));
        }
        if !answer.trim().eq_ignore_ascii_case("y") {
            unconfirmed.reject();
            return Err(DemoError::new("pairing rejected by operator"));
        }
    }
    let outcome = unconfirmed.confirm_match();
    say(
        label,
        format!(
            "paired with {} (suite {:04x})",
            abbreviate(&outcome.peer_public_line),
            outcome.suite_id
        ),
    );

    let reach_role = outcome.role;
    let path_key = Arc::new(SharedSecret::new(outcome.path_key));

    // ── direct-path validation ──────────────────────────────────
    let (offerer_candidates, joiner_candidates) = match reach_role {
        ReachRole::Offerer => (candidates.clone(), outcome.peer_candidates.clone()),
        ReachRole::Joiner => (outcome.peer_candidates.clone(), candidates.clone()),
    };
    let pairs = ordered_candidate_pairs(&offerer_candidates, &joiner_candidates)
        .map_err(|err| DemoError::new(format!("candidate pairing failed: {err}")))?;
    let mut pair_ids = Vec::with_capacity(pairs.len());
    let mut local_bases = Vec::with_capacity(pairs.len());
    for pair in &pairs {
        pair_ids.push(
            candidate_pair_id(&suite, pair)
                .map_err(|err| DemoError::new(format!("pair identifier failed: {err}")))?,
        );
        // One local candidate in this demo, so every pair probes from the
        // same base socket. A multi-interface host would look the base up
        // per pair through its LocalReachCandidate inventory.
        local_bases.push(bound);
    }
    let checklist = PathChecklist::new(reach_role, pairs, pair_ids, local_bases)
        .map_err(|err| DemoError::new(format!("checklist construction failed: {err}")))?;
    let mut path_driver = PathProbeDriver::new(&suite, Arc::clone(&path_key), checklist)
        .map_err(|err| DemoError::new(format!("path driver construction failed: {err}")))?;

    say(label, "validating direct path candidates...");
    let mut selected: Option<(SocketAddr, SocketAddr)> = None;
    let mut no_direct_path = false;
    for action in path_driver
        .start(&mut rng, now_ms())
        .map_err(|err| DemoError::new(format!("path validation start failed: {err}")))?
    {
        apply_path_action(&mux, label, action, &mut selected, &mut no_direct_path);
    }

    while selected.is_none() && !no_direct_path && Instant::now() < deadline {
        let wake = path_driver.next_wake_ms().unwrap_or(200);
        let wait = wake.saturating_sub(now_ms()).clamp(5, 200);
        if let Some(datagram) = mux.recv_timeout(Duration::from_millis(wait)) {
            let actions = path_driver
                .on_datagram(
                    datagram.local,
                    datagram.remote,
                    &datagram.bytes,
                    &mut rng,
                    now_ms(),
                )
                .map_err(|err| DemoError::new(format!("path validation input failed: {err}")))?;
            for action in actions {
                apply_path_action(&mux, label, action, &mut selected, &mut no_direct_path);
            }
        }
        let actions = path_driver
            .poll(&mut rng, now_ms())
            .map_err(|err| DemoError::new(format!("path validation poll failed: {err}")))?;
        for action in actions {
            apply_path_action(&mux, label, action, &mut selected, &mut no_direct_path);
        }
        if matches!(path_driver.status(), PathChecklistStatus::NoDirectPath) {
            no_direct_path = true;
        }
    }
    if no_direct_path {
        return Err(DemoError::new(
            "no direct path: every candidate pair failed validation",
        ));
    }
    let (selected_local, selected_remote) =
        selected.ok_or_else(|| DemoError::new("timed out during direct-path validation"))?;
    say(
        label,
        format!("direct path selected: {selected_local} <-> {selected_remote}"),
    );

    // ── session construction ────────────────────────────────────
    let mut path = SelectedPathDriver::new(
        &suite,
        Arc::clone(&path_key),
        reach_role,
        selected_local,
        selected_remote,
        now_ms(),
    )
    .map_err(|err| DemoError::new(format!("selected-path driver failed: {err}")))?;

    let (peer_suite, peer_identity) = PeerIdentity::from_public_line(&outcome.peer_public_line)
        .map_err(|err| DemoError::new(format!("peer public line malformed: {err}")))?;
    if peer_suite != outcome.suite_id {
        return Err(DemoError::new(
            "peer suite changed between pairing and identity",
        ));
    }
    let is_offerer = reach_role == ReachRole::Offerer;
    let allowed = compile_allowed_ips(&outcome.capability, is_offerer, &outcome.assigned_ip)
        .map_err(|err| DemoError::new(format!("capability compilation failed: {err}")))?;
    let mut prefixes = Vec::with_capacity(allowed.len());
    for text in &allowed {
        prefixes.push(
            text.parse::<Prefix>()
                .map_err(|_| DemoError::new(format!("bad allowed-ip prefix: {text}")))?,
        );
    }
    let peer_config = PeerConfig::new("demo-peer", peer_identity)
        .with_allowed_ips(prefixes)
        .with_endpoint(selected_remote)
        .with_preshared_key(SharedSecret::new(outcome.session_key));
    let mut device = Device::new(
        suite.into_arc(),
        identity,
        vec![peer_config],
        &mut rng,
        now_ms(),
    )
    .map_err(|err| DemoError::new(format!("tunnel configuration failed: {err}")))?;

    let (own_ip, peer_ip) = if is_offerer {
        ([10, 99, 0, 1], [10, 99, 0, 2])
    } else {
        ([10, 99, 0, 2], [10, 99, 0, 1])
    };

    // ── session event loop ──────────────────────────────────────
    say(
        label,
        "starting tunnel session; demo payloads flow once established",
    );
    path.set_data_active(true);

    let mut the_peer: Option<PeerId> = None;
    let mut established_at: Option<u64> = None;
    let mut rebound = false;
    let mut migrations = 0u32;
    let mut delivered_total = 0u32;
    let mut delivered_after_migration = 0u32;
    let mut complete_at: Option<u64> = None;
    let mut ping_counter = 0u32;
    let mut last_ping_ms = 0u64;
    let mut last_tick_ms = 0u64;

    // Kickstart the handshake with a first payload; both sides do this and
    // the simultaneous-initiation tie-break sorts it out.
    let first = ipv4_packet(own_ip, peer_ip, b"ping 0");
    for action in device.handle(
        demo_clock(now_ms()),
        Event::OutboundIp { packet: first },
        &mut rng,
    ) {
        if let Action::Send { destination, bytes } = action {
            send_data(&mux, destination, &bytes);
        }
    }

    loop {
        let now = now_ms();
        if Instant::now() >= deadline {
            return Err(DemoError::new("demo deadline expired"));
        }

        // Completion is role-aware: the rebinder proves success by still
        // receiving payloads on its new socket; the validator proves it by
        // committing the migration and carrying traffic afterwards; a peer
        // with no roaming in play just needs the tunnel and some payloads.
        let showcase_done = if options.rebind_ms.is_some() {
            // This peer owes a rebind: it is not done until the rebind has
            // happened and payloads still arrive on the new socket. Three
            // deliveries also give the validating peer time to finish its
            // own showcase before this side stops answering.
            rebound && delivered_after_migration >= 3
        } else if options.expect_roaming {
            migrations > 0 && delivered_after_migration >= 1
        } else {
            true
        };
        // Once this peer's own showcase is done it keeps serving traffic
        // for a linger period: the peer may still need our replies to finish
        // its half of the showcase.
        if showcase_done
            && established_at.is_some()
            && delivered_total >= 3
            && complete_at.is_none()
        {
            complete_at = Some(now + 2_500);
        }
        if options.auto_exit && complete_at.is_some_and(|at| now >= at) {
            say(label, "── demo complete ──");
            say(
                label,
                format!(
                    "established tunnel, {delivered_total} payloads delivered, \
                     {migrations} validated roaming event(s), \
                     {delivered_after_migration} payloads delivered after roaming"
                ),
            );
            return Ok(());
        }

        // The roaming showcase: close the socket and rebind a fresh one.
        // Everything the peer sees afterwards is exactly what a changed
        // public mapping looks like.
        if let (Some(established), Some(delay), false) =
            (established_at, options.rebind_ms, rebound)
        {
            if now >= established + delay {
                rebound = true;
                for local in mux.locals() {
                    mux.close(local);
                }
                let fresh = mux.bind(SocketAddr::new(bound.ip(), 0))?;
                say(
                    label,
                    format!(
                        "◇ roaming showcase: socket rebound {bound} -> {fresh}; \
                         traffic now leaves from a new tuple"
                    ),
                );
                // This side knows it moved; rotate its direction-specific
                // path view so freshness probes leave from the new socket.
                path = SelectedPathDriver::new(
                    &suite,
                    Arc::clone(&path_key),
                    reach_role,
                    fresh,
                    selected_remote,
                    now,
                )
                .map_err(|err| DemoError::new(format!("path rotation failed: {err}")))?;
            }
        }

        // Periodic demo payload, once a second after establishment.
        if established_at.is_some() && now >= last_ping_ms + 1_000 {
            last_ping_ms = now;
            ping_counter += 1;
            let text = format!("ping {ping_counter}");
            let packet = ipv4_packet(own_ip, peer_ip, text.as_bytes());
            for action in device.handle(demo_clock(now), Event::OutboundIp { packet }, &mut rng) {
                if let Action::Send { destination, bytes } = action {
                    send_data(&mux, destination, &bytes);
                }
            }
        }

        // Tunnel timers at a 100ms cadence.
        if now >= last_tick_ms + 100 {
            last_tick_ms = now;
            for action in device.handle(demo_clock(now), Event::Tick, &mut rng) {
                if let Action::Send { destination, bytes } = action {
                    send_data(&mux, destination, &bytes);
                }
            }
        }

        // Selected-path driver timers: freshness, migration retransmission.
        let timed = path
            .poll(&mut rng, now)
            .map_err(|err| DemoError::new(format!("selected-path poll failed: {err}")))?;
        for action in timed {
            apply_selected_action(&mux, label, action);
        }

        // Inbound, bounded by the next protocol wake.
        let wake = path.next_wake_ms().unwrap_or(now + 100);
        let wait = wake.saturating_sub(now).clamp(5, 100);
        let Some(datagram) = mux.recv_timeout(Duration::from_millis(wait)) else {
            continue;
        };
        let now = now_ms();

        if datagram.bytes.len() == PATH_PROBE_LEN && datagram.bytes.starts_with(b"VRP2") {
            // Exact-path control traffic.
            let actions = path
                .on_datagram(datagram.local, datagram.remote, &datagram.bytes, now)
                .map_err(|err| DemoError::new(format!("probe input failed: {err}")))?;
            let mut commit: Option<(u64, SocketAddr, SocketAddr, bool)> = None;
            for action in actions {
                if let SelectedPathAction::MigrationSucceeded {
                    epoch,
                    local,
                    remote,
                    port_only,
                } = action
                {
                    commit = Some((epoch, local, remote, port_only));
                } else {
                    apply_selected_action(&mux, label, action);
                }
            }
            if let Some((epoch, local, remote, port_only)) = commit {
                migrations += 1;
                say(
                    label,
                    format!(
                        "✓ roaming validated: epoch {epoch}, path {local} <-> {remote}{}",
                        if port_only {
                            " (port-only rebinding)"
                        } else {
                            ""
                        }
                    ),
                );
                if let Some(peer) = the_peer {
                    let _ = device.handle(
                        demo_clock(now),
                        Event::EndpointValidated {
                            peer,
                            source: remote,
                        },
                        &mut rng,
                    );
                    say(label, "validated endpoint committed into tunnel");
                }
            }
            continue;
        }

        // Tunnel traffic.
        let actions = device.handle(
            demo_clock(now),
            Event::Datagram {
                source: datagram.remote,
                local: datagram.local,
                bytes: datagram.bytes,
            },
            &mut rng,
        );
        for action in actions {
            match action {
                Action::Send { destination, bytes } => {
                    send_data(&mux, destination, &bytes);
                }
                Action::Established { peer, epoch, .. } => {
                    the_peer = Some(peer);
                    if established_at.is_none() {
                        established_at = Some(now_ms());
                        say(
                            label,
                            format!("tunnel session established with {peer} (epoch {epoch})"),
                        );
                    }
                }
                Action::Deliver { packet } => {
                    delivered_total += 1;
                    if migrations > 0 || rebound {
                        delivered_after_migration += 1;
                    }
                    if let Some(text) = payload_text(&packet) {
                        say(label, format!("delivered: {text}"));
                    }
                }
                Action::EndpointValidationRequired {
                    peer,
                    source,
                    local,
                    bytes_received,
                } => {
                    the_peer = Some(peer);
                    say(
                        label,
                        format!(
                            "roaming trigger: authenticated traffic from {source} on local {local}"
                        ),
                    );
                    let triggered = path
                        .observe_authenticated_remote(local, source, bytes_received, &mut rng, now)
                        .map_err(|err| {
                            DemoError::new(format!("migration trigger failed: {err}"))
                        })?;
                    let mut commit: Option<(u64, SocketAddr, SocketAddr, bool)> = None;
                    for selected_action in triggered {
                        if let SelectedPathAction::MigrationSucceeded {
                            epoch,
                            local,
                            remote,
                            port_only,
                        } = selected_action
                        {
                            commit = Some((epoch, local, remote, port_only));
                        } else {
                            apply_selected_action(&mux, label, selected_action);
                        }
                    }
                    if let Some((epoch, local, remote, port_only)) = commit {
                        migrations += 1;
                        say(
                            label,
                            format!(
                                "✓ roaming validated: epoch {epoch}, path {local} <-> {remote}{}",
                                if port_only {
                                    " (port-only rebinding)"
                                } else {
                                    ""
                                }
                            ),
                        );
                        let _ = device.handle(
                            demo_clock(now),
                            Event::EndpointValidated {
                                peer,
                                source: remote,
                            },
                            &mut rng,
                        );
                        say(label, "validated endpoint committed into tunnel");
                    }
                }
                Action::Refused { peer, .. } => {
                    say(label, format!("handshake refused for {peer}"));
                }
                _ => {}
            }
        }
    }
}

fn apply_path_action(
    mux: &Mux,
    label: &str,
    action: PathDriverAction,
    selected: &mut Option<(SocketAddr, SocketAddr)>,
    no_direct_path: &mut bool,
) {
    match action {
        PathDriverAction::SendProbe {
            local,
            remote,
            bytes,
            ..
        } => {
            mux.send_to(local, remote, &bytes);
        }
        PathDriverAction::ProbeSuppressed { remote, .. } => {
            say(
                label,
                format!("probe to {remote} suppressed by anti-amplification budget"),
            );
        }
        PathDriverAction::Selected { local, remote, .. } => {
            *selected = Some((local, remote));
        }
        PathDriverAction::NoDirectPath => {
            *no_direct_path = true;
        }
        _ => {}
    }
}

/// Apply the non-committing selected-path actions. `MigrationSucceeded` is
/// handled at the call site because it must also commit into the tunnel.
fn apply_selected_action(mux: &Mux, label: &str, action: SelectedPathAction) {
    match action {
        SelectedPathAction::SendProbe {
            local,
            remote,
            bytes,
            ..
        } => {
            if !mux.send_to(local, remote, &bytes) {
                say(
                    label,
                    format!("probe for {remote} dropped: socket {local} is gone"),
                );
            }
        }
        SelectedPathAction::MigrationFailed { remote } => {
            say(
                label,
                format!("roaming validation failed for {remote}; prior path retained"),
            );
        }
        SelectedPathAction::ProbeSuppressed { remote } => {
            say(
                label,
                format!("roaming probe to {remote} suppressed by byte ceiling"),
            );
        }
        SelectedPathAction::ConsentExpired => {
            say(
                label,
                "consent expired: ordinary traffic should pause pending fresh validation",
            );
        }
        _ => {}
    }
}

/// Tunnel sends name only a destination. This demo host has exactly one data
/// socket at a time, so sends leave through it; exact-tuple discipline lives
/// in receive metadata and probe routing instead.
fn send_data(mux: &Mux, destination: SocketAddr, bytes: &[u8]) {
    if let Some(local) = mux.locals().first().copied() {
        mux.send_to(local, destination, bytes);
    }
}

/// The host's primary IPv4, discovered by asking the kernel which source
/// address it would use toward a distant peer. UDP connect sends nothing, so
/// this works offline. Reach rejects loopback candidates by design — they are
/// meaningless to any remote peer — so even loopback demo mode must use the
/// machine's real interface address; packets a host sends to its own address
/// are delivered locally anyway.
fn primary_ipv4() -> std::net::IpAddr {
    let probe = std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)));
    if let Ok(socket) = probe {
        if socket
            .connect(SocketAddr::from(([192, 0, 2, 1], 80)))
            .is_ok()
        {
            if let Ok(local) = socket.local_addr() {
                if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                    return local.ip();
                }
            }
        }
    }
    std::net::IpAddr::from([127, 0, 0, 1])
}

fn demo_clock(now_ms: u64) -> Clock {
    Clock::new(now_ms, Tai64n::from_unix(unix_secs(), 0))
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A minimal IPv4 packet carrying demo payload bytes.
///
/// The demo does not need a kernel stack: both ends are demo processes, so a
/// custom protocol number (0xFD) plus the two addresses is the whole format.
fn ipv4_packet(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 0xfd;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..].copy_from_slice(payload);
    packet
}

fn payload_text(packet: &[u8]) -> Option<String> {
    if packet.len() > 20 && packet[9] == 0xfd {
        Some(String::from_utf8_lossy(&packet[20..]).into_owned())
    } else {
        None
    }
}

fn abbreviate(line: &str) -> String {
    if line.len() > 32 {
        format!("{}…", &line[..32])
    } else {
        line.to_string()
    }
}
