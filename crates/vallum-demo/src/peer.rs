// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! The reference host: one complete Vallum peer, composed exactly the way a
//! downstream integrator would compose it.
//!
//! Phases: pairing over rendezvous or copy-paste, direct-path validation over
//! real UDP, then a tunnel session with consent freshness and validated
//! roaming. Nothing here touches library internals; every building block is
//! the public sans-IO API a product would use. `run` is the table of
//! contents; the session mechanics live in [`Session`].

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vallum_protocol::reach::{
    candidate_pair_id, compile_allowed_ips, derive_phrase_slot, epoch_window, generate_phrase,
    ordered_candidate_pairs, parse_phrase, CandidateEgressPolicy, PathChecklist,
    PathChecklistStatus, PathDriverAction, PathProbeDriver, ReachCandidate, ReachRole,
    SelectedPathAction, SelectedPathDriver, PATH_PROBE_LEN,
};
use vallum_protocol::tunnel::{Action, Clock, Device, Event, PeerConfig, PeerId};
use vallum_protocol::{
    CryptoSuite, OsRng, PeerIdentity, Prefix, Randomness, SharedSecret, StaticIdentity, Suite,
    Tai64n,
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
    /// Zero-server direct same-LAN pairing instead of rendezvous.
    pub lan: bool,
    /// Copy-paste transport instead of rendezvous.
    pub copy_paste: bool,
    /// Probe only plausibly global peer candidates (ADR-0070 strict posture).
    pub strict_egress: bool,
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
            lan: args.lan,
            copy_paste: args.copy_paste,
            strict_egress: args.strict_egress,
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
///
/// This function is deliberately a table of contents: identity, pairing,
/// human confirmation, direct-path validation, session construction, then
/// the session event loop. The mechanics of each phase live below it.
pub fn run(role: PeerRole, options: PeerOptions) -> Result<(), DemoError> {
    let label = options.label.as_str();
    let suite = Suite::preferred();
    let mut rng = OsRng::new();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(options.bench_ms);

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
    } else if options.lan {
        Transport::Lan
    } else {
        let server = options.rendezvous.ok_or_else(|| {
            DemoError::new("pairing needs --rendezvous <addr>, --lan, or --copy-paste")
        })?;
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

    // ── direct-path validation ──────────────────────────────────
    let egress_policy = if options.strict_egress {
        CandidateEgressPolicy::GlobalOnly
    } else {
        CandidateEgressPolicy::Allow
    };
    let (selected_local, selected_remote) = validate_direct_path(
        &suite,
        &mux,
        label,
        outcome.role,
        &candidates,
        &outcome.peer_candidates,
        egress_policy,
        &outcome.path_key,
        bound,
        start,
        deadline,
        &mut rng,
    )?;

    // ── session construction and event loop ─────────────────────
    let mut session = Session::new(
        &suite,
        identity,
        mux,
        &options,
        &outcome,
        selected_local,
        selected_remote,
        start,
        &mut rng,
    )?;
    session.run(&mut rng, &options, start, deadline)
}

/// Drive the VRP2 checklist until a pair is selected or validation fails.
#[allow(clippy::too_many_arguments)]
fn validate_direct_path(
    suite: &dyn CryptoSuite,
    mux: &Mux,
    label: &str,
    reach_role: ReachRole,
    own_candidates: &[ReachCandidate],
    peer_candidates: &[ReachCandidate],
    egress_policy: CandidateEgressPolicy,
    path_key: &[u8; 32],
    bound: SocketAddr,
    start: Instant,
    deadline: Instant,
    rng: &mut dyn Randomness,
) -> Result<(SocketAddr, SocketAddr), DemoError> {
    // ADR-0070: egress scope policy applies to the peer's advertised set at
    // the ingestion boundary, before any probe destination is derived from
    // it. Our own candidates are self-configured and never filtered.
    let peer_candidates = egress_policy.filter(peer_candidates);
    if peer_candidates.is_empty() {
        say(
            label,
            "egress policy dropped every peer candidate; no direct path is possible",
        );
    }
    let (offerer_candidates, joiner_candidates) = match reach_role {
        ReachRole::Offerer => (own_candidates.to_vec(), peer_candidates.clone()),
        ReachRole::Joiner => (peer_candidates, own_candidates.to_vec()),
    };
    let pairs = ordered_candidate_pairs(&offerer_candidates, &joiner_candidates)
        .map_err(|err| DemoError::new(format!("candidate pairing failed: {err}")))?;
    let mut pair_ids = Vec::with_capacity(pairs.len());
    let mut local_bases = Vec::with_capacity(pairs.len());
    for pair in &pairs {
        pair_ids.push(
            candidate_pair_id(suite, pair)
                .map_err(|err| DemoError::new(format!("pair identifier failed: {err}")))?,
        );
        // One local candidate in this demo, so every pair probes from the
        // same base socket. A multi-interface host would look the base up
        // per pair through its LocalReachCandidate inventory.
        local_bases.push(bound);
    }
    let checklist = PathChecklist::new(reach_role, pairs, pair_ids, local_bases)
        .map_err(|err| DemoError::new(format!("checklist construction failed: {err}")))?;
    let path_key = Arc::new(SharedSecret::new(*path_key));
    let mut path_driver = PathProbeDriver::new(suite, path_key, checklist)
        .map_err(|err| DemoError::new(format!("path driver construction failed: {err}")))?;

    say(label, "validating direct path candidates...");
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut selected: Option<(SocketAddr, SocketAddr)> = None;
    let mut no_direct_path = false;
    for action in path_driver
        .start(rng, now_ms())
        .map_err(|err| DemoError::new(format!("path validation start failed: {err}")))?
    {
        apply_path_action(mux, label, action, &mut selected, &mut no_direct_path);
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
                    rng,
                    now_ms(),
                )
                .map_err(|err| DemoError::new(format!("path validation input failed: {err}")))?;
            for action in actions {
                apply_path_action(mux, label, action, &mut selected, &mut no_direct_path);
            }
        }
        let actions = path_driver
            .poll(rng, now_ms())
            .map_err(|err| DemoError::new(format!("path validation poll failed: {err}")))?;
        for action in actions {
            apply_path_action(mux, label, action, &mut selected, &mut no_direct_path);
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
    Ok((selected_local, selected_remote))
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

/// One running tunnel session: the tunnel device, the selected-path driver,
/// the sockets, and the showcase bookkeeping. Methods are the event-loop
/// verbs; the loop itself reads as one line per verb.
struct Session<'a> {
    suite: &'a dyn CryptoSuite,
    device: Device,
    path: SelectedPathDriver<'a>,
    path_key: Arc<SharedSecret>,
    role: ReachRole,
    mux: Mux,
    label: String,
    peer: PeerId,
    /// The authoritative local data socket. Tunnel sends name only a
    /// destination, so exact-source discipline is the host's job — this is
    /// the field that keeps it honest even if more sockets ever appear.
    data_socket: SocketAddr,
    remote: SocketAddr,
    own_ip: [u8; 4],
    peer_ip: [u8; 4],
    established_at: Option<u64>,
    rebound: bool,
    migrations: u32,
    delivered_total: u32,
    delivered_after_migration: u32,
    complete_at: Option<u64>,
    ping_counter: u32,
    last_ping_ms: u64,
    last_tick_ms: u64,
    /// Consent expiry pauses ordinary outbound traffic until a revalidation
    /// probe on the same exact tuple restores it (RFC 7675 fail-closed).
    consent_paused: bool,
}

impl<'a> Session<'a> {
    /// Build the tunnel device and selected-path driver from a confirmed
    /// pairing outcome and a validated path.
    #[allow(clippy::too_many_arguments)]
    fn new(
        suite: &'a Suite,
        identity: StaticIdentity,
        mux: Mux,
        options: &PeerOptions,
        outcome: &vallum_protocol::reach::ReachOutcome,
        selected_local: SocketAddr,
        selected_remote: SocketAddr,
        start: Instant,
        rng: &mut dyn Randomness,
    ) -> Result<Self, DemoError> {
        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let path_key = Arc::new(SharedSecret::new(outcome.path_key));
        let path = SelectedPathDriver::new(
            suite,
            Arc::clone(&path_key),
            outcome.role,
            selected_local,
            selected_remote,
            now,
        )
        .map_err(|err| DemoError::new(format!("selected-path driver failed: {err}")))?;

        let (peer_suite, peer_identity) = PeerIdentity::from_public_line(&outcome.peer_public_line)
            .map_err(|err| DemoError::new(format!("peer public line malformed: {err}")))?;
        if peer_suite != outcome.suite_id {
            return Err(DemoError::new(
                "peer suite changed between pairing and identity",
            ));
        }
        let is_offerer = outcome.role == ReachRole::Offerer;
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
        let device = Device::new(suite.into_arc(), identity, vec![peer_config], rng, now)
            .map_err(|err| DemoError::new(format!("tunnel configuration failed: {err}")))?;
        // The peer identifier is knowable at construction: the demo configures
        // exactly one peer, so there is nothing to capture from later actions.
        let peer = device
            .peers()
            .next()
            .map(|(id, _)| id)
            .ok_or_else(|| DemoError::new("tunnel accepted no peers"))?;

        let (own_ip, peer_ip) = if is_offerer {
            ([10, 99, 0, 1], [10, 99, 0, 2])
        } else {
            ([10, 99, 0, 2], [10, 99, 0, 1])
        };

        Ok(Self {
            suite,
            device,
            path,
            path_key,
            role: outcome.role,
            mux,
            label: options.label.clone(),
            peer,
            data_socket: selected_local,
            remote: selected_remote,
            own_ip,
            peer_ip,
            established_at: None,
            rebound: false,
            migrations: 0,
            delivered_total: 0,
            delivered_after_migration: 0,
            complete_at: None,
            ping_counter: 0,
            last_ping_ms: 0,
            last_tick_ms: 0,
            consent_paused: false,
        })
    }

    fn say(&self, message: impl AsRef<str>) {
        say(&self.label, message);
    }

    /// Tunnel sends name only a destination; the source is always the one
    /// authoritative data socket.
    fn send_data(&self, destination: SocketAddr, bytes: &[u8]) {
        self.mux.send_to(self.data_socket, destination, bytes);
    }

    /// Handle the `Send` half of a batch of tunnel actions. Used for timer
    /// and outbound-payload batches, where sends are the only effect.
    fn drain_sends(&self, actions: Vec<Action>) {
        for action in actions {
            if let Action::Send { destination, bytes } = action {
                self.send_data(destination, &bytes);
            }
        }
    }

    /// The one and only path by which a migrated endpoint may be committed:
    /// migration success first, tunnel commit second, in that order. Written
    /// once here because every integrator must get it exactly right.
    #[allow(clippy::too_many_arguments)]
    fn commit_migration(
        &mut self,
        epoch: u64,
        local: SocketAddr,
        remote: SocketAddr,
        port_only: bool,
        now: u64,
        rng: &mut dyn Randomness,
    ) {
        self.migrations += 1;
        self.remote = remote;
        self.say(format!(
            "✓ roaming validated: epoch {epoch}, path {local} <-> {remote}{}",
            if port_only {
                " (port-only rebinding)"
            } else {
                ""
            }
        ));
        let actions = self.device.handle(
            demo_clock(now),
            Event::EndpointValidated {
                peer: self.peer,
                local,
                source: remote,
            },
            rng,
        );
        self.drain_sends(actions);
        // Migration success rebuilt the consent context on the new path.
        self.consent_paused = false;
        self.say("validated endpoint committed into tunnel");
    }

    /// Apply the non-committing selected-path actions.
    fn apply_selected(&mut self, action: SelectedPathAction, now: u64) {
        match action {
            SelectedPathAction::SendProbe {
                local,
                remote,
                bytes,
                ..
            } => {
                if !self.mux.send_to(local, remote, &bytes) {
                    self.say(format!(
                        "probe for {remote} dropped: socket {local} is gone"
                    ));
                }
            }
            SelectedPathAction::MigrationFailed { remote } => {
                self.say(format!(
                    "roaming validation failed for {remote}; prior path retained"
                ));
            }
            SelectedPathAction::ProbeSuppressed { remote } => {
                self.say(format!(
                    "roaming probe to {remote} suppressed by byte ceiling"
                ));
            }
            SelectedPathAction::ConsentExpired => {
                // Fail closed: stop ordinary data, then probe the same exact
                // tuple. A NAT mapping may have been re-created or the peer
                // briefly unreachable; expiry alone does not prove the path
                // is gone. Traffic resumes only on ConsentRestored.
                self.consent_paused = true;
                self.path.set_data_active(false);
                self.path.begin_consent_revalidation(now);
                self.say("consent expired: ordinary traffic paused; revalidating the same path");
            }
            SelectedPathAction::ConsentRestored => {
                self.consent_paused = false;
                self.path.set_data_active(true);
                self.say("consent restored on the same path: ordinary traffic resumed");
            }
            _ => {}
        }
    }

    /// Handle one exact-path control datagram.
    fn handle_probe(
        &mut self,
        datagram: &crate::mux::Datagram,
        now: u64,
        rng: &mut dyn Randomness,
    ) -> Result<(), DemoError> {
        let actions = self
            .path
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
                self.apply_selected(action, now);
            }
        }
        if let Some((epoch, local, remote, port_only)) = commit {
            self.commit_migration(epoch, local, remote, port_only, now, rng);
        }
        Ok(())
    }

    /// Handle one tunnel datagram and the actions it produces.
    fn handle_tunnel(
        &mut self,
        datagram: crate::mux::Datagram,
        now: u64,
        rng: &mut dyn Randomness,
    ) -> Result<(), DemoError> {
        let actions = self.device.handle(
            demo_clock(now),
            Event::Datagram {
                source: datagram.remote,
                local: datagram.local,
                bytes: datagram.bytes,
            },
            rng,
        );
        for action in actions {
            match action {
                Action::Send { destination, bytes } => {
                    self.send_data(destination, &bytes);
                }
                Action::Established { peer, epoch, .. } => {
                    if self.established_at.is_none() {
                        self.established_at = Some(now);
                        self.say(format!(
                            "tunnel session established with {peer} (epoch {epoch})"
                        ));
                    }
                }
                Action::Deliver { packet } => {
                    self.delivered_total += 1;
                    if self.migrations > 0 || self.rebound {
                        self.delivered_after_migration += 1;
                    }
                    if let Some(text) = payload_text(&packet) {
                        self.say(format!("delivered: {text}"));
                    }
                }
                Action::EndpointValidationRequired {
                    source,
                    local,
                    bytes_received,
                    ..
                } => {
                    self.say(format!(
                        "roaming trigger: authenticated traffic from {source} on local {local}"
                    ));
                    let triggered = self
                        .path
                        .observe_authenticated_remote(local, source, bytes_received, rng, now)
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
                            self.apply_selected(selected_action, now);
                        }
                    }
                    if let Some((epoch, local, remote, port_only)) = commit {
                        self.commit_migration(epoch, local, remote, port_only, now, rng);
                    }
                }
                Action::Refused { peer, .. } => {
                    self.say(format!("handshake refused for {peer}"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The roaming showcase: close the data socket and rebind a fresh one.
    /// Everything the peer sees afterwards is exactly what a changed public
    /// mapping looks like.
    fn rebind_showcase(&mut self, now: u64) -> Result<(), DemoError> {
        self.rebound = true;
        let previous = self.data_socket;
        self.mux.close(previous);
        let fresh = self.mux.bind(SocketAddr::new(previous.ip(), 0))?;
        self.data_socket = fresh;
        self.say(format!(
            "◇ roaming showcase: socket rebound {previous} -> {fresh}; \
             traffic now leaves from a new tuple"
        ));
        // This side knows it moved; rotate its direction-specific path view
        // so freshness probes leave from the new socket.
        self.path = SelectedPathDriver::new(
            self.suite,
            Arc::clone(&self.path_key),
            self.role,
            fresh,
            self.remote,
            now,
        )
        .map_err(|err| DemoError::new(format!("path rotation failed: {err}")))?;
        // A rotated path starts a fresh consent context: nothing is paused.
        self.consent_paused = false;
        Ok(())
    }

    /// Role-aware completion: the rebinder proves success by still receiving
    /// payloads on its new socket; the validator by committing the migration
    /// and carrying traffic afterwards; a peer with no roaming in play just
    /// needs the tunnel and some payloads.
    fn showcase_done(&self, rebind_armed: bool, expect_roaming: bool) -> bool {
        if rebind_armed {
            // Three deliveries also give the validating peer time to finish
            // its own showcase before this side stops answering.
            self.rebound && self.delivered_after_migration >= 3
        } else if expect_roaming {
            self.migrations > 0 && self.delivered_after_migration >= 1
        } else {
            true
        }
    }

    /// The session event loop. One iteration: maybe finish, maybe roam,
    /// maybe ping, run timers, handle at most one inbound datagram.
    fn run(
        &mut self,
        rng: &mut dyn Randomness,
        options: &PeerOptions,
        start: Instant,
        deadline: Instant,
    ) -> Result<(), DemoError> {
        self.say("starting tunnel session; demo payloads flow once established");
        self.path.set_data_active(true);

        let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Kickstart the handshake with a first payload; both sides do this
        // and the simultaneous-initiation tie-break sorts it out.
        let first = ipv4_packet(self.own_ip, self.peer_ip, b"ping 0");
        let actions = self.device.handle(
            demo_clock(now_ms()),
            Event::OutboundIp { packet: first },
            rng,
        );
        self.drain_sends(actions);

        loop {
            let now = now_ms();
            if Instant::now() >= deadline {
                return Err(DemoError::new("demo deadline expired"));
            }

            // Once this peer's own showcase is done it keeps serving traffic
            // for a linger period: the peer may still need our replies to
            // finish its half of the showcase.
            if self.showcase_done(options.rebind_ms.is_some(), options.expect_roaming)
                && self.established_at.is_some()
                && self.delivered_total >= 3
                && self.complete_at.is_none()
            {
                self.complete_at = Some(now + 2_500);
            }
            if options.auto_exit && self.complete_at.is_some_and(|at| now >= at) {
                self.say("── demo complete ──");
                self.say(format!(
                    "established tunnel, {} payloads delivered, \
                     {} validated roaming event(s), \
                     {} payloads delivered after roaming",
                    self.delivered_total, self.migrations, self.delivered_after_migration
                ));
                if let Some(stats) = self.device.stats(self.peer) {
                    let probe = self.path.probe_stats();
                    let rtt = probe
                        .smoothed_rtt_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "none".into());
                    let inbound = stats.inbound_counter_gap_loss_estimate;
                    let inbound_loss = inbound
                        .estimated_loss_ppm
                        .map(|ppm| format!("{ppm} ppm"))
                        .unwrap_or_else(|| "no resolved traffic".into());
                    self.say(format!(
                        "telemetry: {} tx / {} rx bytes, current window {} sent / {} opened, \
                         previous window {} sent / {} opened, \
                         consent probes {} sent / {} answered / {} retired, smoothed probe RTT {rtt}, \
                         inbound counter-gap estimate {inbound_loss} \
                         ({} aged-out / {} authenticated, {} unresolved)",
                        stats.tx_bytes,
                        stats.rx_bytes,
                        stats.window_current_sent,
                        stats.window_current_received,
                        stats.window_last_sent,
                        stats.window_last_received,
                        probe.challenges_sent,
                        probe.responses_received,
                        probe.retired_unanswered,
                        inbound.aged_out_gaps,
                        inbound.authenticated_received,
                        inbound.unresolved_counter_gaps,
                    ));
                }
                return Ok(());
            }

            if let (Some(established), Some(delay), false) =
                (self.established_at, options.rebind_ms, self.rebound)
            {
                if now >= established + delay {
                    self.rebind_showcase(now)?;
                }
            }

            // Periodic demo payload, once a second after establishment.
            // Consent expiry pauses ordinary data until revalidation restores
            // it — the demo must fail closed exactly like a real host.
            if self.established_at.is_some()
                && !self.consent_paused
                && now >= self.last_ping_ms + 1_000
            {
                self.last_ping_ms = now;
                self.ping_counter += 1;
                let text = format!("ping {}", self.ping_counter);
                let packet = ipv4_packet(self.own_ip, self.peer_ip, text.as_bytes());
                let actions =
                    self.device
                        .handle(demo_clock(now), Event::OutboundIp { packet }, rng);
                self.drain_sends(actions);
            }

            // Tunnel timers at a 100ms cadence.
            if now >= self.last_tick_ms + 100 {
                self.last_tick_ms = now;
                let actions = self.device.handle(demo_clock(now), Event::Tick, rng);
                self.drain_sends(actions);
            }

            // Selected-path driver timers: freshness, migration retransmission.
            let timed = self
                .path
                .poll(rng, now)
                .map_err(|err| DemoError::new(format!("selected-path poll failed: {err}")))?;
            for action in timed {
                self.apply_selected(action, now);
            }

            // Inbound, bounded by the next protocol wake.
            let wake = self.path.next_wake_ms().unwrap_or(now + 100);
            let wait = wake.saturating_sub(now).clamp(5, 100);
            let Some(datagram) = self.mux.recv_timeout(Duration::from_millis(wait)) else {
                continue;
            };
            let now = now_ms();

            if datagram.bytes.len() == PATH_PROBE_LEN && datagram.bytes.starts_with(b"VRP2") {
                self.handle_probe(&datagram, now, rng)?;
            } else {
                self.handle_tunnel(datagram, now, rng)?;
            }
        }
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
