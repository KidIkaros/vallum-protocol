// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO consent freshness for one selected exact path.
//!
//! Consent freshness is deliberately separate from initial candidate validation
//! and from NAT keepalive. It tracks authenticated request/response liveness on
//! the selected exact tuple using domain-separated exact-path `VRP2` probes.
//! This module owns no socket, clock, randomness source, or wire encoder.

use std::collections::VecDeque;
use std::net::SocketAddr;

use vallum_crypto::{CryptoSuite, Randomness};

use crate::path::ReachRole;
use crate::probe::{exact_path_id, PathProbe, PathProbeKind, PATH_PROBE_TRANSACTION_LEN};
use crate::ReachError;

/// Default consent lifetime after the latest valid authenticated response.
pub const CONSENT_EXPIRY_MS: u64 = 30_000;
/// Default minimum randomized freshness-challenge interval.
pub const MIN_CONSENT_REFRESH_MS: u64 = 4_000;
/// Default maximum randomized freshness-challenge interval.
pub const MAX_CONSENT_REFRESH_MS: u64 = 6_000;

/// Local timing policy for consent freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentConfig {
    /// Consent lifetime after the latest valid authenticated response.
    pub expiry_ms: u64,
    /// Minimum randomized challenge interval.
    pub min_refresh_ms: u64,
    /// Maximum randomized challenge interval.
    pub max_refresh_ms: u64,
    /// Maximum simultaneously unanswered freshness transactions retained.
    /// When full, the oldest transaction is retired so a burst of losses cannot
    /// permanently stop fresh challenges while consent remains active.
    pub max_outstanding: usize,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            expiry_ms: CONSENT_EXPIRY_MS,
            min_refresh_ms: MIN_CONSENT_REFRESH_MS,
            max_refresh_ms: MAX_CONSENT_REFRESH_MS,
            max_outstanding: 8,
        }
    }
}

impl ConsentConfig {
    fn validate(self) -> Result<Self, ReachError> {
        if self.expiry_ms == 0
            || self.min_refresh_ms == 0
            || self.max_refresh_ms < self.min_refresh_ms
            || self.max_outstanding == 0
            || self.expiry_ms <= self.max_refresh_ms
        {
            return Err(ReachError::WireFormat(
                "invalid consent timing configuration",
            ));
        }
        Ok(self)
    }
}

/// High-level consent state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentStatus {
    /// The latest valid authenticated response is still inside the consent lifetime.
    Active,
    /// Consent expired; this exact validation context must not resume without fresh validation.
    Expired,
}

/// By-value inspection snapshot for one consent-freshness context.
///
/// The snapshot is diagnostic state only: it contains no transaction
/// identifiers and does not mutate or drive the underlying state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConsentInspection {
    /// Consent state evaluated at the caller-supplied inspection time.
    pub status: ConsentStatus,
    /// Time at which the latest consent state expires.
    pub expires_at_ms: u64,
    /// Number of unanswered freshness challenges currently retained.
    pub outstanding_challenges: usize,
    /// Next scheduled freshness challenge time, if one is scheduled.
    pub next_challenge_ms: Option<u64>,
    /// Whether ordinary application data is currently marked active.
    pub data_active: bool,
}

/// Probe-scoped telemetry for consent freshness.
///
/// These measurements describe only fixed-size authenticated control probes.
/// They are not data-plane loss, throughput, MTU, or strict network-only RTT:
/// the sans-I/O emission time can include host dispatch delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ConsentProbeStats {
    /// Freshness challenges emitted for the host to send.
    pub challenges_sent: u64,
    /// Valid responses consumed for outstanding challenges.
    pub responses_received: u64,
    /// Outstanding challenges retired without a valid response.
    pub retired_unanswered: u64,
    /// RTT of the most recent valid consent response, in milliseconds.
    pub last_rtt_ms: Option<u64>,
    /// Smoothed probe RTT estimate, in milliseconds.
    pub smoothed_rtt_ms: Option<u64>,
    /// Probe RTT variation estimate, in milliseconds.
    pub rttvar_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutstandingChallenge {
    transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
    sent_ms: u64,
}

/// Action emitted by the consent-freshness state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentAction {
    /// Send a freshness probe from `local` to `remote`.
    SendProbe {
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Exact local selected socket.
        local: SocketAddr,
        /// Exact remote selected socket.
        remote: SocketAddr,
    },
    /// Consent expired at the current time.
    ConsentExpired,
    /// A revalidation probe on the same exact tuple restored expired consent.
    ConsentRestored,
}

/// Sans-IO consent freshness state for one selected exact path.
///
/// Endpoint order is stored in exchange roles so endpoint orientation remains
/// unambiguous, while exact-path identifiers are computed in the challenger's
/// local/remote perspective and are direction-specific. Inbound challenges are
/// not answered here; the rate-limited migration echo responder handles them so
/// freshness cannot become an unbounded response oracle.
#[derive(Debug, Clone)]
pub struct ConsentFreshness {
    config: ConsentConfig,
    local_role: ReachRole,
    offerer: SocketAddr,
    joiner: SocketAddr,
    exact_id: [u8; 16],
    consent_expires_at_ms: u64,
    last_now_ms: u64,
    next_challenge_ms: Option<u64>,
    outstanding: Vec<OutstandingChallenge>,
    used_transactions: VecDeque<[u8; PATH_PROBE_TRANSACTION_LEN]>,
    probe_stats: ConsentProbeStats,
    data_active: bool,
    expired: bool,
    expiry_announced: bool,
    revalidating: bool,
}

impl ConsentFreshness {
    /// Construct consent state for a newly selected path.
    ///
    /// Transaction reuse detection is bounded to the 64 most recent freshness
    /// transactions; correct 128-bit random generation makes collisions
    /// cryptographically negligible while keeping long-lived paths memory-bounded.
    ///
    /// `offerer` and `joiner` are the exact endpoint tuples in exchange-role
    /// order, not local/remote order. Selection itself establishes initial
    /// consent until `now_ms + config.expiry_ms`.
    pub fn new(
        suite: &dyn CryptoSuite,
        epoch: u64,
        local_role: ReachRole,
        offerer: SocketAddr,
        joiner: SocketAddr,
        now_ms: u64,
    ) -> Result<Self, ReachError> {
        Self::with_config(
            suite,
            epoch,
            local_role,
            offerer,
            joiner,
            now_ms,
            ConsentConfig::default(),
        )
    }

    /// Construct consent state from a selected path in local/remote perspective.
    ///
    /// This helper performs the required exchange-role endpoint ordering for
    /// endpoint tracking. Exact-path identifiers remain direction-specific:
    /// peers are not required or generally able to derive the same identifier.
    pub fn for_selected(
        suite: &dyn CryptoSuite,
        epoch: u64,
        local_role: ReachRole,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> Result<Self, ReachError> {
        Self::for_selected_with_config(
            suite,
            epoch,
            local_role,
            local,
            remote,
            now_ms,
            ConsentConfig::default(),
        )
    }

    /// Construct consent state from a selected path with explicit timing policy.
    pub fn for_selected_with_config(
        suite: &dyn CryptoSuite,
        epoch: u64,
        local_role: ReachRole,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
        config: ConsentConfig,
    ) -> Result<Self, ReachError> {
        let (offerer, joiner) = match local_role {
            ReachRole::Offerer => (local, remote),
            ReachRole::Joiner => (remote, local),
        };
        Self::with_config(suite, epoch, local_role, offerer, joiner, now_ms, config)
    }

    /// Construct consent state with explicit timing policy.
    pub fn with_config(
        suite: &dyn CryptoSuite,
        epoch: u64,
        local_role: ReachRole,
        offerer: SocketAddr,
        joiner: SocketAddr,
        now_ms: u64,
        config: ConsentConfig,
    ) -> Result<Self, ReachError> {
        let config = config.validate()?;
        let (local, remote) = match local_role {
            ReachRole::Offerer => (offerer, joiner),
            ReachRole::Joiner => (joiner, offerer),
        };
        let exact_id = exact_path_id(suite, epoch, local, remote)?;
        Ok(Self {
            config,
            local_role,
            offerer,
            joiner,
            exact_id,
            consent_expires_at_ms: now_ms.saturating_add(config.expiry_ms),
            last_now_ms: now_ms,
            next_challenge_ms: None,
            outstanding: Vec::new(),
            used_transactions: VecDeque::new(),
            probe_stats: ConsentProbeStats::default(),
            data_active: true,
            expired: false,
            expiry_announced: false,
            revalidating: false,
        })
    }

    /// Exchange role of the local peer.
    pub fn role(&self) -> ReachRole {
        self.local_role
    }

    /// Domain-separated exact-path identifier used by this freshness context.
    pub fn exact_id(&self) -> &[u8; 16] {
        &self.exact_id
    }

    /// Whether ordinary application data is active on this path.
    ///
    /// Freshness challenges are required only while data is active. Existing
    /// valid responses still renew consent while the path is inactive.
    ///
    /// During revalidation the challenge schedule is deliberately independent
    /// of `data_active` (see [`Self::begin_revalidation`]), so marking data
    /// inactive does not clear it: a host that pauses ordinary traffic on
    /// expiry must not be able to accidentally defer the very probes that
    /// could restore the path.
    pub fn set_data_active(&mut self, active: bool) {
        self.data_active = active;
        if !active && !self.revalidating {
            self.next_challenge_ms = None;
        }
    }

    /// Begin revalidating expired consent on the same exact tuple.
    ///
    /// Expiry is terminal for ordinary traffic but not necessarily for the
    /// path: a NAT mapping may have been re-created, or the peer may have
    /// been briefly unreachable. The host pauses ordinary data on
    /// [`ConsentAction::ConsentExpired`] and may call this to probe the same
    /// tuple again. Challenges resume immediately and are not gated on
    /// `data_active`; a valid response restores consent and emits
    /// [`ConsentAction::ConsentRestored`]. Returns `false` when consent is
    /// not expired (nothing to revalidate).
    ///
    /// # Termination contract
    ///
    /// The machine deliberately has no in-machine revalidation timeout:
    /// freshness state is per exact-path context, so revalidation ends in
    /// exactly three ways — a valid response restores consent, a migration or
    /// re-validation rotates the context (rebuilding this machine, which
    /// discards the revalidation state with it), or the host tears the
    /// session down. How long to wait before escalating to full path
    /// validation or teardown is deployment policy — a LAN mesh peer and a
    /// mobile peer warrant different patience — so the machine does not pick
    /// a number. The cost of waiting is bounded: one small unpredictable-transaction
    /// challenge per refresh interval on the dead tuple, and nothing else,
    /// since ordinary traffic stays paused. Hosts SHOULD bound their patience
    /// rather than revalidate forever.
    pub fn begin_revalidation(&mut self, now_ms: u64) -> bool {
        self.expire(now_ms);
        if !self.expired {
            return false;
        }
        self.revalidating = true;
        self.last_now_ms = now_ms;
        self.next_challenge_ms = Some(now_ms);
        true
    }

    /// Current consent status at `now_ms`.
    pub fn status(&self, now_ms: u64) -> ConsentStatus {
        if self.expired || now_ms >= self.consent_expires_at_ms {
            ConsentStatus::Expired
        } else {
            ConsentStatus::Active
        }
    }

    /// Time at which the latest consent state expires.
    pub fn consent_expires_at_ms(&self) -> u64 {
        self.consent_expires_at_ms
    }

    /// Probe-scoped telemetry for this freshness context.
    ///
    /// The counters are cumulative for this exact-path freshness context and do
    /// not mutate or drive the state machine.
    pub fn probe_stats(&self) -> ConsentProbeStats {
        self.probe_stats
    }

    /// Inspect the current consent state at `now_ms` without driving it.
    ///
    /// Expiry is time-derived: once the deadline has passed, the snapshot
    /// reports no outstanding or scheduled challenges even before `poll`
    /// discards that internal state and emits the expiry action.
    pub fn inspection(&self, now_ms: u64) -> ConsentInspection {
        let status = self.status(now_ms);
        let expired = status == ConsentStatus::Expired && !self.revalidating;
        ConsentInspection {
            status,
            expires_at_ms: self.consent_expires_at_ms,
            outstanding_challenges: if expired { 0 } else { self.outstanding.len() },
            next_challenge_ms: if expired {
                None
            } else {
                self.next_challenge_ms
            },
            data_active: self.data_active,
        }
    }

    /// Exact local and remote sockets in local perspective.
    pub fn endpoints(&self) -> (SocketAddr, SocketAddr) {
        match self.local_role {
            ReachRole::Offerer => (self.offerer, self.joiner),
            ReachRole::Joiner => (self.joiner, self.offerer),
        }
    }

    /// Process one authenticated decoded probe observed on exact outer tuple `local`/`remote`.
    ///
    /// Ordinary payload traffic must not be passed here and does not renew
    /// consent. Only a valid response echoing one of this context's outstanding
    /// unpredictable transactions renews consent. Challenges are deliberately
    /// ignored: exact-path echo responses belong to the rate-limited migration
    /// responder, not to this unbounded freshness machine.
    pub fn on_probe(
        &mut self,
        probe: &PathProbe,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> Vec<ConsentAction> {
        self.last_now_ms = now_ms;
        self.expire(now_ms);
        if self.expired && !self.revalidating {
            let mut out = Vec::new();
            self.emit_expired(&mut out);
            return out;
        }
        if probe.pair_id != self.exact_id {
            return vec![];
        }
        let (expected_local, expected_remote) = self.endpoints();
        if local != expected_local || remote != expected_remote {
            return vec![];
        }
        match probe.kind {
            PathProbeKind::Challenge => vec![],
            PathProbeKind::Response => {
                let Some(pos) = self
                    .outstanding
                    .iter()
                    .position(|challenge| challenge.transaction == probe.transaction)
                else {
                    return vec![];
                };
                let challenge = self.outstanding.remove(pos);
                self.probe_stats.responses_received =
                    self.probe_stats.responses_received.saturating_add(1);
                self.record_rtt(now_ms.saturating_sub(challenge.sent_ms));
                self.consent_expires_at_ms = now_ms.saturating_add(self.config.expiry_ms);
                if self.revalidating {
                    // The same exact tuple answered a fresh unpredictable
                    // transaction: the path is alive again. Restore consent
                    // so the host can resume ordinary traffic.
                    self.revalidating = false;
                    self.expired = false;
                    self.expiry_announced = false;
                    vec![ConsentAction::ConsentRestored]
                } else {
                    vec![]
                }
            }
            PathProbeKind::Nomination => vec![],
        }
    }

    /// Drive expiry and freshness-challenge scheduling at `now_ms`.
    pub fn poll(&mut self, rng: &mut dyn Randomness, now_ms: u64) -> Vec<ConsentAction> {
        let mut out = Vec::new();
        self.last_now_ms = now_ms;
        self.expire(now_ms);
        if self.expired && !self.revalidating {
            self.emit_expired(&mut out);
            return out;
        }
        if !self.data_active && !self.revalidating {
            return out;
        }
        if self.next_challenge_ms.is_none() {
            self.next_challenge_ms = Some(now_ms.saturating_add(random_interval(
                rng,
                self.config.min_refresh_ms,
                self.config.max_refresh_ms,
            )));
        }
        if self.next_challenge_ms.is_some_and(|due| due <= now_ms) {
            if let Some(transaction) = self.fresh_transaction(rng) {
                if self.outstanding.len() >= self.config.max_outstanding {
                    self.outstanding.remove(0);
                    self.probe_stats.retired_unanswered =
                        self.probe_stats.retired_unanswered.saturating_add(1);
                }
                self.outstanding.push(OutstandingChallenge {
                    transaction,
                    sent_ms: now_ms,
                });
                self.probe_stats.challenges_sent =
                    self.probe_stats.challenges_sent.saturating_add(1);
                let (local, remote) = self.endpoints();
                out.push(ConsentAction::SendProbe {
                    kind: PathProbeKind::Challenge,
                    transaction,
                    local,
                    remote,
                });
            }
            self.next_challenge_ms = Some(now_ms.saturating_add(random_interval(
                rng,
                self.config.min_refresh_ms,
                self.config.max_refresh_ms,
            )));
        }
        out
    }

    /// Next time at which `poll` should be called.
    pub fn next_wake_ms(&self) -> Option<u64> {
        if self.expired && !self.revalidating {
            return None;
        }
        if self.revalidating {
            return Some(self.next_challenge_ms.unwrap_or(self.last_now_ms));
        }
        match self.next_challenge_ms {
            Some(challenge) if self.data_active => Some(challenge.min(self.consent_expires_at_ms)),
            None if self.data_active => Some(self.last_now_ms),
            _ => Some(self.consent_expires_at_ms),
        }
    }

    fn expire(&mut self, now_ms: u64) {
        if !self.expired && now_ms >= self.consent_expires_at_ms {
            self.expired = true;
            self.probe_stats.retired_unanswered = self
                .probe_stats
                .retired_unanswered
                .saturating_add(self.outstanding.len() as u64);
            self.outstanding.clear();
            self.next_challenge_ms = None;
        }
    }

    fn record_rtt(&mut self, sample_ms: u64) {
        self.probe_stats.last_rtt_ms = Some(sample_ms);
        match (self.probe_stats.smoothed_rtt_ms, self.probe_stats.rttvar_ms) {
            (None, _) => {
                self.probe_stats.smoothed_rtt_ms = Some(sample_ms);
                self.probe_stats.rttvar_ms = Some(sample_ms / 2);
            }
            (Some(smoothed), Some(variance)) => {
                let difference = sample_ms.abs_diff(smoothed);
                self.probe_stats.rttvar_ms = Some((3 * variance + difference) / 4);
                self.probe_stats.smoothed_rtt_ms = Some((7 * smoothed + sample_ms) / 8);
            }
            (Some(smoothed), None) => {
                self.probe_stats.smoothed_rtt_ms = Some((7 * smoothed + sample_ms) / 8);
            }
        }
    }

    fn emit_expired(&mut self, out: &mut Vec<ConsentAction>) {
        if !self.expiry_announced {
            out.push(ConsentAction::ConsentExpired);
            self.expiry_announced = true;
        }
    }

    fn fresh_transaction(
        &mut self,
        rng: &mut dyn Randomness,
    ) -> Option<[u8; PATH_PROBE_TRANSACTION_LEN]> {
        for _ in 0..4 {
            let mut transaction = [0u8; PATH_PROBE_TRANSACTION_LEN];
            rng.fill(&mut transaction);
            if !self.used_transactions.contains(&transaction)
                && !self
                    .outstanding
                    .iter()
                    .any(|challenge| challenge.transaction == transaction)
            {
                self.used_transactions.push_back(transaction);
                while self.used_transactions.len() > 64 {
                    self.used_transactions.pop_front();
                }
                return Some(transaction);
            }
        }
        None
    }
}

fn random_interval(rng: &mut dyn Randomness, min_ms: u64, max_ms: u64) -> u64 {
    let width = max_ms - min_ms + 1;
    min_ms + rng.draw_u64() % width
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use vallum_crypto::Randomness;
    use vallum_crypto_sdk::Suite;

    use super::*;

    struct TestRng(u64);

    impl Randomness for TestRng {
        fn fill(&mut self, out: &mut [u8]) {
            for byte in out {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (self.0 >> 32) as u8;
            }
        }
    }

    fn addr(input: &str) -> SocketAddr {
        input.parse().expect("test socket address")
    }

    fn config() -> ConsentConfig {
        ConsentConfig {
            min_refresh_ms: 5_000,
            max_refresh_ms: 5_000,
            ..ConsentConfig::default()
        }
    }

    fn fixture(role: ReachRole) -> ConsentFreshness {
        ConsentFreshness::with_config(
            &Suite::PostLatticeDual,
            0,
            role,
            addr("192.0.2.1:4000"),
            addr("192.0.2.2:4000"),
            0,
            config(),
        )
        .expect("consent fixture")
    }

    fn local_remote(role: ReachRole) -> (SocketAddr, SocketAddr) {
        match role {
            ReachRole::Offerer => (addr("192.0.2.1:4000"), addr("192.0.2.2:4000")),
            ReachRole::Joiner => (addr("192.0.2.2:4000"), addr("192.0.2.1:4000")),
        }
    }

    #[test]
    fn exact_path_identity_is_direction_specific_for_each_peer() {
        let offerer = fixture(ReachRole::Offerer);
        let joiner = fixture(ReachRole::Joiner);
        assert_ne!(offerer.exact_id(), joiner.exact_id());
        assert_eq!(offerer.endpoints(), local_remote(ReachRole::Offerer));
        assert_eq!(joiner.endpoints(), local_remote(ReachRole::Joiner));
    }

    #[test]
    fn challenges_are_fresh_single_use_and_not_retransmitted() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        assert!(c.poll(&mut rng, 0).is_empty());
        assert_eq!(c.next_wake_ms(), Some(5_000));
        assert!(c.poll(&mut rng, 4_999).is_empty());
        let first = c.poll(&mut rng, 5_000);
        assert_eq!(first.len(), 1);
        let ConsentAction::SendProbe {
            kind: first_kind,
            transaction: first_tx,
            ..
        } = first[0]
        else {
            panic!("first freshness action must be a probe")
        };
        assert_eq!(first_kind, PathProbeKind::Challenge);
        assert!(c.poll(&mut rng, 9_999).is_empty());
        let second = c.poll(&mut rng, 10_000);
        let ConsentAction::SendProbe {
            transaction: second_tx,
            ..
        } = second[0]
        else {
            panic!("second freshness action must be a probe")
        };
        assert_ne!(first_tx, second_tx);
    }

    #[test]
    fn valid_response_renews_consent_and_replay_is_ignored() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        c.poll(&mut rng, 0);
        let sent = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe { transaction, .. } = sent[0] else {
            panic!("freshness action must be a probe")
        };
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        assert!(c.on_probe(&response, local, remote, 6_000).is_empty());
        assert_eq!(c.consent_expires_at_ms(), 36_000);
        assert!(c.on_probe(&response, local, remote, 6_001).is_empty());
        assert_eq!(c.consent_expires_at_ms(), 36_000);
    }

    #[test]
    fn valid_response_records_probe_scoped_rtt_without_exposing_transactions() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        assert!(c.poll(&mut rng, 0).is_empty());
        let actions = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe { transaction, .. } = actions[0] else {
            panic!("scheduled freshness challenge")
        };
        let exact_id = *c.exact_id();
        let (local, remote) = c.endpoints();
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: exact_id,
        };

        assert!(c.on_probe(&response, local, remote, 5_120).is_empty());
        let stats = c.probe_stats();
        assert_eq!(stats.challenges_sent, 1);
        assert_eq!(stats.responses_received, 1);
        assert_eq!(stats.retired_unanswered, 0);
        assert_eq!(stats.last_rtt_ms, Some(120));
        assert_eq!(stats.smoothed_rtt_ms, Some(120));
        assert_eq!(stats.rttvar_ms, Some(60));
        assert_eq!(c.inspection(5_120).outstanding_challenges, 0);
    }

    #[test]
    fn inbound_challenge_is_ignored_and_does_not_renew_consent() {
        let mut c = fixture(ReachRole::Joiner);
        let challenge = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [9; 16],
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        let out = c.on_probe(&challenge, local, remote, 1_000);
        assert!(out.is_empty());
        assert_eq!(c.consent_expires_at_ms(), 30_000);
    }

    #[test]
    fn expiry_is_terminal_reported_once_and_late_response_is_ignored() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        c.poll(&mut rng, 0);
        let sent = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe { transaction, .. } = sent[0] else {
            panic!("freshness action must be a probe")
        };
        assert_eq!(
            c.poll(&mut rng, 30_000),
            vec![ConsentAction::ConsentExpired]
        );
        assert!(c.poll(&mut rng, 30_001).is_empty());
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        assert!(c.on_probe(&response, local, remote, 30_002).is_empty());
        assert_eq!(c.status(30_002), ConsentStatus::Expired);
    }

    #[test]
    fn oldest_unanswered_transaction_retires_instead_of_blocking_fresh_challenges() {
        let mut cfg = config();
        cfg.max_outstanding = 1;
        let mut c = ConsentFreshness::with_config(
            &Suite::PostLatticeDual,
            0,
            ReachRole::Offerer,
            addr("192.0.2.1:4000"),
            addr("192.0.2.2:4000"),
            0,
            cfg,
        )
        .expect("consent fixture");
        let mut rng = TestRng(1);
        c.poll(&mut rng, 0);
        let first = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe {
            transaction: first_tx,
            ..
        } = first[0]
        else {
            panic!("first freshness action must be a probe")
        };
        let second = c.poll(&mut rng, 10_000);
        let ConsentAction::SendProbe {
            transaction: second_tx,
            ..
        } = second[0]
        else {
            panic!("oldest transaction must not block a fresh challenge")
        };
        assert_ne!(first_tx, second_tx);
        let stale_response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: first_tx,
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        assert!(c
            .on_probe(&stale_response, local, remote, 10_100)
            .is_empty());
        assert_eq!(c.consent_expires_at_ms(), 30_000);
    }

    #[test]
    fn inactive_data_stops_new_challenges() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        c.set_data_active(false);
        assert!(c.poll(&mut rng, 0).is_empty());
        assert_eq!(c.next_wake_ms(), Some(30_000));
        assert!(c.poll(&mut rng, 10_000).is_empty());
    }

    #[test]
    fn inspection_reports_time_state_and_outstanding_challenges_without_driving() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        let initial = c.inspection(0);
        assert_eq!(initial.status, ConsentStatus::Active);
        assert_eq!(initial.expires_at_ms, 30_000);
        assert_eq!(initial.outstanding_challenges, 0);
        assert_eq!(initial.next_challenge_ms, None);
        assert!(initial.data_active);

        assert!(c.poll(&mut rng, 0).is_empty());
        let sent = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe { transaction, .. } = sent[0] else {
            panic!("freshness action must be a probe")
        };
        let pending = c.inspection(5_000);
        assert_eq!(pending.outstanding_challenges, 1);
        assert_eq!(pending.next_challenge_ms, Some(10_000));
        assert_eq!(pending.expires_at_ms, 30_000);

        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        assert!(c.on_probe(&response, local, remote, 6_000).is_empty());
        let renewed = c.inspection(6_000);
        assert_eq!(renewed.status, ConsentStatus::Active);
        assert_eq!(renewed.expires_at_ms, 36_000);
        assert_eq!(renewed.outstanding_challenges, 0);

        let second = c.poll(&mut rng, 10_000);
        assert_eq!(second.len(), 1);
        assert_eq!(c.inspection(10_000).outstanding_challenges, 1);
        let expired = c.inspection(36_000);
        assert_eq!(expired.status, ConsentStatus::Expired);
        assert_eq!(expired.outstanding_challenges, 0);
        assert_eq!(expired.next_challenge_ms, None);
    }

    #[test]
    fn expired_consent_restores_via_same_tuple_revalidation() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        // Run past the 30s consent deadline without a valid response.
        let expired = c.poll(&mut rng, 31_000);
        assert_eq!(expired, vec![ConsentAction::ConsentExpired]);
        assert_eq!(c.status(31_000), ConsentStatus::Expired);
        assert_eq!(c.next_wake_ms(), None);

        // The host pauses ordinary traffic and revalidates the same tuple.
        assert!(c.begin_revalidation(31_000));
        assert_eq!(c.status(31_000), ConsentStatus::Expired);
        let probe = c.poll(&mut rng, 31_000);
        let ConsentAction::SendProbe {
            transaction,
            local,
            remote,
            ..
        } = probe[0]
        else {
            panic!("revalidation must immediately emit a challenge")
        };
        assert_eq!(c.next_wake_ms(), Some(36_000));

        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        let restored = c.on_probe(&response, local, remote, 31_100);
        assert_eq!(restored, vec![ConsentAction::ConsentRestored]);
        assert_eq!(c.status(31_100), ConsentStatus::Active);
        assert_eq!(c.consent_expires_at_ms(), 61_100);
    }

    #[test]
    fn revalidation_ignores_stale_transactions_and_keeps_status_expired() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        c.poll(&mut rng, 0);
        let sent = c.poll(&mut rng, 5_000);
        let ConsentAction::SendProbe {
            transaction: old_tx,
            ..
        } = sent[0]
        else {
            panic!("freshness action must be a probe")
        };
        assert_eq!(
            c.poll(&mut rng, 31_000),
            vec![ConsentAction::ConsentExpired]
        );

        assert!(c.begin_revalidation(31_000));
        // A replayed pre-expiry response must not restore consent.
        let stale = PathProbe {
            kind: PathProbeKind::Response,
            transaction: old_tx,
            pair_id: *c.exact_id(),
        };
        let (local, remote) = c.endpoints();
        assert!(c.on_probe(&stale, local, remote, 31_050).is_empty());
        assert_eq!(c.status(31_050), ConsentStatus::Expired);

        // Only the fresh revalidation transaction restores it.
        let probe = c.poll(&mut rng, 31_050);
        let ConsentAction::SendProbe { transaction, .. } = probe[0] else {
            panic!("revalidation must emit a fresh challenge")
        };
        assert_ne!(transaction, old_tx);
        let fresh = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        assert_eq!(
            c.on_probe(&fresh, local, remote, 31_100),
            vec![ConsentAction::ConsentRestored]
        );
    }

    #[test]
    fn begin_revalidation_refuses_while_consent_is_active() {
        let mut c = fixture(ReachRole::Offerer);
        assert!(!c.begin_revalidation(10_000));
        assert_eq!(c.status(10_000), ConsentStatus::Active);
    }

    #[test]
    fn revalidation_probes_ignore_the_data_active_gate() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        c.set_data_active(false);
        assert_eq!(
            c.poll(&mut rng, 31_000),
            vec![ConsentAction::ConsentExpired]
        );
        assert!(c.begin_revalidation(31_000));
        let probe = c.poll(&mut rng, 31_000);
        assert_eq!(probe.len(), 1);
        assert!(matches!(probe[0], ConsentAction::SendProbe { .. }));
    }

    #[test]
    fn restored_consent_can_expire_and_revalidate_again() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        assert_eq!(
            c.poll(&mut rng, 31_000),
            vec![ConsentAction::ConsentExpired]
        );
        assert!(c.begin_revalidation(31_000));
        let probe = c.poll(&mut rng, 31_000);
        let ConsentAction::SendProbe {
            transaction,
            local,
            remote,
            ..
        } = probe[0]
        else {
            panic!("revalidation must emit a challenge")
        };
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: *c.exact_id(),
        };
        assert_eq!(
            c.on_probe(&response, local, remote, 31_100),
            vec![ConsentAction::ConsentRestored]
        );

        // Expiry is announced again after a restore: the announcement latch
        // must reset, and a second revalidation cycle must work.
        assert_eq!(
            c.poll(&mut rng, 62_000),
            vec![ConsentAction::ConsentExpired]
        );
        assert!(c.begin_revalidation(62_000));
        let second = c.poll(&mut rng, 62_000);
        assert!(matches!(second[0], ConsentAction::SendProbe { .. }));
    }

    #[test]
    fn data_inactive_marks_during_revalidation_do_not_defer_the_probes() {
        let mut c = fixture(ReachRole::Offerer);
        let mut rng = TestRng(1);
        assert_eq!(
            c.poll(&mut rng, 31_000),
            vec![ConsentAction::ConsentExpired]
        );

        assert!(c.begin_revalidation(31_000));
        // The host pausing ordinary traffic — possibly repeatedly, as an
        // idle-sync tick would — must not defer the revalidation schedule:
        // the probes are the only way back onto the path.
        c.set_data_active(false);
        c.set_data_active(false);
        let probe = c.poll(&mut rng, 31_000);
        assert!(
            matches!(probe[0], ConsentAction::SendProbe { .. }),
            "revalidation probe must fire immediately despite data-inactive marks"
        );
        assert_eq!(c.next_wake_ms(), Some(36_000));
    }
}
