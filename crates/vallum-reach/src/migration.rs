// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO post-selection migration and NAT-rebinding validation.
//!
//! Authenticated payload traffic from a new remote tuple is only a validation
//! trigger. It never commits an endpoint by itself. The validator retains the
//! last validated path while an unpredictable exact-path challenge is
//! outstanding, enforces the post-selection three-times-received byte ceiling,
//! and commits the new tuple only after a correct authenticated response.
//!
//! This module owns protocol state only. It does not encode probes, own sockets,
//! or know whether ordinary payload bytes were valid; the host must report only
//! authenticated payload traffic as a trigger.

use std::net::SocketAddr;

use vallum_crypto::{CryptoSuite, Randomness};

use crate::path::ReachRole;
use crate::probe::{
    exact_path_id, PathProbe, PathProbeKind, PATH_PROBE_LEN, PATH_PROBE_TRANSACTION_LEN,
};
use crate::ReachError;

/// Local migration validation and response policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationConfig {
    /// Total lifetime of one migration validation transaction.
    pub timeout_ms: u64,
    /// Delay before the first retransmission.
    pub initial_rto_ms: u64,
    /// Maximum retransmission delay after exponential backoff.
    pub max_rto_ms: u64,
    /// Maximum transmissions of one migration challenge, counting the initial send.
    pub max_attempts: u8,
    /// Maximum migration validations started between successful commits.
    ///
    /// A successful commit resets this budget: it bounds consecutive failed
    /// validations, not the lifetime of a long-lived roaming session.
    pub max_validations: u8,
    /// Maximum unvalidated remote tuples retained for byte accounting.
    pub max_tracked_tuples: usize,
    /// Maximum migration/freshness-domain challenges answered for one remote
    /// tuple between successful commits.
    ///
    /// Challenges arriving on the active exact tuple are exempt: they are
    /// continuous RFC 7675 consent renewal on an already-validated path, not
    /// unvalidated tuples consuming echo credit. Rate spacing and the 3x byte
    /// budget still apply to them.
    pub max_answered_challenges_per_tuple: usize,
    /// Maximum migration/freshness-domain challenges answered in one session
    /// between successful commits, excluding active-path consent renewal.
    pub max_answered_challenges_session: usize,
    /// Minimum spacing between answered challenges from one remote tuple.
    pub min_answered_challenge_interval_ms: u64,
}

impl Default for MigrationConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 4_000,
            initial_rto_ms: 500,
            max_rto_ms: 1_500,
            max_attempts: 4,
            max_validations: 8,
            max_tracked_tuples: 8,
            max_answered_challenges_per_tuple: 8,
            max_answered_challenges_session: 32,
            min_answered_challenge_interval_ms: 20,
        }
    }
}

impl MigrationConfig {
    fn validate(self) -> Result<Self, ReachError> {
        if self.timeout_ms == 0
            || self.initial_rto_ms == 0
            || self.max_rto_ms < self.initial_rto_ms
            || self.max_attempts == 0
            || self.max_validations == 0
            || self.max_tracked_tuples == 0
            || self.max_answered_challenges_per_tuple == 0
            || self.max_answered_challenges_session == 0
        {
            return Err(ReachError::WireFormat("invalid migration configuration"));
        }
        Ok(self)
    }
}

/// Current migration-validation phase.
///
/// This is control-phase state only. Transaction identifiers and outstanding
/// candidate exact-path identifiers remain internal because they are
/// authentication-critical while validation is outstanding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationPhase {
    /// No migration validation transaction is outstanding.
    Idle,
    /// One migration validation transaction is outstanding.
    Validating {
        /// Candidate path epoch being validated.
        epoch: u64,
        /// Exact local socket of the candidate path in local perspective.
        local: SocketAddr,
        /// Exact remote socket of the candidate path in local perspective.
        remote: SocketAddr,
        /// Number of challenge transmissions already sent, counting the initial send.
        attempts_sent: u8,
        /// Maximum transmissions configured for this validation transaction.
        max_attempts: u8,
        /// Time at which validation expires if no valid response arrives.
        deadline_ms: u64,
        /// Next scheduled retransmission time, or `None` once all permitted
        /// challenge transmissions have been sent and only expiry remains.
        next_retransmit_ms: Option<u64>,
    },
}

/// Why migration validation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationFailureReason {
    /// The validation transaction reached its deadline without a valid response.
    ValidationTimeout,
}

/// The most recent migration-validation failure retained for inspection.
///
/// This is diagnostic history, not current path state: validation failure does
/// not invalidate the previously active path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrationFailure {
    /// Candidate path epoch whose validation failed.
    pub epoch: u64,
    /// Exact local socket of the failed candidate path in local perspective.
    pub local: SocketAddr,
    /// Exact remote socket of the failed candidate path in local perspective.
    pub remote: SocketAddr,
    /// Typed failure cause.
    pub reason: MigrationFailureReason,
    /// Number of challenge transmissions sent before failure.
    pub attempts_sent: u8,
    /// Time at which the failure became effective in the caller's millisecond
    /// time base. For a timeout this is the validation deadline, even when the
    /// host drives the state machine later than that deadline.
    pub occurred_at_ms: u64,
}

/// By-value inspection snapshot for migration validation.
///
/// The snapshot exposes operational state needed by hosts without exposing
/// outstanding transaction identifiers or other authentication-critical bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrationInspection {
    /// Current validation phase.
    pub phase: MigrationPhase,
    /// Number of validation transactions started since the last successful
    /// commit (a successful commit resets this burst budget).
    pub validation_attempts: u8,
    /// Maximum validation transactions configured for this selected-path session.
    pub max_validations: u8,
    /// Most recent validation failure retained as diagnostic history.
    pub last_failure: Option<MigrationFailure>,
}

/// Action emitted by migration validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationAction {
    /// Send a migration probe from `local` to `remote`.
    SendProbe {
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Domain-separated exact-path identifier carried by the probe.
        identifier: [u8; 16],
        /// Exact local socket.
        local: SocketAddr,
        /// Exact remote socket.
        remote: SocketAddr,
    },
    /// A migration probe was withheld because sending it would violate the three-times-received budget.
    ProbeSuppressed {
        /// Unvalidated remote tuple.
        remote: SocketAddr,
    },
    /// Migration validation succeeded and the active exact path changed.
    MigrationSucceeded {
        /// New path epoch.
        epoch: u64,
        /// Exact local socket.
        local: SocketAddr,
        /// Exact remote socket.
        remote: SocketAddr,
        /// Whether only the remote port changed relative to the prior path.
        port_only: bool,
    },
    /// Migration validation failed; the prior validated path remains active.
    MigrationFailed {
        /// Remote tuple that failed validation.
        remote: SocketAddr,
    },
}

#[derive(Debug, Clone)]
struct TupleBudget {
    remote: SocketAddr,
    received_bytes: usize,
    sent_bytes: usize,
    last_seen_ms: u64,
}

#[derive(Debug, Clone)]
struct OutstandingMigration {
    offerer: SocketAddr,
    joiner: SocketAddr,
    exact_id: [u8; 16],
    transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
    epoch: u64,
    deadline_ms: u64,
    next_send_ms: u64,
    rto_ms: u64,
    attempts_sent: u8,
}

/// Sans-IO migration validator for one selected Reach path.
#[derive(Debug, Clone)]
pub struct MigrationValidator {
    config: MigrationConfig,
    local_role: ReachRole,
    active_offerer: SocketAddr,
    active_joiner: SocketAddr,
    active_epoch: u64,
    active_exact_id: [u8; 16],
    validation_attempts: u8,
    outstanding: Option<OutstandingMigration>,
    last_failure: Option<MigrationFailure>,
    budgets: Vec<TupleBudget>,
    answered_challenges_session: usize,
    answered_by_tuple: Vec<(SocketAddr, usize, Option<u64>)>,
}

impl MigrationValidator {
    /// Construct a validator for a newly selected exact path at epoch zero.
    pub fn new(
        suite: &dyn CryptoSuite,
        local_role: ReachRole,
        offerer: SocketAddr,
        joiner: SocketAddr,
    ) -> Result<Self, ReachError> {
        Self::with_config(
            suite,
            local_role,
            offerer,
            joiner,
            0,
            MigrationConfig::default(),
        )
    }

    /// Construct a validator with explicit epoch and policy.
    pub fn with_config(
        suite: &dyn CryptoSuite,
        local_role: ReachRole,
        offerer: SocketAddr,
        joiner: SocketAddr,
        active_epoch: u64,
        config: MigrationConfig,
    ) -> Result<Self, ReachError> {
        let config = config.validate()?;
        let (local, remote) = match local_role {
            ReachRole::Offerer => (offerer, joiner),
            ReachRole::Joiner => (joiner, offerer),
        };
        let active_exact_id = exact_path_id(suite, active_epoch, local, remote)?;
        Ok(Self {
            config,
            local_role,
            active_offerer: offerer,
            active_joiner: joiner,
            active_epoch,
            active_exact_id,
            validation_attempts: 0,
            outstanding: None,
            last_failure: None,
            budgets: Vec::new(),
            answered_challenges_session: 0,
            answered_by_tuple: Vec::new(),
        })
    }

    /// Exchange role of the local peer.
    pub fn role(&self) -> ReachRole {
        self.local_role
    }

    /// Active endpoints in local perspective (`local`, `remote`).
    pub fn active_endpoints(&self) -> (SocketAddr, SocketAddr) {
        match self.local_role {
            ReachRole::Offerer => (self.active_offerer, self.active_joiner),
            ReachRole::Joiner => (self.active_joiner, self.active_offerer),
        }
    }

    /// Current committed path epoch.
    pub fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Domain-separated exact-path identifier for the currently active path.
    pub fn active_exact_id(&self) -> &[u8; 16] {
        &self.active_exact_id
    }

    /// Whether a migration validation transaction is outstanding.
    pub fn validating(&self) -> bool {
        self.outstanding.is_some()
    }

    /// Inspect migration-validation state at `now_ms` without driving it.
    ///
    /// A validation whose deadline has passed is reported as failed even if
    /// the host has not called `poll` yet: expiry is a time-derived protocol
    /// fact, while the action emitted by `poll` is only its transition
    /// notification.
    pub fn inspection(&self, now_ms: u64) -> MigrationInspection {
        let mut last_failure = self.last_failure;
        let phase = self
            .outstanding
            .as_ref()
            .map_or(MigrationPhase::Idle, |outstanding| {
                if now_ms >= outstanding.deadline_ms {
                    last_failure = Some(self.failure_record(outstanding));
                    return MigrationPhase::Idle;
                }
                let (local, remote) = self.endpoints_for(outstanding.offerer, outstanding.joiner);
                MigrationPhase::Validating {
                    epoch: outstanding.epoch,
                    local,
                    remote,
                    attempts_sent: outstanding.attempts_sent,
                    max_attempts: self.config.max_attempts,
                    deadline_ms: outstanding.deadline_ms,
                    next_retransmit_ms: (outstanding.attempts_sent < self.config.max_attempts)
                        .then_some(outstanding.next_send_ms.min(outstanding.deadline_ms)),
                }
            });
        MigrationInspection {
            phase,
            validation_attempts: self.validation_attempts,
            max_validations: self.config.max_validations,
            last_failure,
        }
    }

    /// Observe authenticated ordinary traffic arriving on exact tuple
    /// `local`/`remote`.
    ///
    /// `local` is the exact local destination on which the triggering traffic
    /// arrived. In the common remote-rebinding case it equals the active local
    /// endpoint; on a multihomed host it may differ, and the validation then
    /// validates the exact path the traffic actually used rather than assuming
    /// the previously validated local interface. `bytes_received` must be the
    /// UDP datagram length. Only authenticated traffic may be reported here.
    /// Traffic on the active exact path only updates accounting. Traffic on
    /// any other exact tuple — a changed remote, a changed local destination,
    /// or both — may trigger validation but never commits the endpoint
    /// directly. A local-only change is how a host that migrated its own
    /// socket or interface validates the new exact path when peer traffic
    /// starts arriving on it.
    pub fn observe_authenticated_remote(
        &mut self,
        suite: &dyn CryptoSuite,
        local: SocketAddr,
        remote: SocketAddr,
        bytes_received: usize,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<MigrationAction>, ReachError> {
        self.credit_remote(remote, bytes_received, now_ms);
        let (active_local, active_remote) = self.active_endpoints();
        if local == active_local && remote == active_remote {
            return Ok(vec![]);
        }
        if let Some(outstanding) = &self.outstanding {
            let (candidate_local, candidate_remote) =
                self.endpoints_for(outstanding.offerer, outstanding.joiner);
            if local != candidate_local || remote != candidate_remote {
                return Ok(vec![]);
            }
        }
        if self.outstanding.is_some() || self.validation_attempts >= self.config.max_validations {
            return Ok(vec![]);
        }

        let (offerer, joiner) = match self.local_role {
            ReachRole::Offerer => (local, remote),
            ReachRole::Joiner => (remote, local),
        };
        let epoch = self
            .active_epoch
            .checked_add(1)
            .ok_or(ReachError::WireFormat("migration path epoch overflow"))?;
        let exact_id = exact_path_id(suite, epoch, local, remote)?;
        if !self.budget_allows(remote) {
            return Ok(vec![MigrationAction::ProbeSuppressed { remote }]);
        }
        let mut transaction = [0u8; PATH_PROBE_TRANSACTION_LEN];
        rng.fill(&mut transaction);
        self.validation_attempts = self.validation_attempts.saturating_add(1);
        self.outstanding = Some(OutstandingMigration {
            offerer,
            joiner,
            exact_id,
            transaction,
            epoch,
            deadline_ms: now_ms.saturating_add(self.config.timeout_ms),
            next_send_ms: now_ms.saturating_add(self.config.initial_rto_ms),
            rto_ms: self.config.initial_rto_ms,
            attempts_sent: 1,
        });
        self.charge_remote(remote);
        Ok(vec![MigrationAction::SendProbe {
            kind: PathProbeKind::Challenge,
            transaction,
            identifier: exact_id,
            local,
            remote,
        }])
    }

    /// Process an authenticated decoded exact-path probe.
    ///
    /// Migration responses are accepted on the challenged tuple or on the
    /// currently validated old tuple. Unknown authenticated challenges are
    /// answered echo-style, subject to strict rate limits, because the receiver
    /// of a NAT-rebinding challenge generally cannot know its new public tuple
    /// and therefore cannot recompute the challenger’s exact-path identifier.
    pub fn on_probe(
        &mut self,
        probe: &PathProbe,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> Vec<MigrationAction> {
        let mut out = Vec::new();
        self.expire(now_ms, &mut out);
        self.credit_remote(remote, PATH_PROBE_LEN, now_ms);
        if probe.pair_id == self.active_exact_id {
            return out;
        }
        match probe.kind {
            PathProbeKind::Response => {
                let Some(done) = self.outstanding.clone() else {
                    return out;
                };
                if probe.transaction != done.transaction || probe.pair_id != done.exact_id {
                    return out;
                }
                let (candidate_local, candidate_remote) =
                    self.endpoints_for(done.offerer, done.joiner);
                let (active_local, active_remote) = self.active_endpoints();
                let on_candidate = local == candidate_local && remote == candidate_remote;
                let on_old_valid = local == active_local && remote == active_remote;
                if !on_candidate && !on_old_valid {
                    return out;
                }
                let (_, previous_remote) = self.active_endpoints();
                let port_only = previous_remote.ip() == candidate_remote.ip()
                    && active_local == candidate_local
                    && previous_remote.port() != candidate_remote.port();
                self.active_offerer = done.offerer;
                self.active_joiner = done.joiner;
                self.active_epoch = done.epoch;
                self.active_exact_id = done.exact_id;
                self.outstanding = None;
                // A successful commit re-proves the peer is alive and
                // reachable: the validation and echo budgets are burst bounds
                // between successes, not lifetime caps. A mobile peer roams
                // more than eight times in a long session; without this reset
                // roaming would silently stop working once the caps filled.
                self.validation_attempts = 0;
                self.answered_challenges_session = 0;
                out.push(MigrationAction::MigrationSucceeded {
                    epoch: done.epoch,
                    local: candidate_local,
                    remote: candidate_remote,
                    port_only,
                });
            }
            PathProbeKind::Challenge => {
                // RFC 7675 consent is continuous: a challenge arriving on the
                // active exact tuple is the peer re-proving a path we already
                // validated, not an unknown tuple asking for echo credit. The
                // lifetime echo caps bound work for *unvalidated* tuples;
                // applying them to the active path would stop consent renewal
                // after a handful of refreshes and let a healthy path expire
                // mid-session. Rate spacing and the 3x byte budget still apply
                // to every echo, active or not. The inbound tuple is already
                // in the receiver's local/remote perspective — the same order
                // active_endpoints reports.
                let (active_local, active_remote) = self.active_endpoints();
                let on_active_path = local == active_local && remote == active_remote;
                if self.admit_challenge(remote, now_ms, on_active_path) {
                    if self.budget_allows(remote) {
                        self.charge_remote(remote);
                        out.push(MigrationAction::SendProbe {
                            kind: PathProbeKind::Response,
                            transaction: probe.transaction,
                            identifier: probe.pair_id,
                            local,
                            remote,
                        });
                    } else {
                        out.push(MigrationAction::ProbeSuppressed { remote });
                    }
                }
            }
            PathProbeKind::Nomination => {}
        }
        out
    }

    /// Drive migration retransmission and expiry.
    pub fn poll(&mut self, now_ms: u64) -> Vec<MigrationAction> {
        let mut out = Vec::new();
        self.expire(now_ms, &mut out);
        let Some(mut outstanding) = self.outstanding.clone() else {
            return out;
        };
        if outstanding.attempts_sent >= self.config.max_attempts
            || outstanding.next_send_ms > now_ms
        {
            return out;
        }
        let (local, remote) = self.endpoints_for(outstanding.offerer, outstanding.joiner);
        if !self.budget_allows(remote) {
            out.push(MigrationAction::ProbeSuppressed { remote });
            return out;
        }
        self.charge_remote(remote);
        outstanding.attempts_sent = outstanding.attempts_sent.saturating_add(1);
        outstanding.rto_ms = outstanding
            .rto_ms
            .saturating_mul(2)
            .min(self.config.max_rto_ms);
        outstanding.next_send_ms = now_ms.saturating_add(outstanding.rto_ms);
        let transaction = outstanding.transaction;
        let identifier = outstanding.exact_id;
        self.outstanding = Some(outstanding);
        out.push(MigrationAction::SendProbe {
            kind: PathProbeKind::Challenge,
            transaction,
            identifier,
            local,
            remote,
        });
        out
    }

    /// Next time at which `poll` should be called for the outstanding migration.
    pub fn next_wake_ms(&self) -> Option<u64> {
        self.outstanding.as_ref().map(|outstanding| {
            if outstanding.attempts_sent < self.config.max_attempts {
                outstanding.next_send_ms.min(outstanding.deadline_ms)
            } else {
                outstanding.deadline_ms
            }
        })
    }

    fn expire(&mut self, now_ms: u64, out: &mut Vec<MigrationAction>) {
        if self
            .outstanding
            .as_ref()
            .is_some_and(|outstanding| now_ms >= outstanding.deadline_ms)
        {
            if let Some(done) = self.outstanding.take() {
                let failure = self.failure_record(&done);
                let remote = failure.remote;
                self.last_failure = Some(failure);
                out.push(MigrationAction::MigrationFailed { remote });
            }
        }
    }

    fn failure_record(&self, done: &OutstandingMigration) -> MigrationFailure {
        let (local, remote) = self.endpoints_for(done.offerer, done.joiner);
        MigrationFailure {
            epoch: done.epoch,
            local,
            remote,
            reason: MigrationFailureReason::ValidationTimeout,
            attempts_sent: done.attempts_sent,
            occurred_at_ms: done.deadline_ms,
        }
    }

    fn endpoints_for(&self, offerer: SocketAddr, joiner: SocketAddr) -> (SocketAddr, SocketAddr) {
        match self.local_role {
            ReachRole::Offerer => (offerer, joiner),
            ReachRole::Joiner => (joiner, offerer),
        }
    }

    fn credit_remote(&mut self, remote: SocketAddr, bytes: usize, now_ms: u64) {
        if let Some(entry) = self.budgets.iter_mut().find(|entry| entry.remote == remote) {
            entry.received_bytes = entry.received_bytes.saturating_add(bytes);
            entry.last_seen_ms = now_ms;
            return;
        }
        if self.budgets.len() >= self.config.max_tracked_tuples {
            if let Some((oldest, _)) = self
                .budgets
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.last_seen_ms)
            {
                self.budgets.remove(oldest);
            }
        }
        self.budgets.push(TupleBudget {
            remote,
            received_bytes: bytes,
            sent_bytes: 0,
            last_seen_ms: now_ms,
        });
    }

    fn budget_allows(&self, remote: SocketAddr) -> bool {
        self.budgets
            .iter()
            .find(|entry| entry.remote == remote)
            .is_some_and(|entry| {
                entry.sent_bytes.saturating_add(PATH_PROBE_LEN)
                    <= entry.received_bytes.saturating_mul(3)
            })
    }

    fn charge_remote(&mut self, remote: SocketAddr) {
        if let Some(entry) = self.budgets.iter_mut().find(|entry| entry.remote == remote) {
            entry.sent_bytes = entry.sent_bytes.saturating_add(PATH_PROBE_LEN);
        }
    }

    fn admit_challenge(&mut self, remote: SocketAddr, now_ms: u64, on_active_path: bool) -> bool {
        if !on_active_path
            && self.answered_challenges_session >= self.config.max_answered_challenges_session
        {
            return false;
        }
        let index = self
            .answered_by_tuple
            .iter()
            .position(|(tuple, _, _)| *tuple == remote);
        let (count, last) = index
            .and_then(|index| self.answered_by_tuple.get(index).copied())
            .map(|(_, count, last)| (count, last))
            .unwrap_or((0, None));
        if !on_active_path && count >= self.config.max_answered_challenges_per_tuple {
            return false;
        }
        let ready = last.map_or(0, |last| {
            last.saturating_add(self.config.min_answered_challenge_interval_ms)
        });
        if ready > now_ms {
            return false;
        }
        if let Some(index) = index {
            if !on_active_path {
                self.answered_by_tuple[index].1 += 1;
            }
            self.answered_by_tuple[index].2 = Some(now_ms);
        } else {
            if self.answered_by_tuple.len() >= self.config.max_tracked_tuples {
                if let Some((oldest, _)) = self
                    .answered_by_tuple
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (_, _, last))| last.unwrap_or(0))
                {
                    self.answered_by_tuple.remove(oldest);
                }
            }
            self.answered_by_tuple
                .push((remote, usize::from(!on_active_path), Some(now_ms)));
        }
        if !on_active_path {
            self.answered_challenges_session += 1;
        }
        true
    }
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

    fn offerer_addr() -> SocketAddr {
        addr("192.0.2.1:4000")
    }

    fn joiner_addr() -> SocketAddr {
        addr("192.0.2.2:4000")
    }

    fn validator(role: ReachRole) -> MigrationValidator {
        MigrationValidator::new(&Suite::PostLatticeDual, role, offerer_addr(), joiner_addr())
            .expect("validator fixture")
    }

    fn trigger(
        validator: &mut MigrationValidator,
        remote: SocketAddr,
        bytes: usize,
        now_ms: u64,
    ) -> Vec<MigrationAction> {
        let mut rng = TestRng(1);
        let (active_local, _) = validator.active_endpoints();
        validator
            .observe_authenticated_remote(
                &Suite::PostLatticeDual,
                active_local,
                remote,
                bytes,
                &mut rng,
                now_ms,
            )
            .expect("migration trigger")
    }

    fn started_challenge(
        validator: &mut MigrationValidator,
        remote: SocketAddr,
    ) -> ([u8; PATH_PROBE_TRANSACTION_LEN], [u8; 16]) {
        let actions = trigger(validator, remote, 100, 0);
        assert_eq!(actions.len(), 1);
        let MigrationAction::SendProbe {
            kind,
            transaction,
            identifier,
            ..
        } = actions[0]
        else {
            panic!("migration trigger must emit a challenge")
        };
        assert_eq!(kind, PathProbeKind::Challenge);
        (transaction, identifier)
    }

    #[test]
    fn migration_probe_waits_for_three_times_received_budget() {
        let mut validator = validator(ReachRole::Offerer);
        let remote = addr("192.0.2.2:5000");
        let first = trigger(&mut validator, remote, 20, 0);
        assert_eq!(first, vec![MigrationAction::ProbeSuppressed { remote }]);
        assert!(!validator.validating());

        let second = trigger(&mut validator, remote, 20, 10);
        assert_eq!(second.len(), 1);
        assert!(matches!(
            second[0],
            MigrationAction::SendProbe {
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
        assert!(validator.validating());
    }

    #[test]
    fn correct_response_on_candidate_tuple_commits_port_only_migration() {
        let mut validator = validator(ReachRole::Offerer);
        let remote = addr("192.0.2.2:5000");
        let (transaction, identifier) = started_challenge(&mut validator, remote);
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: identifier,
        };
        let actions = validator.on_probe(&response, offerer_addr(), remote, 100);
        assert_eq!(
            actions,
            vec![MigrationAction::MigrationSucceeded {
                epoch: 1,
                local: offerer_addr(),
                remote,
                port_only: true,
            }]
        );
        assert_eq!(validator.active_epoch(), 1);
        assert_eq!(validator.active_endpoints(), (offerer_addr(), remote));
        assert!(!validator.validating());
    }

    #[test]
    fn correct_response_may_arrive_on_old_valid_tuple() {
        let mut validator = validator(ReachRole::Offerer);
        let remote = addr("198.51.100.8:5000");
        let (transaction, identifier) = started_challenge(&mut validator, remote);
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: identifier,
        };
        let actions = validator.on_probe(&response, offerer_addr(), joiner_addr(), 100);
        assert!(matches!(
            actions[0],
            MigrationAction::MigrationSucceeded {
                epoch: 1,
                port_only: false,
                ..
            }
        ));
    }

    #[test]
    fn local_only_change_triggers_validation_and_commits_new_exact_path() {
        let mut validator = validator(ReachRole::Offerer);
        let new_local = addr("192.0.2.1:5000");
        let mut rng = TestRng(1);

        // Traffic on the active exact path is accounting-only, even when the
        // caller reports the exact local tuple explicitly.
        let quiet = validator
            .observe_authenticated_remote(
                &Suite::PostLatticeDual,
                offerer_addr(),
                joiner_addr(),
                100,
                &mut rng,
                0,
            )
            .expect("active exact-path traffic");
        assert!(quiet.is_empty());

        // The host migrated its own socket: authenticated peer traffic now
        // arrives on a new local destination with the remote tuple unchanged.
        let actions = validator
            .observe_authenticated_remote(
                &Suite::PostLatticeDual,
                new_local,
                joiner_addr(),
                100,
                &mut rng,
                10,
            )
            .expect("local-only migration trigger");
        let MigrationAction::SendProbe {
            kind,
            transaction,
            identifier,
            local,
            remote,
        } = actions[0]
        else {
            panic!("local-only change must trigger a migration challenge")
        };
        assert_eq!(kind, PathProbeKind::Challenge);
        assert_eq!(local, new_local);
        assert_eq!(remote, joiner_addr());

        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: identifier,
        };
        let committed = validator.on_probe(&response, new_local, joiner_addr(), 100);
        assert!(matches!(
            committed[0],
            MigrationAction::MigrationSucceeded {
                epoch: 1,
                port_only: false,
                ..
            }
        ));
        assert_eq!(validator.active_endpoints(), (new_local, joiner_addr()));
        assert_eq!(validator.active_epoch(), 1);
    }

    #[test]
    fn wrong_transaction_identifier_or_tuple_does_not_commit_migration() {
        let mut validator = validator(ReachRole::Offerer);
        let remote = addr("198.51.100.8:5000");
        let (transaction, identifier) = started_challenge(&mut validator, remote);
        let mut wrong_tx = transaction;
        wrong_tx[0] ^= 1;
        for probe in [
            PathProbe {
                kind: PathProbeKind::Response,
                transaction: wrong_tx,
                pair_id: identifier,
            },
            PathProbe {
                kind: PathProbeKind::Response,
                transaction,
                pair_id: [0u8; 16],
            },
        ] {
            assert!(validator
                .on_probe(&probe, offerer_addr(), remote, 100)
                .is_empty());
        }
        let valid = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: identifier,
        };
        assert!(validator
            .on_probe(&valid, offerer_addr(), addr("203.0.113.9:5000"), 100)
            .is_empty());
        assert!(validator.validating());
    }

    #[test]
    fn retransmission_reuses_transaction_and_expiry_retains_old_path() {
        let mut validator = validator(ReachRole::Offerer);
        let remote = addr("198.51.100.8:5000");
        let (transaction, _) = started_challenge(&mut validator, remote);
        let inspection = validator.inspection(0);
        assert!(matches!(
            inspection.phase,
            MigrationPhase::Validating {
                epoch: 1,
                local,
                remote: candidate,
                attempts_sent: 1,
                max_attempts: 4,
                deadline_ms: 4_000,
                next_retransmit_ms: Some(500),
            } if local == offerer_addr() && candidate == remote
        ));
        assert_eq!(inspection.validation_attempts, 1);
        assert_eq!(inspection.max_validations, 8);
        assert_eq!(inspection.last_failure, None);

        let retransmit = validator.poll(500);
        assert_eq!(retransmit.len(), 1);
        assert!(matches!(
            retransmit[0],
            MigrationAction::SendProbe {
                kind: PathProbeKind::Challenge,
                transaction: tx,
                ..
            } if tx == transaction
        ));

        let logical_expiry = validator.inspection(4_000);
        assert!(matches!(logical_expiry.phase, MigrationPhase::Idle));
        assert!(logical_expiry.last_failure.is_some());

        let expired = validator.poll(4_000);
        assert_eq!(expired, vec![MigrationAction::MigrationFailed { remote }]);
        assert_eq!(
            validator.active_endpoints(),
            (offerer_addr(), joiner_addr())
        );
        assert_eq!(validator.active_epoch(), 0);
        let inspection = validator.inspection(4_000);
        assert!(matches!(inspection.phase, MigrationPhase::Idle));
        assert_eq!(inspection.validation_attempts, 1);
        assert_eq!(
            inspection.last_failure,
            Some(MigrationFailure {
                epoch: 1,
                local: offerer_addr(),
                remote,
                reason: MigrationFailureReason::ValidationTimeout,
                attempts_sent: 2,
                occurred_at_ms: 4_000,
            })
        );
    }

    #[test]
    fn joiner_orients_migration_challenge_by_exchange_role() {
        let mut validator = validator(ReachRole::Joiner);
        let remote = addr("192.0.2.1:5000");
        let actions = trigger(&mut validator, remote, 100, 0);
        let MigrationAction::SendProbe {
            local,
            remote: action_remote,
            ..
        } = actions[0]
        else {
            panic!("migration trigger must emit a challenge")
        };
        assert_eq!(local, joiner_addr());
        assert_eq!(action_remote, remote);
    }

    #[test]
    fn unknown_challenges_are_echoed_once_per_rate_limit_interval() {
        let mut validator = validator(ReachRole::Offerer);
        let probe = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [7u8; PATH_PROBE_TRANSACTION_LEN],
            pair_id: [8u8; 16],
        };
        let remote = addr("198.51.100.8:5000");
        let first = validator.on_probe(&probe, offerer_addr(), remote, 1_000);
        assert_eq!(first.len(), 1);
        assert!(matches!(
            first[0],
            MigrationAction::SendProbe {
                kind: PathProbeKind::Response,
                identifier,
                ..
            } if identifier == [8u8; 16]
        ));
        assert!(validator
            .on_probe(&probe, offerer_addr(), remote, 1_001)
            .is_empty());
        assert_eq!(
            validator
                .on_probe(&probe, offerer_addr(), remote, 1_020)
                .len(),
            1
        );
    }

    #[test]
    fn active_path_consent_challenges_are_answered_beyond_lifetime_caps() {
        let mut validator = validator(ReachRole::Offerer);
        // The peer's consent context uses its own direction-specific exact-path
        // id, so its renewal challenges arrive on the active tuple carrying a
        // foreign identifier. RFC 7675 consent is continuous: these echoes must
        // not consume the unvalidated-tuple lifetime caps.
        let probe = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [7u8; PATH_PROBE_TRANSACTION_LEN],
            pair_id: [8u8; 16],
        };
        for round in 0..40u64 {
            let now_ms = 1_000 + round * 100;
            let actions = validator.on_probe(&probe, offerer_addr(), joiner_addr(), now_ms);
            assert_eq!(actions.len(), 1, "consent echo {round} must not be capped");
            assert!(matches!(
                actions[0],
                MigrationAction::SendProbe {
                    kind: PathProbeKind::Response,
                    identifier,
                    ..
                } if identifier == [8u8; 16]
            ));
        }
    }

    #[test]
    fn unknown_tuple_echo_caps_still_enforced() {
        let mut validator = validator(ReachRole::Offerer);
        let probe = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [7u8; PATH_PROBE_TRANSACTION_LEN],
            pair_id: [8u8; 16],
        };
        let remote = addr("198.51.100.8:5000");
        for round in 0..8u64 {
            let actions = validator.on_probe(&probe, offerer_addr(), remote, 1_000 + round * 100);
            assert_eq!(actions.len(), 1);
        }
        // The ninth answer to the same unvalidated tuple exceeds the per-tuple
        // cap: the active-path exemption must not leak to unknown tuples.
        assert!(validator
            .on_probe(&probe, offerer_addr(), remote, 1_800)
            .is_empty());
    }

    #[test]
    fn successful_commit_resets_validation_and_echo_budgets() {
        let mut validator = validator(ReachRole::Offerer);
        // Seven consecutive failed validations fill the burst budget.
        for round in 0..7u64 {
            let remote = addr(&format!("198.51.100.{}:5000", round + 1));
            let now_ms = round * 10_000;
            let actions = trigger(&mut validator, remote, 100, now_ms);
            assert!(matches!(
                actions[0],
                MigrationAction::SendProbe {
                    kind: PathProbeKind::Challenge,
                    ..
                }
            ));
            let expired = validator.poll(now_ms + 4_000);
            assert_eq!(expired, vec![MigrationAction::MigrationFailed { remote }]);
        }
        assert_eq!(validator.inspection(70_000).validation_attempts, 7);

        // The eighth validation succeeds and must reset the burst budget.
        let remote = addr("198.51.100.8:5000");
        let actions = trigger(&mut validator, remote, 100, 70_000);
        let MigrationAction::SendProbe {
            transaction,
            identifier,
            ..
        } = actions[0]
        else {
            panic!("migration trigger must emit a challenge")
        };
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction,
            pair_id: identifier,
        };
        let committed = validator.on_probe(&response, offerer_addr(), remote, 70_100);
        assert!(matches!(
            committed[0],
            MigrationAction::MigrationSucceeded { .. }
        ));
        assert_eq!(validator.inspection(70_100).validation_attempts, 0);

        // A ninth validation can start again after the reset; without it a
        // long-lived roaming peer would silently stop roaming after eight.
        let next = addr("198.51.100.9:5000");
        let actions = trigger(&mut validator, next, 100, 80_000);
        assert!(matches!(
            actions[0],
            MigrationAction::SendProbe {
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
    }
}
