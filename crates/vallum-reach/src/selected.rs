// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Composed sans-IO driver for one selected exact path.
//!
//! This is the post-selection counterpart of the initial candidate checklist:
//! consent freshness and migration validation share one exact-path context, one
//! wire demultiplexing point, and one rotation rule. The driver still owns no
//! socket, clock, randomness source, or path key.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use vallum_crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::consent_driver::{ConsentDriverAction, ConsentProbeDriver};
use crate::freshness::{
    ConsentConfig, ConsentFreshness, ConsentInspection, ConsentProbeStats, ConsentStatus,
};
use crate::migration::{MigrationConfig, MigrationInspection, MigrationValidator};
use crate::migration_driver::{MigrationDriverAction, MigrationProbeDriver};
use crate::path::ReachRole;
use crate::probe::{PathProbeKind, PATH_PROBE_LEN, PATH_PROBE_TRANSACTION_LEN};
use crate::ReachError;

/// Why a probe is being sent on the selected-path control channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedProbePurpose {
    /// Consent freshness for the currently active exact path.
    Freshness,
    /// Migration validation or echo response.
    Migration,
}

/// By-value status snapshot for the selected exact path.
///
/// Status inspection is pull-based, read-only, and diagnostic. It does not
/// drive timers, mutate validation state, expose transaction identifiers, or
/// commit endpoints. Migration failure is represented as migration-scoped
/// diagnostic history because failure of a candidate path does not invalidate
/// the currently committed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SelectedPathStatus {
    /// Current committed path epoch.
    pub active_epoch: u64,
    /// Exact local socket of the committed path in local perspective.
    pub active_local: SocketAddr,
    /// Exact remote socket of the committed path in local perspective.
    pub active_remote: SocketAddr,
    /// Consent freshness state evaluated at the caller-supplied time.
    pub consent: ConsentInspection,
    /// Migration-validation state and retained failure history.
    pub migration: MigrationInspection,
    /// Next internal wake deadline for host event-loop integration.
    pub next_wake_ms: Option<u64>,
}

/// Action emitted by the composed selected-path driver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectedPathAction {
    /// Send one fully encoded `VRP2` datagram.
    SendProbe {
        /// Whether this probe belongs to freshness or migration validation.
        purpose: SelectedProbePurpose,
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Domain-separated exact-path identifier.
        identifier: [u8; 16],
        /// Exact local socket.
        local: SocketAddr,
        /// Exact remote socket.
        remote: SocketAddr,
        /// Fixed-size wire datagram.
        bytes: [u8; PATH_PROBE_LEN],
    },
    /// Consent expired; ordinary traffic must stop pending fresh validation.
    ConsentExpired,
    /// A revalidation probe on the same exact tuple restored expired consent.
    ConsentRestored,
    /// A migration probe was withheld because it would violate the byte ceiling.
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

/// Combined selected-path timing and validation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SelectedPathConfig {
    /// Consent freshness policy.
    pub consent: ConsentConfig,
    /// Migration validation policy.
    pub migration: MigrationConfig,
}

/// Composed post-selection path driver.
///
/// The driver owns a shared handle to the path key so it can live inside
/// per-peer application state without borrowing from that same state.
/// [`SharedSecret`] scrubs the key bytes when the last handle is dropped.
pub struct SelectedPathDriver<'a> {
    suite: &'a dyn CryptoSuite,
    path_key: Arc<SharedSecret>,
    consent: ConsentProbeDriver<'a>,
    migration: MigrationProbeDriver<'a>,
    consent_config: ConsentConfig,
}

impl<'a> SelectedPathDriver<'a> {
    /// Construct a driver for a newly selected exact path at epoch zero.
    ///
    /// The key may be passed as a [`SharedSecret`] (the driver takes ownership)
    /// or as a shared [`Arc`] handle (the driver shares ownership).
    pub fn new(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        local_role: ReachRole,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> Result<Self, ReachError> {
        Self::with_config(
            suite,
            path_key,
            local_role,
            local,
            remote,
            now_ms,
            SelectedPathConfig::default(),
        )
    }

    /// Construct a driver with explicit freshness and migration policy.
    pub fn with_config(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        local_role: ReachRole,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
        config: SelectedPathConfig,
    ) -> Result<Self, ReachError> {
        let (offerer, joiner) = role_endpoints(local_role, local, remote);
        let freshness = ConsentFreshness::for_selected_with_config(
            suite,
            0,
            local_role,
            local,
            remote,
            now_ms,
            config.consent,
        )?;
        let migration = MigrationValidator::with_config(
            suite,
            local_role,
            offerer,
            joiner,
            0,
            config.migration,
        )?;
        let path_key = path_key.into();
        Ok(Self {
            suite,
            consent: ConsentProbeDriver::new(suite, Arc::clone(&path_key), freshness),
            migration: MigrationProbeDriver::new(suite, Arc::clone(&path_key), migration),
            path_key,
            consent_config: config.consent,
        })
    }

    /// Active endpoints in local perspective (`local`, `remote`).
    pub fn active_endpoints(&self) -> (SocketAddr, SocketAddr) {
        self.migration.validator().active_endpoints()
    }

    /// Current committed path epoch.
    pub fn active_epoch(&self) -> u64 {
        self.migration.validator().active_epoch()
    }

    /// Inspect selected-path state at `now_ms` without driving it.
    ///
    /// The returned value is a snapshot of orthogonal consent and migration
    /// state. Time-derived expiry is evaluated at `now_ms` even when the
    /// corresponding transition action has not yet been polled. It intentionally
    /// contains no probe transaction identifiers or path key material.
    /// Traffic/RTT/loss statistics are outside this API:
    /// this driver sees probe traffic only, and protocol probes must not be
    /// mistaken for data-plane path-quality measurements.
    pub fn status(&self, now_ms: u64) -> SelectedPathStatus {
        let (local, remote) = self.active_endpoints();
        SelectedPathStatus {
            active_epoch: self.active_epoch(),
            active_local: local,
            active_remote: remote,
            consent: self.consent.freshness().inspection(now_ms),
            migration: self.migration.validator().inspection(now_ms),
            next_wake_ms: self.next_wake_ms(),
        }
    }

    /// Probe-scoped telemetry for the active freshness context.
    ///
    /// This is deliberately separate from [`SelectedPathDriver::status`]: the
    /// measurements describe fixed-size control probes, not ordinary data-plane
    /// RTT, loss, throughput, or MTU.
    pub fn probe_stats(&self) -> ConsentProbeStats {
        self.consent.freshness().probe_stats()
    }

    /// Current consent status at `now_ms`.
    pub fn consent_status(&self, now_ms: u64) -> ConsentStatus {
        self.consent.status(now_ms)
    }

    /// Signal whether ordinary application data is active.
    ///
    /// Payload traffic never renews consent; this signal only controls whether
    /// new freshness challenges are generated.
    pub fn set_data_active(&mut self, active: bool) {
        self.consent_driver_freshness_mut().set_data_active(active);
    }

    /// Begin revalidating expired consent on the same exact tuple.
    ///
    /// The host must keep ordinary traffic paused until
    /// [`SelectedPathAction::ConsentRestored`] arrives. Returns `false` when
    /// consent is not expired.
    pub fn begin_consent_revalidation(&mut self, now_ms: u64) -> bool {
        self.consent_driver_freshness_mut()
            .begin_revalidation(now_ms)
    }

    /// Next time at which `poll` should be called.
    pub fn next_wake_ms(&self) -> Option<u64> {
        match (self.consent.next_wake_ms(), self.migration.next_wake_ms()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Drive freshness, migration retransmission, and expiry.
    pub fn poll(
        &mut self,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<SelectedPathAction>, ReachError> {
        let consent_actions = self.consent.poll(rng, now_ms)?;
        let mut out = self.encode_consent(consent_actions);
        let migration_actions = self.migration.poll(now_ms)?;
        out.extend(self.encode_migration(migration_actions, now_ms)?);
        Ok(out)
    }

    /// Process one inbound UDP datagram on exact tuple `local`/`remote`.
    ///
    /// Freshness is consulted first. Migration then ignores the active freshness
    /// identifier, preventing duplicate echo responses. Malformed or
    /// unauthenticated input produces no action in either driver.
    pub fn on_datagram(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<SelectedPathAction>, ReachError> {
        let consent_actions = self.consent.on_datagram(local, remote, datagram, now_ms)?;
        let mut out = self.encode_consent(consent_actions);
        let migration_actions = self
            .migration
            .on_datagram(local, remote, datagram, now_ms)?;
        out.extend(self.encode_migration(migration_actions, now_ms)?);
        Ok(out)
    }

    /// Observe authenticated ordinary traffic arriving on exact tuple
    /// `local`/`remote` as a migration trigger.
    ///
    /// `local` is the exact local destination on which the traffic arrived;
    /// see [`MigrationValidator::observe_authenticated_remote`].
    pub fn observe_authenticated_remote(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        bytes_received: usize,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<SelectedPathAction>, ReachError> {
        let actions = self.migration.observe_authenticated_remote(
            local,
            remote,
            bytes_received,
            rng,
            now_ms,
        )?;
        self.encode_migration(actions, now_ms)
    }

    fn consent_driver_freshness_mut(&mut self) -> &mut ConsentFreshness {
        self.consent.freshness_mut()
    }

    fn encode_consent(&self, actions: Vec<ConsentDriverAction>) -> Vec<SelectedPathAction> {
        actions
            .into_iter()
            .map(|action| match action {
                ConsentDriverAction::SendProbe {
                    kind,
                    transaction,
                    local,
                    remote,
                    bytes,
                } => SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Freshness,
                    kind,
                    transaction,
                    identifier: *self.consent.freshness().exact_id(),
                    local,
                    remote,
                    bytes,
                },
                ConsentDriverAction::ConsentExpired => SelectedPathAction::ConsentExpired,
                ConsentDriverAction::ConsentRestored => SelectedPathAction::ConsentRestored,
            })
            .collect()
    }

    fn encode_migration(
        &mut self,
        actions: Vec<MigrationDriverAction>,
        now_ms: u64,
    ) -> Result<Vec<SelectedPathAction>, ReachError> {
        let mut out = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                MigrationDriverAction::SendProbe {
                    kind,
                    transaction,
                    identifier,
                    local,
                    remote,
                    bytes,
                } => out.push(SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Migration,
                    kind,
                    transaction,
                    identifier,
                    local,
                    remote,
                    bytes,
                }),
                MigrationDriverAction::ProbeSuppressed { remote } => {
                    out.push(SelectedPathAction::ProbeSuppressed { remote });
                }
                MigrationDriverAction::MigrationSucceeded {
                    epoch,
                    local,
                    remote,
                    port_only,
                } => {
                    if let Ok(freshness) = ConsentFreshness::for_selected_with_config(
                        self.suite,
                        epoch,
                        self.migration.validator().role(),
                        local,
                        remote,
                        now_ms,
                        self.consent_config,
                    ) {
                        self.consent = ConsentProbeDriver::new(
                            self.suite,
                            Arc::clone(&self.path_key),
                            freshness,
                        );
                    }
                    out.push(SelectedPathAction::MigrationSucceeded {
                        epoch,
                        local,
                        remote,
                        port_only,
                    });
                }
                MigrationDriverAction::MigrationFailed { remote } => {
                    out.push(SelectedPathAction::MigrationFailed { remote });
                }
            }
        }
        Ok(out)
    }
}

fn role_endpoints(
    role: ReachRole,
    local: SocketAddr,
    remote: SocketAddr,
) -> (SocketAddr, SocketAddr) {
    match role {
        ReachRole::Offerer => (local, remote),
        ReachRole::Joiner => (remote, local),
    }
}

impl fmt::Debug for SelectedPathDriver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectedPathDriver")
            .field("suite", &self.suite.suite_id())
            .field("path_key", &"[REDACTED]")
            .field("consent", &self.consent)
            .field("migration", &self.migration)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use vallum_crypto::{Randomness, SharedSecret};
    use vallum_crypto_sdk::Suite;

    use super::*;
    use crate::probe::exact_path_id;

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

    fn fixed_consent() -> ConsentConfig {
        ConsentConfig {
            min_refresh_ms: 5_000,
            max_refresh_ms: 5_000,
            ..ConsentConfig::default()
        }
    }

    fn driver<'a>(
        suite: &'a Suite,
        key: &[u8; 32],
        role: ReachRole,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> SelectedPathDriver<'a> {
        SelectedPathDriver::with_config(
            suite,
            SharedSecret::new(*key),
            role,
            local,
            remote,
            0,
            SelectedPathConfig {
                consent: fixed_consent(),
                migration: MigrationConfig::default(),
            },
        )
        .expect("selected path driver")
    }

    #[test]
    fn migration_echo_commits_and_rotates_freshness_context() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let b = addr("192.0.2.1:4000");
        let a = addr("192.0.2.2:4000");
        let a_new = addr("192.0.2.2:5000");
        let mut validating = driver(&suite, &key, ReachRole::Offerer, b, a);
        let mut peer = driver(&suite, &key, ReachRole::Joiner, a, b);
        let mut rng = TestRng(1);

        let triggered = validating
            .observe_authenticated_remote(b, a_new, 100, &mut rng, 0)
            .expect("migration trigger");
        let SelectedPathAction::SendProbe {
            purpose: SelectedProbePurpose::Migration,
            bytes: challenge,
            ..
        } = &triggered[0]
        else {
            panic!("migration trigger must emit a challenge")
        };

        let answered = peer
            .on_datagram(a, b, challenge, 1)
            .expect("peer exact-path input");
        let SelectedPathAction::SendProbe {
            purpose: SelectedProbePurpose::Migration,
            bytes: response,
            ..
        } = &answered[0]
        else {
            panic!("peer must echo the migration challenge")
        };
        let committed = validating
            .on_datagram(b, a_new, response, 2)
            .expect("migration response");
        assert!(committed.iter().any(|action| matches!(
            action,
            SelectedPathAction::MigrationSucceeded {
                epoch: 1,
                remote,
                port_only: true,
                ..
            } if *remote == a_new
        )));
        assert_eq!(validating.active_endpoints(), (b, a_new));
        assert_eq!(validating.active_epoch(), 1);
        let migrated = validating.status(2);
        assert_eq!(migrated.active_epoch, 1);
        assert_eq!(migrated.active_local, b);
        assert_eq!(migrated.active_remote, a_new);
        assert_eq!(migrated.consent.status, ConsentStatus::Active);
        assert_eq!(migrated.consent.expires_at_ms, 30_002);
        assert!(matches!(
            migrated.migration.phase,
            crate::migration::MigrationPhase::Idle
        ));
        // A successful commit resets the validation budget: it bounds
        // consecutive failures, not the lifetime of a roaming session.
        assert_eq!(migrated.migration.validation_attempts, 0);
        assert_eq!(migrated.migration.last_failure, None);

        validating.poll(&mut rng, 2).expect("schedule freshness");
        let freshness = validating.poll(&mut rng, 5_002).expect("freshness poll");
        let expected_id = exact_path_id(&suite, 1, b, a_new).expect("exact id");
        assert!(freshness.iter().any(|action| matches!(
            action,
            SelectedPathAction::SendProbe {
                purpose: SelectedProbePurpose::Freshness,
                identifier,
                ..
            } if *identifier == expected_id
        )));
    }

    #[test]
    fn status_snapshot_exposes_orthogonal_consent_migration_and_failure_state() {
        let suite = Suite::PostLatticeDual;
        let key = [43u8; 32];
        let b = addr("192.0.2.1:4000");
        let a = addr("192.0.2.2:4000");
        let a_new = addr("192.0.2.2:5000");
        let mut selected = driver(&suite, &key, ReachRole::Offerer, b, a);
        let mut rng = TestRng(1);

        let initial = selected.status(0);
        assert_eq!(initial.active_epoch, 0);
        assert_eq!((initial.active_local, initial.active_remote), (b, a));
        assert_eq!(initial.consent.status, ConsentStatus::Active);
        assert_eq!(initial.consent.expires_at_ms, 30_000);
        assert_eq!(initial.consent.outstanding_challenges, 0);
        assert!(initial.consent.data_active);
        assert!(matches!(
            initial.migration.phase,
            crate::migration::MigrationPhase::Idle
        ));
        assert_eq!(initial.migration.validation_attempts, 0);
        assert_eq!(initial.migration.last_failure, None);
        assert!(selected
            .poll(&mut rng, 0)
            .expect("initial scheduling")
            .is_empty());

        let triggered = selected
            .observe_authenticated_remote(b, a_new, 100, &mut rng, 0)
            .expect("migration trigger");
        assert!(triggered.iter().any(|action| matches!(
            action,
            SelectedPathAction::SendProbe {
                purpose: SelectedProbePurpose::Migration,
                ..
            }
        )));
        let validating = selected.status(0);
        assert!(matches!(
            validating.migration.phase,
            crate::migration::MigrationPhase::Validating {
                epoch: 1,
                local,
                remote,
                attempts_sent: 1,
                max_attempts: 4,
                deadline_ms: 4_000,
                next_retransmit_ms: Some(500),
            } if local == b && remote == a_new
        ));
        assert_eq!(validating.migration.validation_attempts, 1);
        assert_eq!(validating.next_wake_ms, Some(500));

        let timeout_view = selected.status(4_000);
        assert!(matches!(
            timeout_view.migration.phase,
            crate::migration::MigrationPhase::Idle
        ));
        assert!(timeout_view.migration.last_failure.is_some());

        let expired = selected.poll(&mut rng, 4_000).expect("migration expiry");
        assert!(expired.iter().any(|action| matches!(
            action,
            SelectedPathAction::MigrationFailed { remote } if *remote == a_new
        )));
        let failed = selected.status(4_000);
        assert_eq!(failed.active_epoch, 0);
        assert_eq!((failed.active_local, failed.active_remote), (b, a));
        assert!(matches!(
            failed.migration.phase,
            crate::migration::MigrationPhase::Idle
        ));
        assert_eq!(
            failed.migration.last_failure,
            Some(crate::migration::MigrationFailure {
                epoch: 1,
                local: b,
                remote: a_new,
                reason: crate::migration::MigrationFailureReason::ValidationTimeout,
                attempts_sent: 1,
                occurred_at_ms: 4_000,
            })
        );
        assert_eq!(failed.consent.status, ConsentStatus::Active);
    }

    #[test]
    fn consent_expiry_revalidates_over_the_wire_and_restores() {
        let suite = Suite::PostLatticeDual;
        let key = [43u8; 32];
        let b = addr("192.0.2.1:4000");
        let a = addr("192.0.2.2:4000");
        let mut validating = driver(&suite, &key, ReachRole::Offerer, b, a);
        let mut peer = driver(&suite, &key, ReachRole::Joiner, a, b);
        let mut rng = TestRng(1);

        // Let consent lapse on the validating side without valid responses.
        let expired = validating.poll(&mut rng, 31_000).expect("expiry poll");
        assert!(expired
            .iter()
            .any(|action| matches!(action, SelectedPathAction::ConsentExpired)));

        // The host pauses ordinary traffic and revalidates the same tuple.
        assert!(validating.begin_consent_revalidation(31_000));
        let probes = validating
            .poll(&mut rng, 31_000)
            .expect("revalidation poll");
        let challenge = probes
            .iter()
            .find_map(|action| match action {
                SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Freshness,
                    bytes,
                    ..
                } => Some(*bytes),
                _ => None,
            })
            .expect("revalidation must emit a freshness challenge");

        // The peer answers through its migration echo responder: the challenge
        // arrives on the peer's active exact tuple, so the lifetime echo caps
        // must not silence continuous consent renewal.
        let answers = peer
            .on_datagram(a, b, &challenge, 31_001)
            .expect("peer consent input");
        let response = answers
            .iter()
            .find_map(|action| match action {
                SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Migration,
                    bytes,
                    ..
                } => Some(*bytes),
                _ => None,
            })
            .expect("peer must echo the consent challenge on its active path");

        let restored = validating
            .on_datagram(b, a, &response, 31_100)
            .expect("restore input");
        assert!(restored
            .iter()
            .any(|action| matches!(action, SelectedPathAction::ConsentRestored)));
        assert_eq!(
            validating.status(31_100).consent.status,
            ConsentStatus::Active
        );
    }

    #[test]
    fn symmetric_expiry_revalidates_both_directions_over_the_wire() {
        // The canonical NAT-reboot shape: BOTH sides lapse consent at the same
        // time — each host pauses, each begins revalidation. Restoration
        // depends on each side's migration echo responder still answering the
        // other's probes even though its own consent is expired: echo
        // admission keys on the committed exact tuple, never on consent state.
        let suite = Suite::PostLatticeDual;
        let key = [47u8; 32];
        let b = addr("192.0.2.1:4000");
        let a = addr("192.0.2.2:4000");
        let mut offerer = driver(&suite, &key, ReachRole::Offerer, b, a);
        let mut joiner = driver(&suite, &key, ReachRole::Joiner, a, b);
        let mut rng = TestRng(1);

        for expired in [
            offerer.poll(&mut rng, 31_000).expect("offerer expiry poll"),
            joiner.poll(&mut rng, 31_000).expect("joiner expiry poll"),
        ] {
            assert!(expired
                .iter()
                .any(|action| matches!(action, SelectedPathAction::ConsentExpired)));
        }

        assert!(offerer.begin_consent_revalidation(31_000));
        assert!(joiner.begin_consent_revalidation(31_000));

        let freshness_challenge = |actions: &[SelectedPathAction]| {
            actions.iter().find_map(|action| match action {
                SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Freshness,
                    bytes,
                    ..
                } => Some(*bytes),
                _ => None,
            })
        };
        let echo = |actions: &[SelectedPathAction]| {
            actions.iter().find_map(|action| match action {
                SelectedPathAction::SendProbe {
                    purpose: SelectedProbePurpose::Migration,
                    bytes,
                    ..
                } => Some(*bytes),
                _ => None,
            })
        };

        let c_offerer = freshness_challenge(
            &offerer
                .poll(&mut rng, 31_000)
                .expect("offerer revalidation poll"),
        )
        .expect("offerer must emit a revalidation challenge");
        let c_joiner = freshness_challenge(
            &joiner
                .poll(&mut rng, 31_000)
                .expect("joiner revalidation poll"),
        )
        .expect("joiner must emit a revalidation challenge");

        // Each side, itself expired and paused, still echoes the other's
        // challenge on the committed exact tuple.
        let r_joiner = echo(
            &offerer
                .on_datagram(b, a, &c_joiner, 31_001)
                .expect("offerer echo input"),
        )
        .expect("expired offerer must still echo the joiner's challenge");
        let r_offerer = echo(
            &joiner
                .on_datagram(a, b, &c_offerer, 31_001)
                .expect("joiner echo input"),
        )
        .expect("expired joiner must still echo the offerer's challenge");

        let restored_offerer = offerer
            .on_datagram(b, a, &r_offerer, 31_100)
            .expect("offerer restore input");
        assert!(restored_offerer
            .iter()
            .any(|action| matches!(action, SelectedPathAction::ConsentRestored)));
        let restored_joiner = joiner
            .on_datagram(a, b, &r_joiner, 31_100)
            .expect("joiner restore input");
        assert!(restored_joiner
            .iter()
            .any(|action| matches!(action, SelectedPathAction::ConsentRestored)));

        assert_eq!(offerer.status(31_100).consent.status, ConsentStatus::Active);
        assert_eq!(joiner.status(31_100).consent.status, ConsentStatus::Active);
    }

    #[test]
    fn consent_renews_continuously_on_the_active_path() {
        let suite = Suite::PostLatticeDual;
        let key = [44u8; 32];
        let b = addr("192.0.2.1:4000");
        let a = addr("192.0.2.2:4000");
        let mut offerer = driver(&suite, &key, ReachRole::Offerer, b, a);
        let mut joiner = driver(&suite, &key, ReachRole::Joiner, a, b);
        let mut rng = TestRng(1);

        // Drive both consent contexts for two minutes of simulated time,
        // routing every probe to the peer. RFC 7675 refreshes every 4-6s, so
        // this is ~24 renewals per direction — far past the unvalidated-tuple
        // echo caps (8/tuple, 32/session). A healthy active path must never
        // expire because its renewal echoes were capped.
        let mut now = 0u64;
        let mut queue: Vec<(SocketAddr, SocketAddr, [u8; PATH_PROBE_LEN])> = Vec::new();
        while now <= 120_000 {
            for action in offerer.poll(&mut rng, now).expect("offerer poll") {
                match action {
                    SelectedPathAction::SendProbe {
                        local,
                        remote,
                        bytes,
                        ..
                    } => queue.push((local, remote, bytes)),
                    SelectedPathAction::ConsentExpired => {
                        panic!("offerer consent expired on a healthy path at {now} ms")
                    }
                    _ => {}
                }
            }
            for action in joiner.poll(&mut rng, now).expect("joiner poll") {
                match action {
                    SelectedPathAction::SendProbe {
                        local,
                        remote,
                        bytes,
                        ..
                    } => queue.push((local, remote, bytes)),
                    SelectedPathAction::ConsentExpired => {
                        panic!("joiner consent expired on a healthy path at {now} ms")
                    }
                    _ => {}
                }
            }
            while let Some((local, remote, bytes)) = queue.pop() {
                // on_datagram takes the receiver's exact tuple.
                let actions = if local == b {
                    joiner
                        .on_datagram(remote, local, &bytes, now)
                        .expect("joiner input")
                } else {
                    offerer
                        .on_datagram(remote, local, &bytes, now)
                        .expect("offerer input")
                };
                for action in actions {
                    match action {
                        SelectedPathAction::SendProbe {
                            local,
                            remote,
                            bytes,
                            ..
                        } => queue.push((local, remote, bytes)),
                        SelectedPathAction::ConsentExpired => {
                            panic!("consent expired on a healthy active path at {now} ms")
                        }
                        _ => {}
                    }
                }
            }
            now += 100;
        }
        assert_eq!(offerer.status(now).consent.status, ConsentStatus::Active);
        assert_eq!(joiner.status(now).consent.status, ConsentStatus::Active);
        assert!(offerer.probe_stats().responses_received >= 20);
        assert!(joiner.probe_stats().responses_received >= 20);
    }
}
