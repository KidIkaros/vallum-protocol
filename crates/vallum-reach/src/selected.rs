// SPDX-License-Identifier: Apache-2.0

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
use crate::freshness::{ConsentConfig, ConsentFreshness, ConsentStatus};
use crate::migration::{MigrationConfig, MigrationValidator};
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
}
