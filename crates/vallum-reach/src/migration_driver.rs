// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO wire driver for post-selection migration validation.
//!
//! The driver connects [`MigrationValidator`] to authenticated `VRP2` datagrams.
//! It owns no socket, clock, or randomness source. Active-path freshness probes
//! are deliberately ignored here so hosts can route them to the consent driver
//! without migration producing duplicate echo responses.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use vallum_crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::migration::{MigrationAction, MigrationValidator};
use crate::probe::{
    decode_path_probe, encode_path_probe_with_id, PathProbeKind, PATH_PROBE_LEN,
    PATH_PROBE_TRANSACTION_LEN,
};
use crate::ReachError;

/// Action emitted by the migration probe driver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationDriverAction {
    /// Send one fully encoded `VRP2` migration datagram.
    SendProbe {
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Domain-separated exact-path identifier carried by the datagram.
        identifier: [u8; 16],
        /// Exact local socket.
        local: SocketAddr,
        /// Exact remote socket.
        remote: SocketAddr,
        /// Fixed-size wire datagram.
        bytes: [u8; PATH_PROBE_LEN],
    },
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

/// Sans-IO wire driver for one migration validator.
///
/// The driver owns a shared handle to the path key so it can live inside
/// per-peer application state without borrowing from that same state.
/// [`SharedSecret`] scrubs the key bytes when the last handle is dropped.
pub struct MigrationProbeDriver<'a> {
    suite: &'a dyn CryptoSuite,
    path_key: Arc<SharedSecret>,
    validator: MigrationValidator,
}

impl<'a> MigrationProbeDriver<'a> {
    /// Construct a wire driver around an existing migration validator.
    ///
    /// The key may be passed as a [`SharedSecret`] (the driver takes ownership)
    /// or as a shared [`Arc`] handle (the driver shares ownership).
    pub fn new(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        validator: MigrationValidator,
    ) -> Self {
        Self {
            suite,
            path_key: path_key.into(),
            validator,
        }
    }

    /// Borrow the underlying migration validator.
    pub fn validator(&self) -> &MigrationValidator {
        &self.validator
    }

    /// Next time at which `poll` should be called.
    pub fn next_wake_ms(&self) -> Option<u64> {
        self.validator.next_wake_ms()
    }

    /// Observe authenticated ordinary traffic arriving on exact tuple
    /// `local`/`remote`.
    ///
    /// The host must call this only after payload authentication succeeds. The
    /// driver treats the observation strictly as validation evidence and never
    /// as permission to migrate ordinary traffic directly.
    pub fn observe_authenticated_remote(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        bytes_received: usize,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<MigrationDriverAction>, ReachError> {
        let actions = self.validator.observe_authenticated_remote(
            self.suite,
            local,
            remote,
            bytes_received,
            rng,
            now_ms,
        )?;
        self.encode_actions(actions)
    }

    /// Process one inbound UDP datagram observed on exact tuple `local`/`remote`.
    ///
    /// Unauthenticated, malformed, wrong-direction, and active-freshness probes
    /// are ignored by this driver. Unknown authenticated challenges are handled
    /// by the migration validator's rate-limited echo-response policy.
    pub fn on_datagram(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<MigrationDriverAction>, ReachError> {
        let sender_role = self.validator.role().peer();
        let Some(probe) =
            decode_path_probe(self.suite, self.path_key.as_bytes(), sender_role, datagram)
        else {
            return Ok(vec![]);
        };
        let actions = self.validator.on_probe(&probe, local, remote, now_ms);
        self.encode_actions(actions)
    }

    /// Drive migration retransmission and expiry.
    pub fn poll(&mut self, now_ms: u64) -> Result<Vec<MigrationDriverAction>, ReachError> {
        let actions = self.validator.poll(now_ms);
        self.encode_actions(actions)
    }

    fn encode_actions(
        &self,
        actions: Vec<MigrationAction>,
    ) -> Result<Vec<MigrationDriverAction>, ReachError> {
        let mut out = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                MigrationAction::SendProbe {
                    kind,
                    transaction,
                    identifier,
                    local,
                    remote,
                } => {
                    let bytes = encode_path_probe_with_id(
                        self.suite,
                        self.path_key.as_bytes(),
                        self.validator.role(),
                        kind,
                        &transaction,
                        &identifier,
                    )?;
                    out.push(MigrationDriverAction::SendProbe {
                        kind,
                        transaction,
                        identifier,
                        local,
                        remote,
                        bytes,
                    });
                }
                MigrationAction::ProbeSuppressed { remote } => {
                    out.push(MigrationDriverAction::ProbeSuppressed { remote });
                }
                MigrationAction::MigrationSucceeded {
                    epoch,
                    local,
                    remote,
                    port_only,
                } => {
                    out.push(MigrationDriverAction::MigrationSucceeded {
                        epoch,
                        local,
                        remote,
                        port_only,
                    });
                }
                MigrationAction::MigrationFailed { remote } => {
                    out.push(MigrationDriverAction::MigrationFailed { remote });
                }
            }
        }
        Ok(out)
    }
}

impl fmt::Debug for MigrationProbeDriver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationProbeDriver")
            .field("suite", &self.suite.suite_id())
            .field("path_key", &"[REDACTED]")
            .field("validator", &self.validator)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use vallum_crypto::{Randomness, SharedSecret};
    use vallum_crypto_sdk::Suite;

    use super::*;
    use crate::path::ReachRole;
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

    fn offerer_addr() -> SocketAddr {
        addr("192.0.2.1:4000")
    }

    fn joiner_addr() -> SocketAddr {
        addr("192.0.2.2:4000")
    }

    fn make_driver<'a>(suite: &'a Suite, key: &[u8; 32]) -> MigrationProbeDriver<'a> {
        let validator =
            MigrationValidator::new(suite, ReachRole::Offerer, offerer_addr(), joiner_addr())
                .expect("validator fixture");
        MigrationProbeDriver::new(suite, SharedSecret::new(*key), validator)
    }

    fn trigger_driver(
        driver: &mut MigrationProbeDriver<'_>,
        remote: SocketAddr,
    ) -> Vec<MigrationDriverAction> {
        let mut rng = TestRng(1);
        let (active_local, _) = driver.validator().active_endpoints();
        driver
            .observe_authenticated_remote(active_local, remote, 100, &mut rng, 0)
            .expect("migration trigger")
    }

    #[test]
    fn migration_challenge_is_wire_encoded_with_exact_identifier() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key);
        let remote = addr("192.0.2.2:5000");
        let actions = trigger_driver(&mut driver, remote);
        assert_eq!(actions.len(), 1);
        let MigrationDriverAction::SendProbe {
            kind,
            transaction,
            identifier,
            bytes,
            ..
        } = &actions[0]
        else {
            panic!("migration trigger must emit a probe")
        };
        assert_eq!(*kind, PathProbeKind::Challenge);
        let decoded = decode_path_probe(&suite, &key, ReachRole::Offerer, bytes)
            .expect("challenge must authenticate");
        assert_eq!(decoded.transaction, *transaction);
        assert_eq!(decoded.pair_id, *identifier);
    }

    #[test]
    fn wire_response_commits_migration() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key);
        let remote = addr("192.0.2.2:5000");
        let actions = trigger_driver(&mut driver, remote);
        let MigrationDriverAction::SendProbe {
            transaction,
            identifier,
            ..
        } = actions[0]
        else {
            panic!("migration trigger must emit a probe")
        };
        let response = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Joiner,
            PathProbeKind::Response,
            &transaction,
            &identifier,
        )
        .expect("encode response");
        let out = driver
            .on_datagram(offerer_addr(), remote, &response, 100)
            .expect("response input");
        assert_eq!(
            out,
            vec![MigrationDriverAction::MigrationSucceeded {
                epoch: 1,
                local: offerer_addr(),
                remote,
                port_only: true,
            }]
        );
    }

    #[test]
    fn unknown_challenge_echo_is_wire_encoded_but_active_freshness_is_ignored() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key);
        let remote = addr("198.51.100.8:5000");
        let unknown_id = [8u8; 16];
        let challenge = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Joiner,
            PathProbeKind::Challenge,
            &[7u8; PATH_PROBE_TRANSACTION_LEN],
            &unknown_id,
        )
        .expect("encode challenge");
        let out = driver
            .on_datagram(offerer_addr(), remote, &challenge, 1_000)
            .expect("unknown challenge");
        assert_eq!(out.len(), 1);
        let MigrationDriverAction::SendProbe {
            kind,
            identifier,
            bytes,
            ..
        } = &out[0]
        else {
            panic!("unknown challenge must produce an echo response")
        };
        assert_eq!(*kind, PathProbeKind::Response);
        assert_eq!(*identifier, unknown_id);
        let decoded = decode_path_probe(&suite, &key, ReachRole::Offerer, bytes)
            .expect("echo must authenticate");
        assert_eq!(decoded.transaction, [7u8; PATH_PROBE_TRANSACTION_LEN]);

        let active_id = exact_path_id(&suite, 0, offerer_addr(), joiner_addr()).expect("active id");
        let freshness_challenge = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Joiner,
            PathProbeKind::Challenge,
            &[9u8; PATH_PROBE_TRANSACTION_LEN],
            &active_id,
        )
        .expect("encode freshness challenge");
        assert!(driver
            .on_datagram(offerer_addr(), joiner_addr(), &freshness_challenge, 2_000)
            .expect("freshness input ignored")
            .is_empty());
    }

    #[test]
    fn insufficient_byte_budget_surfaces_suppression() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key);
        let remote = addr("192.0.2.2:5000");
        let mut rng = TestRng(1);
        let out = driver
            .observe_authenticated_remote(offerer_addr(), remote, 20, &mut rng, 0)
            .expect("budget trigger");
        assert_eq!(out, vec![MigrationDriverAction::ProbeSuppressed { remote }]);
    }
}
