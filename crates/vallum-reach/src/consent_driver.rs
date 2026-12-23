// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO wire driver for exact-path consent-freshness probes.
//!
//! The driver connects [`ConsentFreshness`] to authenticated `VRP2` datagrams.
//! It owns no socket, clock, or randomness source and is scoped strictly to
//! post-selection freshness on one exact path. It validates responses to local
//! challenges; inbound exact-path challenges are left to the composed driver's
//! rate-limited echo responder so freshness cannot become an unbounded response
//! oracle.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use vallum_crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::freshness::{ConsentAction, ConsentFreshness, ConsentStatus};
use crate::probe::{
    decode_path_probe, encode_path_probe_with_id, PathProbeKind, PATH_PROBE_LEN,
    PATH_PROBE_TRANSACTION_LEN,
};
use crate::ReachError;

/// Action emitted by the consent probe driver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentDriverAction {
    /// Send one fully encoded `VRP2` freshness datagram.
    SendProbe {
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier carried by the datagram.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Exact local selected socket.
        local: SocketAddr,
        /// Exact remote selected socket.
        remote: SocketAddr,
        /// Fixed-size wire datagram.
        bytes: [u8; PATH_PROBE_LEN],
    },
    /// Consent expired; ordinary traffic must stop pending fresh path validation.
    ConsentExpired,
    /// A revalidation probe on the same exact tuple restored expired consent.
    ConsentRestored,
}

/// Sans-IO wire driver for one consent-freshness context.
///
/// The driver owns a shared handle to the path key so it can live inside
/// per-peer application state without borrowing from that same state.
/// [`SharedSecret`] scrubs the key bytes when the last handle is dropped.
pub struct ConsentProbeDriver<'a> {
    suite: &'a dyn CryptoSuite,
    path_key: Arc<SharedSecret>,
    freshness: ConsentFreshness,
}

impl<'a> ConsentProbeDriver<'a> {
    /// Construct a wire driver around an existing freshness state machine.
    ///
    /// The key may be passed as a [`SharedSecret`] (the driver takes ownership)
    /// or as a shared [`Arc`] handle (the driver shares ownership).
    pub fn new(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        freshness: ConsentFreshness,
    ) -> Self {
        Self {
            suite,
            path_key: path_key.into(),
            freshness,
        }
    }

    /// Borrow the underlying freshness state machine.
    pub fn freshness(&self) -> &ConsentFreshness {
        &self.freshness
    }

    /// Mutably borrow the underlying freshness state machine.
    pub fn freshness_mut(&mut self) -> &mut ConsentFreshness {
        &mut self.freshness
    }

    /// Current consent status at `now_ms`.
    pub fn status(&self, now_ms: u64) -> ConsentStatus {
        self.freshness.status(now_ms)
    }

    /// Next time at which `poll` should be called.
    pub fn next_wake_ms(&self) -> Option<u64> {
        self.freshness.next_wake_ms()
    }

    /// Drive consent expiry and freshness-challenge scheduling.
    pub fn poll(
        &mut self,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<ConsentDriverAction>, ReachError> {
        let actions = self.freshness.poll(rng, now_ms);
        self.encode_actions(actions)
    }

    /// Begin revalidating expired consent on the same exact tuple.
    ///
    /// See [`ConsentFreshness::begin_revalidation`]. The host must keep
    /// ordinary traffic paused until [`ConsentDriverAction::ConsentRestored`].
    pub fn begin_revalidation(&mut self, now_ms: u64) -> bool {
        self.freshness.begin_revalidation(now_ms)
    }

    /// Process one inbound UDP datagram observed on exact tuple `local`/`remote`.
    ///
    /// Unauthenticated, malformed, wrong-domain, or wrong-direction datagrams
    /// are ignored indistinguishably by this driver.
    pub fn on_datagram(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<ConsentDriverAction>, ReachError> {
        let sender_role = self.freshness.role().peer();
        let Some(probe) =
            decode_path_probe(self.suite, self.path_key.as_bytes(), sender_role, datagram)
        else {
            return Ok(vec![]);
        };
        let actions = self.freshness.on_probe(&probe, local, remote, now_ms);
        self.encode_actions(actions)
    }

    fn encode_actions(
        &self,
        actions: Vec<ConsentAction>,
    ) -> Result<Vec<ConsentDriverAction>, ReachError> {
        let mut out = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                ConsentAction::SendProbe {
                    kind,
                    transaction,
                    local,
                    remote,
                } => {
                    let bytes = encode_path_probe_with_id(
                        self.suite,
                        self.path_key.as_bytes(),
                        self.freshness.role(),
                        kind,
                        &transaction,
                        self.freshness.exact_id(),
                    )?;
                    out.push(ConsentDriverAction::SendProbe {
                        kind,
                        transaction,
                        local,
                        remote,
                        bytes,
                    });
                }
                ConsentAction::ConsentExpired => {
                    out.push(ConsentDriverAction::ConsentExpired);
                }
                ConsentAction::ConsentRestored => {
                    out.push(ConsentDriverAction::ConsentRestored);
                }
            }
        }
        Ok(out)
    }
}

impl fmt::Debug for ConsentProbeDriver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentProbeDriver")
            .field("suite", &self.suite.suite_id())
            .field("path_key", &"[REDACTED]")
            .field("freshness", &self.freshness)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use vallum_crypto::{Randomness, SharedSecret};
    use vallum_crypto_sdk::Suite;

    use super::*;
    use crate::freshness::ConsentConfig;
    use crate::path::ReachRole;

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

    fn endpoints(role: ReachRole) -> (SocketAddr, SocketAddr) {
        match role {
            ReachRole::Offerer => (addr("192.0.2.1:4000"), addr("192.0.2.2:4000")),
            ReachRole::Joiner => (addr("192.0.2.2:4000"), addr("192.0.2.1:4000")),
        }
    }

    fn make_driver<'a>(
        suite: &'a Suite,
        key: &[u8; 32],
        role: ReachRole,
    ) -> ConsentProbeDriver<'a> {
        let (local, remote) = endpoints(role);
        let freshness =
            ConsentFreshness::for_selected_with_config(suite, 0, role, local, remote, 0, config())
                .expect("freshness fixture");
        ConsentProbeDriver::new(suite, SharedSecret::new(*key), freshness)
    }

    #[test]
    fn scheduled_challenge_is_wire_encoded_with_exact_path_identity() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key, ReachRole::Offerer);
        let mut rng = TestRng(1);
        assert!(driver.poll(&mut rng, 0).expect("schedule").is_empty());
        assert!(driver.poll(&mut rng, 4_999).expect("early").is_empty());
        let actions = driver.poll(&mut rng, 5_000).expect("challenge");
        assert_eq!(actions.len(), 1);
        let ConsentDriverAction::SendProbe {
            kind,
            transaction,
            bytes,
            ..
        } = &actions[0]
        else {
            panic!("freshness action must be a probe send")
        };
        assert_eq!(*kind, PathProbeKind::Challenge);
        let decoded = decode_path_probe(&suite, &key, ReachRole::Offerer, bytes)
            .expect("probe must authenticate");
        assert_eq!(decoded.transaction, *transaction);
        assert_eq!(&decoded.pair_id, driver.freshness().exact_id());
    }

    #[test]
    fn inbound_exact_path_challenge_is_not_an_unbounded_response_oracle() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key, ReachRole::Offerer);
        let tx = [9u8; PATH_PROBE_TRANSACTION_LEN];
        let challenge = encode_path_probe_with_id(
            &suite,
            &key,
            ReachRole::Joiner,
            PathProbeKind::Challenge,
            &tx,
            driver.freshness().exact_id(),
        )
        .expect("encode challenge");
        let (local, remote) = endpoints(ReachRole::Offerer);
        assert!(driver
            .on_datagram(local, remote, &challenge, 1_000)
            .expect("inbound challenge ignored")
            .is_empty());
    }

    #[test]
    fn direction_specific_exact_ids_are_not_answered_as_local_freshness() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut offerer = make_driver(&suite, &key, ReachRole::Offerer);
        let mut joiner = make_driver(&suite, &key, ReachRole::Joiner);
        let mut rng = TestRng(1);
        offerer.poll(&mut rng, 0).expect("schedule");
        let sent = offerer.poll(&mut rng, 5_000).expect("challenge");
        let ConsentDriverAction::SendProbe {
            local,
            remote,
            bytes,
            ..
        } = &sent[0]
        else {
            panic!("freshness action must be a probe send")
        };
        // The peer's consent driver cannot recompute the challenger's exact-path
        // identifier after NAT rebinding, and does not pretend otherwise. A
        // composed post-selection driver answers such challenges through the
        // rate-limited exact-path echo responder instead.
        assert!(joiner
            .on_datagram(*remote, *local, bytes, 5_001)
            .expect("joiner challenge input")
            .is_empty());
    }

    #[test]
    fn expiry_is_passed_to_the_host_and_wrong_direction_is_ignored() {
        let suite = Suite::PostLatticeDual;
        let key = [42u8; 32];
        let mut driver = make_driver(&suite, &key, ReachRole::Offerer);
        let mut rng = TestRng(1);
        driver.poll(&mut rng, 0).expect("schedule");
        assert_eq!(
            driver.poll(&mut rng, 30_000).expect("expiry"),
            vec![ConsentDriverAction::ConsentExpired]
        );

        let mut second = make_driver(&suite, &key, ReachRole::Offerer);
        let mut rng = TestRng(1);
        second.poll(&mut rng, 0).expect("schedule");
        let sent = second.poll(&mut rng, 5_000).expect("challenge");
        let ConsentDriverAction::SendProbe { bytes, .. } = &sent[0] else {
            panic!("freshness action must be a probe send")
        };
        let (local, remote) = endpoints(ReachRole::Offerer);
        assert!(second
            .on_datagram(local, remote, bytes, 5_001)
            .expect("wrong-direction input ignored")
            .is_empty());
    }
}
