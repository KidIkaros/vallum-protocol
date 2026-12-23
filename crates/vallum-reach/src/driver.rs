// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO driver coupling the direct-path checklist to `VRP2` wire probes.
//!
//! The driver owns no socket, clock, or randomness source. It consumes exact
//! UDP tuple metadata and monotonic time, draws transaction identifiers from a
//! caller-supplied randomness source, and emits fully encoded probe datagrams
//! for the host to send. It implements only initial exchanged-candidate path
//! validation and nomination, including initial probe seed budgets and inbound
//! response rate limits. Migration validation, migration-specific
//! anti-amplification accounting, and consent freshness remain separate slices.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use vallum_crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::checklist::{PathAction, PathChecklist, PathChecklistStatus};
use crate::probe::{
    candidate_pair_id, decode_path_probe, encode_path_probe, PathProbeKind, PATH_PROBE_LEN,
    PATH_PROBE_TRANSACTION_LEN,
};
use crate::ReachError;

/// Local anti-amplification and probe-response policy for initial validation.
///
/// These values are local policy, not wire consensus constants. The defaults
/// implement ADR-0064's initial validation-session budgets: unvalidated tuples
/// receive only a small authenticated-exchange seed allowance, while answers
/// to inbound requests are count- and interval-limited because even same-size
/// responses can be reflected toward victim tuples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeSecurityPolicy {
    /// Seed bytes available for locally initiated challenges to one unvalidated remote tuple.
    pub initial_seed_bytes_per_tuple: usize,
    /// Seed bytes available across one whole initial validation session.
    pub initial_seed_bytes_session: usize,
    /// Maximum inbound challenge/nomination requests answered for one pair.
    pub max_answered_requests_per_pair: usize,
    /// Maximum inbound challenge/nomination requests answered in one session.
    pub max_answered_requests_session: usize,
    /// Minimum spacing between answered requests on one pair.
    pub min_answered_request_interval_ms: u64,
}

impl Default for ProbeSecurityPolicy {
    fn default() -> Self {
        Self {
            initial_seed_bytes_per_tuple: 552,
            initial_seed_bytes_session: 16_384,
            max_answered_requests_per_pair: 8,
            max_answered_requests_session: 128,
            min_answered_request_interval_ms: 20,
        }
    }
}

/// Action emitted by the sans-IO probe driver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathDriverAction {
    /// Send one fully encoded `VRP2` datagram.
    SendProbe {
        /// Candidate-pair index.
        pair: usize,
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier carried by the datagram.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Local socket address/base from which the host must send.
        local: SocketAddr,
        /// Remote destination socket address.
        remote: SocketAddr,
        /// Fixed-size wire datagram.
        bytes: [u8; PATH_PROBE_LEN],
    },
    /// A locally initiated probe was not emitted because the initial validation seed budget is exhausted.
    ///
    /// The affected pair is failed closed so budget exhaustion cannot leave the
    /// checklist waiting forever.
    ProbeSuppressed {
        /// Candidate-pair index.
        pair: usize,
        /// Probe kind that was suppressed.
        kind: PathProbeKind,
        /// Local socket address/base that would have been used.
        local: SocketAddr,
        /// Remote destination whose seed budget was insufficient.
        remote: SocketAddr,
    },
    /// One candidate pair has been nominated and may carry ordinary traffic.
    Selected {
        /// Selected candidate-pair index.
        pair: usize,
        /// Exact local base socket validated for ordinary traffic.
        local: SocketAddr,
        /// Exact remote candidate socket validated for ordinary traffic.
        remote: SocketAddr,
    },
    /// Every exchanged candidate pair failed validation or nomination.
    NoDirectPath,
}

/// Sans-IO `VRP2` driver for one Reach path-validation session.
///
/// The suite reference, path key, exchange role, and checklist are fixed for
/// the lifetime of the driver. The driver owns a shared handle to the path key
/// so it can live inside per-peer application state without borrowing from
/// that same state; [`SharedSecret`] scrubs the key bytes when the last handle
/// is dropped.
pub struct PathProbeDriver<'a> {
    suite: &'a dyn CryptoSuite,
    path_key: Arc<SharedSecret>,
    checklist: PathChecklist,
    security_policy: ProbeSecurityPolicy,
    seed_sent_total: usize,
    seed_sent_by_tuple: Vec<(SocketAddr, usize)>,
    answered_requests_total: usize,
    answered_requests_per_pair: Vec<usize>,
    answered_last_ms_per_pair: Vec<Option<u64>>,
    announced_terminal: Option<PathChecklistStatus>,
}

impl<'a> PathProbeDriver<'a> {
    /// Construct a driver from a checklist and its session path key.
    ///
    /// The checklist's pair identifiers must be the canonical
    /// [`candidate_pair_id`] values for its candidate pairs under `suite`.
    /// This fail-fast check prevents a locally misconstructed checklist from
    /// emitting probes whose responses can never be recognized.
    pub fn new(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        checklist: PathChecklist,
    ) -> Result<Self, ReachError> {
        Self::with_policy(suite, path_key, checklist, ProbeSecurityPolicy::default())
    }

    /// Construct a driver with explicit local probe-security policy.
    ///
    /// The key may be passed as a [`SharedSecret`] (the driver takes ownership)
    /// or as a shared [`Arc`] handle (the driver shares ownership).
    pub fn with_policy(
        suite: &'a dyn CryptoSuite,
        path_key: impl Into<Arc<SharedSecret>>,
        checklist: PathChecklist,
        security_policy: ProbeSecurityPolicy,
    ) -> Result<Self, ReachError> {
        if security_policy.initial_seed_bytes_per_tuple == 0
            || security_policy.initial_seed_bytes_session == 0
            || security_policy.max_answered_requests_per_pair == 0
            || security_policy.max_answered_requests_session == 0
            || security_policy.min_answered_request_interval_ms == 0
        {
            return Err(ReachError::WireFormat("invalid probe security policy"));
        }
        for pair in 0..checklist.pair_count() {
            let candidate_pair = checklist
                .pair(pair)
                .ok_or(ReachError::WireFormat("checklist pair missing"))?;
            let expected = candidate_pair_id(suite, candidate_pair)?;
            if checklist.pair_id(pair) != Some(&expected) {
                return Err(ReachError::WireFormat("checklist pair id mismatch"));
            }
        }
        let pair_count = checklist.pair_count();
        Ok(Self {
            suite,
            path_key: path_key.into(),
            checklist,
            security_policy,
            seed_sent_total: 0,
            seed_sent_by_tuple: Vec::new(),
            answered_requests_total: 0,
            answered_requests_per_pair: vec![0; pair_count],
            answered_last_ms_per_pair: vec![None; pair_count],
            announced_terminal: None,
        })
    }

    /// Borrow the underlying checklist.
    pub fn checklist(&self) -> &PathChecklist {
        &self.checklist
    }

    /// Current high-level validation status.
    pub fn status(&self) -> PathChecklistStatus {
        self.checklist.status()
    }

    /// Next time at which `poll` should be called, if any transaction is outstanding.
    pub fn next_wake_ms(&self) -> Option<u64> {
        self.checklist.next_wake_ms()
    }

    /// Begin or continue checklist operation without processing an inbound datagram.
    ///
    /// The first call starts the conservative default driver policy: deferred
    /// triggered checks first, controlling-side nomination when eligible, then
    /// ordinary waiting checks subject to the checklist's outstanding cap.
    pub fn start(
        &mut self,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<PathDriverAction>, ReachError> {
        let mut out = Vec::new();
        self.drive(rng, now_ms, &mut out)?;
        self.emit_terminal(&mut out);
        Ok(out)
    }

    /// Drive retransmissions, expiry, and newly eligible checks at `now_ms`.
    pub fn poll(
        &mut self,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<PathDriverAction>, ReachError> {
        let mut out = Vec::new();
        let poll = self.checklist.poll(now_ms);
        self.encode_actions(poll.actions, &mut out)?;
        self.drive(rng, now_ms, &mut out)?;
        self.emit_terminal(&mut out);
        Ok(out)
    }

    /// Process one inbound UDP datagram observed on exact tuple `local`/`remote`.
    ///
    /// Unauthenticated, malformed, or wrong-version datagrams are ignored
    /// indistinguishably. An authenticated probe is fed to the checklist using
    /// the peer role opposite the driver's local role.
    pub fn on_datagram(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        datagram: &[u8],
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Result<Vec<PathDriverAction>, ReachError> {
        let mut out = Vec::new();
        let sender_role = self.checklist.role().peer();
        let Some(probe) =
            decode_path_probe(self.suite, self.path_key.as_bytes(), sender_role, datagram)
        else {
            return Ok(out);
        };
        if matches!(
            probe.kind,
            PathProbeKind::Challenge | PathProbeKind::Nomination
        ) && !self.admit_inbound_request(&probe.pair_id, now_ms)
        {
            return Ok(out);
        }
        let actions = self.checklist.on_probe(&probe, local, remote, now_ms);
        self.encode_actions(actions, &mut out)?;
        self.drive(rng, now_ms, &mut out)?;
        self.emit_terminal(&mut out);
        Ok(out)
    }

    fn drive(
        &mut self,
        rng: &mut dyn Randomness,
        now_ms: u64,
        out: &mut Vec<PathDriverAction>,
    ) -> Result<(), ReachError> {
        while self.checklist.outstanding_len() < self.checklist.max_outstanding() {
            let Some(pair) = self.checklist.next_triggered_pair() else {
                break;
            };
            self.start_random(pair, PathProbeKind::Challenge, rng, now_ms, out)?;
        }

        if self.checklist.outstanding_len() < self.checklist.max_outstanding() {
            if let Some(pair) = self.checklist.nomination_candidate() {
                self.start_random(pair, PathProbeKind::Nomination, rng, now_ms, out)?;
            }
        }

        while self.checklist.outstanding_len() < self.checklist.max_outstanding() {
            let Some(pair) = self.checklist.next_waiting_pair() else {
                break;
            };
            self.start_random(pair, PathProbeKind::Challenge, rng, now_ms, out)?;
        }
        Ok(())
    }

    fn start_random(
        &mut self,
        pair: usize,
        kind: PathProbeKind,
        rng: &mut dyn Randomness,
        now_ms: u64,
        out: &mut Vec<PathDriverAction>,
    ) -> Result<(), ReachError> {
        if self.seed_required(pair, kind) && !self.seed_available(pair) {
            self.suppress_probe(pair, kind, out);
            return Ok(());
        }
        let mut transaction = [0u8; PATH_PROBE_TRANSACTION_LEN];
        rng.fill(&mut transaction);
        let actions = self
            .checklist
            .start_probe(pair, kind, transaction, now_ms)?;
        self.encode_actions(actions, out)
    }

    fn encode_actions(
        &mut self,
        actions: Vec<PathAction>,
        out: &mut Vec<PathDriverAction>,
    ) -> Result<(), ReachError> {
        for action in actions {
            match action {
                PathAction::SendProbe {
                    pair,
                    kind,
                    transaction,
                    local,
                    remote,
                } => {
                    let candidate_pair = *self
                        .checklist
                        .pair(pair)
                        .ok_or(ReachError::WireFormat("checklist action pair missing"))?;
                    if self.seed_required(pair, kind) {
                        if !self.seed_available(pair) {
                            self.suppress_probe(pair, kind, out);
                            continue;
                        }
                        self.charge_seed(pair);
                    }
                    let bytes = encode_path_probe(
                        self.suite,
                        self.path_key.as_bytes(),
                        self.checklist.role(),
                        kind,
                        &transaction,
                        &candidate_pair,
                    )?;
                    out.push(PathDriverAction::SendProbe {
                        pair,
                        kind,
                        transaction,
                        local,
                        remote,
                        bytes,
                    });
                }
                PathAction::NeedTriggeredCheck { .. } => {
                    // Triggered checks are started by `drive` in pair order when
                    // outstanding-transaction capacity is available. The action
                    // remains important for users of the lower-level checklist.
                }
            }
        }
        Ok(())
    }

    fn admit_inbound_request(&mut self, pair_id: &[u8; 16], now_ms: u64) -> bool {
        let Some(pair) = (0..self.checklist.pair_count())
            .find(|&pair| self.checklist.pair_id(pair) == Some(pair_id))
        else {
            return true;
        };
        if self.answered_requests_per_pair[pair]
            >= self.security_policy.max_answered_requests_per_pair
            || self.answered_requests_total >= self.security_policy.max_answered_requests_session
        {
            return false;
        }
        let ready = self.answered_last_ms_per_pair[pair].map_or(0, |last| {
            last.saturating_add(self.security_policy.min_answered_request_interval_ms)
        });
        if ready > now_ms {
            return false;
        }
        self.answered_requests_per_pair[pair] += 1;
        self.answered_requests_total += 1;
        self.answered_last_ms_per_pair[pair] = Some(now_ms);
        true
    }

    fn seed_required(&self, pair: usize, kind: PathProbeKind) -> bool {
        kind == PathProbeKind::Challenge && !self.checklist.valid()[pair]
    }

    fn seed_sent_tuple(&self, remote: SocketAddr) -> usize {
        self.seed_sent_by_tuple
            .iter()
            .find(|(tuple, _)| *tuple == remote)
            .map_or(0, |(_, sent)| *sent)
    }

    fn seed_available(&self, pair: usize) -> bool {
        let Some((_, remote)) = self.checklist.pair_endpoints(pair) else {
            return false;
        };
        self.seed_sent_tuple(remote).saturating_add(PATH_PROBE_LEN)
            <= self.security_policy.initial_seed_bytes_per_tuple
            && self.seed_sent_total.saturating_add(PATH_PROBE_LEN)
                <= self.security_policy.initial_seed_bytes_session
    }

    fn charge_seed(&mut self, pair: usize) {
        let Some((_, remote)) = self.checklist.pair_endpoints(pair) else {
            return;
        };
        if let Some((_, sent)) = self
            .seed_sent_by_tuple
            .iter_mut()
            .find(|(tuple, _)| *tuple == remote)
        {
            *sent = sent.saturating_add(PATH_PROBE_LEN);
        } else {
            self.seed_sent_by_tuple.push((remote, PATH_PROBE_LEN));
        }
        self.seed_sent_total = self.seed_sent_total.saturating_add(PATH_PROBE_LEN);
    }

    fn suppress_probe(
        &mut self,
        pair: usize,
        kind: PathProbeKind,
        out: &mut Vec<PathDriverAction>,
    ) {
        self.checklist.fail_pair(pair);
        if let Some((local, remote)) = self.checklist.pair_endpoints(pair) {
            out.push(PathDriverAction::ProbeSuppressed {
                pair,
                kind,
                local,
                remote,
            });
        }
    }

    fn emit_terminal(&mut self, out: &mut Vec<PathDriverAction>) {
        let status = self.checklist.status();
        if status == PathChecklistStatus::Running || self.announced_terminal == Some(status) {
            return;
        }
        match status {
            PathChecklistStatus::Running => {}
            PathChecklistStatus::Selected { pair } => {
                if let Some((local, remote)) = self.checklist.pair_endpoints(pair) {
                    out.push(PathDriverAction::Selected {
                        pair,
                        local,
                        remote,
                    });
                }
            }
            PathChecklistStatus::NoDirectPath => {
                out.push(PathDriverAction::NoDirectPath);
            }
        }
        self.announced_terminal = Some(status);
    }
}

impl fmt::Debug for PathProbeDriver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathProbeDriver")
            .field("suite", &self.suite.suite_id())
            .field("path_key", &"[REDACTED]")
            .field("checklist", &self.checklist)
            .field("security_policy", &self.security_policy)
            .field("seed_sent_total", &self.seed_sent_total)
            .field("answered_requests_total", &self.answered_requests_total)
            .field("announced_terminal", &self.announced_terminal)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::collections::VecDeque;
    use std::net::SocketAddr;

    use vallum_crypto::{Randomness, SharedSecret};
    use vallum_crypto_sdk::Suite;

    use super::*;
    use crate::path::{CandidatePair, ReachCandidate, ReachRole};
    use crate::probe::candidate_pair_id;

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

    fn checklist_pair(suite: &Suite) -> (CandidatePair, [u8; 16]) {
        let pair = CandidatePair::new(
            ReachCandidate::host(addr("192.0.2.1:4000")),
            ReachCandidate::host(addr("192.0.2.2:4000")),
        );
        let pair_id = candidate_pair_id(suite, &pair).expect("test pair id");
        (pair, pair_id)
    }

    fn checklist(role: ReachRole, suite: &Suite) -> PathChecklist {
        let (pair, pair_id) = checklist_pair(suite);
        let base = match role {
            ReachRole::Offerer => addr("192.0.2.1:4000"),
            ReachRole::Joiner => addr("192.0.2.2:4000"),
        };
        PathChecklist::new(role, vec![pair], vec![pair_id], vec![base]).expect("test checklist")
    }

    #[test]
    fn start_emits_authenticated_wire_challenge() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut driver = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        let actions = driver.start(&mut rng, 0).expect("driver start");
        assert_eq!(actions.len(), 1);
        let PathDriverAction::SendProbe {
            kind,
            transaction,
            local,
            remote,
            bytes,
            ..
        } = &actions[0]
        else {
            panic!("first driver action must be a probe send");
        };
        assert_eq!(*kind, PathProbeKind::Challenge);
        assert_eq!(*local, addr("192.0.2.1:4000"));
        assert_eq!(*remote, addr("192.0.2.2:4000"));
        let decoded = decode_path_probe(&suite, &path_key, ReachRole::Offerer, bytes)
            .expect("driver probe must authenticate");
        assert_eq!(decoded.transaction, *transaction);
        assert_eq!(decoded.pair_id, checklist_pair(&suite).1);
    }

    #[test]
    fn retransmission_reuses_the_same_wire_datagram() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut driver = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        let first = driver.start(&mut rng, 1_000).expect("driver start");
        let PathDriverAction::SendProbe {
            bytes: first_bytes, ..
        } = &first[0]
        else {
            panic!("first driver action must be a probe send");
        };
        assert!(driver.poll(&mut rng, 1_499).expect("poll").is_empty());
        let second = driver.poll(&mut rng, 1_500).expect("retransmission poll");
        let PathDriverAction::SendProbe {
            bytes: second_bytes,
            ..
        } = &second[0]
        else {
            panic!("retransmission action must be a probe send");
        };
        assert_eq!(first_bytes, second_bytes);
        assert_eq!(driver.next_wake_ms(), Some(2_500));
    }

    #[test]
    fn malformed_and_wrong_direction_datagrams_are_ignored() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut driver = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        assert!(driver
            .on_datagram(
                addr("192.0.2.1:4000"),
                addr("192.0.2.2:4000"),
                b"not a probe",
                &mut rng,
                0,
            )
            .expect("malformed input ignored")
            .is_empty());

        let sent = driver.start(&mut rng, 0).expect("driver start");
        let PathDriverAction::SendProbe { bytes, .. } = &sent[0] else {
            panic!("first driver action must be a probe send");
        };
        assert!(driver
            .on_datagram(
                addr("192.0.2.1:4000"),
                addr("192.0.2.2:4000"),
                bytes,
                &mut rng,
                1,
            )
            .expect("wrong-direction input ignored")
            .is_empty());
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Side {
        Offerer,
        Joiner,
    }

    fn deliver(
        receiver: &mut PathProbeDriver<'_>,
        action: &PathDriverAction,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Vec<PathDriverAction> {
        let PathDriverAction::SendProbe {
            local,
            remote,
            bytes,
            ..
        } = action
        else {
            return Vec::new();
        };
        receiver
            .on_datagram(*remote, *local, bytes, rng, now_ms)
            .expect("in-memory delivery")
    }

    #[test]
    fn two_wire_drivers_validate_and_nominate_one_pair() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut offerer = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
        )
        .expect("test driver");
        let mut joiner = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Joiner, &suite),
        )
        .expect("test driver");
        let mut offerer_rng = TestRng(1);
        let mut joiner_rng = TestRng(1_000);
        let mut queue = VecDeque::new();
        for action in offerer.start(&mut offerer_rng, 0).expect("offerer start") {
            queue.push_back((Side::Offerer, action));
        }

        let mut offerer_selected = false;
        let mut joiner_selected = false;
        for step in 0..32 {
            let Some((source, action)) = queue.pop_front() else {
                break;
            };
            let (destination, produced) = match source {
                Side::Offerer => (
                    Side::Joiner,
                    deliver(
                        &mut joiner,
                        &action,
                        &mut joiner_rng,
                        (step as u64 + 1) * 25,
                    ),
                ),
                Side::Joiner => (
                    Side::Offerer,
                    deliver(
                        &mut offerer,
                        &action,
                        &mut offerer_rng,
                        (step as u64 + 1) * 25,
                    ),
                ),
            };
            for produced_action in produced {
                match produced_action {
                    PathDriverAction::SendProbe { .. } => {
                        queue.push_back((destination, produced_action));
                    }
                    PathDriverAction::Selected { .. } => match destination {
                        Side::Offerer => offerer_selected = true,
                        Side::Joiner => joiner_selected = true,
                    },
                    PathDriverAction::NoDirectPath => {
                        panic!("in-memory lossless path must not fail")
                    }
                    PathDriverAction::ProbeSuppressed { .. } => {
                        panic!("lossless in-memory path must not exhaust probe budget")
                    }
                }
            }
        }
        assert!(offerer_selected);
        assert!(joiner_selected);
        assert_eq!(offerer.status(), PathChecklistStatus::Selected { pair: 0 });
        assert_eq!(joiner.status(), PathChecklistStatus::Selected { pair: 0 });
    }

    #[test]
    fn deferred_triggered_check_precedes_nomination_when_capacity_frees() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let pairs = vec![
            CandidatePair::new(
                ReachCandidate::host(addr("192.0.2.1:4000")),
                ReachCandidate::host(addr("192.0.2.2:4000")),
            ),
            CandidatePair::new(
                ReachCandidate::host(addr("192.0.2.1:4001")),
                ReachCandidate::host(addr("192.0.2.2:4001")),
            ),
        ];
        let pair_ids = pairs
            .iter()
            .map(|pair| candidate_pair_id(&suite, pair).expect("test pair id"))
            .collect::<Vec<_>>();
        let config = crate::ChecklistConfig {
            max_outstanding: 1,
            ..crate::ChecklistConfig::default()
        };
        let checklist = PathChecklist::with_config(
            ReachRole::Joiner,
            pairs,
            pair_ids,
            vec![addr("192.0.2.2:4000"), addr("192.0.2.2:4001")],
            config,
        )
        .expect("test checklist");
        let pair0 = *checklist.pair(0).expect("pair zero");
        let pair1 = *checklist.pair(1).expect("pair one");
        let mut driver = PathProbeDriver::new(&suite, SharedSecret::new(path_key), checklist)
            .expect("test driver");
        let mut rng = TestRng(7);

        let initial = driver.start(&mut rng, 0).expect("driver start");
        assert_eq!(initial.len(), 1);
        let PathDriverAction::SendProbe {
            pair: initial_pair,
            transaction: initial_tx,
            ..
        } = initial[0]
        else {
            panic!("first driver action must be a probe send");
        };
        assert_eq!(initial_pair, 0);

        // A peer challenge on pair one is answered immediately, but its
        // reciprocal triggered check is deferred while pair zero occupies the
        // single outstanding-transaction slot.
        let peer_challenge_tx = [9; 16];
        let peer_challenge = encode_path_probe(
            &suite,
            &path_key,
            ReachRole::Offerer,
            PathProbeKind::Challenge,
            &peer_challenge_tx,
            &pair1,
        )
        .expect("encode peer challenge");
        let challenged = driver
            .on_datagram(
                addr("192.0.2.2:4001"),
                addr("192.0.2.1:4001"),
                &peer_challenge,
                &mut rng,
                1,
            )
            .expect("peer challenge");
        assert_eq!(challenged.len(), 1);
        assert!(matches!(
            challenged[0],
            PathDriverAction::SendProbe {
                pair: 1,
                kind: PathProbeKind::Response,
                ..
            }
        ));

        // When the pair-zero response frees the outstanding slot, the deferred
        // reciprocal check wins over nomination of the newly valid pair zero.
        let pair0_response = encode_path_probe(
            &suite,
            &path_key,
            ReachRole::Offerer,
            PathProbeKind::Response,
            &initial_tx,
            &pair0,
        )
        .expect("encode pair zero response");
        let freed = driver
            .on_datagram(
                addr("192.0.2.2:4000"),
                addr("192.0.2.1:4000"),
                &pair0_response,
                &mut rng,
                2,
            )
            .expect("pair zero response");
        assert_eq!(freed.len(), 1);
        assert!(matches!(
            freed[0],
            PathDriverAction::SendProbe {
                pair: 1,
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
    }

    #[test]
    fn driver_rejects_mismatched_checklist_pair_identity() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let (pair, _) = checklist_pair(&suite);
        let bad_checklist = PathChecklist::new(
            ReachRole::Offerer,
            vec![pair],
            vec![[7; 16]],
            vec![addr("192.0.2.1:4000")],
        )
        .expect("bad identity checklist fixture");
        assert!(PathProbeDriver::new(&suite, SharedSecret::new(path_key), bad_checklist).is_err());
    }

    #[test]
    fn per_tuple_seed_budget_suppresses_excess_retransmission() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let policy = ProbeSecurityPolicy {
            initial_seed_bytes_per_tuple: PATH_PROBE_LEN,
            ..ProbeSecurityPolicy::default()
        };
        let mut driver = PathProbeDriver::with_policy(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
            policy,
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        let first = driver.start(&mut rng, 1_000).expect("driver start");
        assert!(matches!(
            first[0],
            PathDriverAction::SendProbe {
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
        let retransmission = driver.poll(&mut rng, 1_500).expect("retransmission poll");
        assert_eq!(retransmission.len(), 2);
        assert!(matches!(
            retransmission[0],
            PathDriverAction::ProbeSuppressed {
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
        assert_eq!(retransmission[1], PathDriverAction::NoDirectPath);
    }

    #[test]
    fn answered_request_spacing_is_enforced_per_pair() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut driver = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Joiner, &suite),
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        let pair = *driver.checklist().pair(0).expect("pair");
        for (transaction_byte, now, expect_response) in
            [(1u8, 0u64, true), (2u8, 10u64, false), (3u8, 20u64, true)]
        {
            let tx = [transaction_byte; 16];
            let challenge = encode_path_probe(
                &suite,
                &path_key,
                ReachRole::Offerer,
                PathProbeKind::Challenge,
                &tx,
                &pair,
            )
            .expect("encode challenge");
            let out = driver
                .on_datagram(
                    addr("192.0.2.2:4000"),
                    addr("192.0.2.1:4000"),
                    &challenge,
                    &mut rng,
                    now,
                )
                .expect("challenge input");
            assert_eq!(
                out.iter().any(|action| matches!(
                    action,
                    PathDriverAction::SendProbe {
                        kind: PathProbeKind::Response,
                        ..
                    }
                )),
                expect_response
            );
        }
    }

    #[test]
    fn terminal_no_direct_path_is_reported_once() {
        let suite = Suite::PostLatticeDual;
        let path_key = [42u8; 32];
        let mut driver = PathProbeDriver::new(
            &suite,
            SharedSecret::new(path_key),
            checklist(ReachRole::Offerer, &suite),
        )
        .expect("test driver");
        let mut rng = TestRng(1);
        driver.start(&mut rng, 0).expect("driver start");
        let expired = driver.poll(&mut rng, 4_000).expect("expiry poll");
        assert_eq!(expired, vec![PathDriverAction::NoDirectPath]);
        assert!(driver.poll(&mut rng, 8_000).expect("later poll").is_empty());
    }
}
