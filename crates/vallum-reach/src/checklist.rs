// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Sans-IO direct-path candidate checklist.
//!
//! This module consumes already-authenticated `VRP2` probes and owns pair
//! state, exact initial tuples, transaction uniqueness/expiry, retransmission
//! scheduling, valid pairs, and nomination state. It deliberately does not
//! encode/decode probes, own sockets, choose random transactions, or implement
//! anti-amplification budgeting.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use crate::path::{CandidatePair, ReachRole, MAX_CANDIDATE_PAIRS};
use crate::probe::{PathProbe, PathProbeKind, PATH_PROBE_TRANSACTION_LEN};
use crate::ReachError;

/// State of one candidate pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairState {
    /// No check is currently in progress.
    Waiting,
    /// A locally initiated transaction is outstanding.
    InProgress,
    /// At least one exact-tuple transaction succeeded.
    Succeeded,
    /// The pair exhausted or failed validation.
    Failed,
}

/// Local timing and resource policy for checklist operation.
///
/// These values are local interoperability-independent policy, not wire
/// constants. They are explicit so tests and host integrations can reason
/// about probe load and worst-case completion time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecklistConfig {
    /// Total lifetime of one transaction, including retransmissions.
    pub timeout_ms: u64,
    /// Delay before the first retransmission.
    pub initial_rto_ms: u64,
    /// Maximum retransmission delay after exponential backoff.
    pub max_rto_ms: u64,
    /// Maximum transmissions of one transaction, counting the initial send.
    pub max_attempts: u8,
    /// Maximum simultaneously outstanding locally initiated transactions.
    pub max_outstanding: usize,
    /// Minimum spacing between retransmitted probes emitted by `poll`.
    pub min_probe_interval_ms: u64,
    /// Maximum fresh nomination transactions for one valid pair.
    pub max_nomination_attempts: u8,
}

impl Default for ChecklistConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 4_000,
            initial_rto_ms: 500,
            max_rto_ms: 1_500,
            max_attempts: 4,
            max_outstanding: 8,
            min_probe_interval_ms: 20,
            max_nomination_attempts: 2,
        }
    }
}

impl ChecklistConfig {
    fn validate(self) -> Result<Self, ReachError> {
        if self.timeout_ms == 0
            || self.initial_rto_ms == 0
            || self.max_rto_ms < self.initial_rto_ms
            || self.max_attempts == 0
            || self.max_outstanding == 0
            || self.max_nomination_attempts == 0
        {
            return Err(ReachError::WireFormat(
                "invalid checklist timing configuration",
            ));
        }
        Ok(self)
    }
}

/// Result of time-driven checklist polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPoll {
    /// Probe actions to perform now.
    pub actions: Vec<PathAction>,
    /// Next time at which `poll` should be called, if any transaction is outstanding.
    pub next_wake_ms: Option<u64>,
}

/// High-level checklist outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathChecklistStatus {
    /// Checks or nomination are still in progress.
    Running,
    /// One pair has been nominated for ordinary traffic.
    Selected {
        /// Selected candidate-pair index.
        pair: usize,
    },
    /// Every candidate pair failed validation or nomination.
    NoDirectPath,
}

/// Action the host/runtime must perform for the checklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathAction {
    /// Send a probe of `kind` with `transaction` from `local` to `remote`.
    SendProbe {
        /// Candidate-pair index.
        pair: usize,
        /// Probe kind.
        kind: PathProbeKind,
        /// Transaction identifier.
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        /// Local base socket.
        local: SocketAddr,
        /// Remote advertised candidate.
        remote: SocketAddr,
    },
    /// An inbound challenge requires a locally generated reciprocal transaction.
    NeedTriggeredCheck {
        /// Candidate-pair index.
        pair: usize,
    },
}

#[derive(Debug, Clone)]
struct Outstanding {
    pair: usize,
    kind: PathProbeKind,
    transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
    deadline_ms: u64,
    next_send_ms: u64,
    rto_ms: u64,
    attempts_sent: u8,
}

/// ICE-lite checklist state for one Reach pairing session.
#[derive(Debug, Clone)]
pub struct PathChecklist {
    role: ReachRole,
    config: ChecklistConfig,
    pairs: Vec<CandidatePair>,
    pair_ids: Vec<[u8; 16]>,
    local_bases: Vec<SocketAddr>,
    states: Vec<PairState>,
    valid: Vec<bool>,
    outstanding: Vec<Outstanding>,
    triggered_pending: Vec<bool>,
    nomination_failures: Vec<u8>,
    nomination_pending_controlled: Option<usize>,
    nominated: Option<usize>,
    used_transactions: BTreeSet<[u8; PATH_PROBE_TRANSACTION_LEN]>,
    last_probe_send_ms: Option<u64>,
}

impl PathChecklist {
    /// Construct a checklist with default timing and resource policy.
    pub fn new(
        role: ReachRole,
        pairs: Vec<CandidatePair>,
        pair_ids: Vec<[u8; 16]>,
        local_bases: Vec<SocketAddr>,
    ) -> Result<Self, ReachError> {
        Self::with_config(
            role,
            pairs,
            pair_ids,
            local_bases,
            ChecklistConfig::default(),
        )
    }

    /// Construct a checklist. `local_bases[i]` is the private base used for `pairs[i]` on this host.
    pub fn with_config(
        role: ReachRole,
        mut pairs: Vec<CandidatePair>,
        mut pair_ids: Vec<[u8; 16]>,
        mut local_bases: Vec<SocketAddr>,
        config: ChecklistConfig,
    ) -> Result<Self, ReachError> {
        let config = config.validate()?;
        if pairs.is_empty()
            || pairs.len() > MAX_CANDIDATE_PAIRS
            || pairs.len() != pair_ids.len()
            || pairs.len() != local_bases.len()
        {
            return Err(ReachError::WireFormat("inconsistent checklist inputs"));
        }
        for (pair, base) in pairs.iter().zip(&local_bases) {
            let local = match role {
                ReachRole::Offerer => pair.offerer.address,
                ReachRole::Joiner => pair.joiner.address,
            };
            if local.is_ipv4() != base.is_ipv4() {
                return Err(ReachError::WireFormat("checklist base family differs"));
            }
        }

        // ICE-style pruning: checks are sent from a candidate's base, so pairs
        // with the same local base and identical remote candidate are redundant.
        // Inputs are already priority ordered; retain the first occurrence.
        let mut seen: Vec<(SocketAddr, SocketAddr)> = Vec::new();
        let mut keep = Vec::with_capacity(pairs.len());
        for (index, pair) in pairs.iter().enumerate() {
            let remote = match role {
                ReachRole::Offerer => pair.joiner.address,
                ReachRole::Joiner => pair.offerer.address,
            };
            let key = (local_bases[index], remote);
            if !seen.contains(&key) {
                seen.push(key);
                keep.push(index);
            }
        }
        if keep.len() != pairs.len() {
            pairs = keep.iter().map(|index| pairs[*index]).collect();
            pair_ids = keep.iter().map(|index| pair_ids[*index]).collect();
            local_bases = keep.iter().map(|index| local_bases[*index]).collect();
        }
        if pairs.is_empty() {
            return Err(ReachError::WireFormat(
                "checklist has no nonredundant pairs",
            ));
        }
        let len = pairs.len();
        Ok(Self {
            role,
            config,
            pairs,
            pair_ids,
            local_bases,
            states: vec![PairState::Waiting; len],
            valid: vec![false; len],
            outstanding: Vec::new(),
            triggered_pending: vec![false; len],
            nomination_failures: vec![0; len],
            nomination_pending_controlled: None,
            nominated: None,
            used_transactions: BTreeSet::new(),
            last_probe_send_ms: None,
        })
    }

    /// Current pair states.
    pub fn states(&self) -> &[PairState] {
        &self.states
    }
    /// Whether each pair is valid.
    pub fn valid(&self) -> &[bool] {
        &self.valid
    }
    /// Nominated pair index, once selected.
    pub fn nominated(&self) -> Option<usize> {
        self.nominated
    }

    /// Number of candidate pairs in this checklist.
    pub fn pair_count(&self) -> usize {
        self.pairs.len()
    }

    /// Borrow one role-oriented candidate pair by index.
    pub fn pair(&self, pair: usize) -> Option<&CandidatePair> {
        self.pairs.get(pair)
    }

    /// Borrow the checklist identifier for one candidate pair.
    pub fn pair_id(&self, pair: usize) -> Option<&[u8; 16]> {
        self.pair_ids.get(pair)
    }

    /// Exact local base and remote candidate endpoint for one pair.
    pub fn pair_endpoints(&self, pair: usize) -> Option<(SocketAddr, SocketAddr)> {
        if pair >= self.pairs.len() {
            return None;
        }
        Some((self.local_bases[pair], self.remote_addr(pair)))
    }

    /// Exchange/checklist role of the local peer.
    pub fn role(&self) -> ReachRole {
        self.role
    }

    /// Number of locally initiated transactions currently outstanding.
    pub fn outstanding_len(&self) -> usize {
        self.outstanding.len()
    }

    /// Configured maximum number of simultaneous outstanding transactions.
    pub fn max_outstanding(&self) -> usize {
        self.config.max_outstanding
    }

    /// Highest-priority pair with a deferred triggered reciprocal check.
    pub fn next_triggered_pair(&self) -> Option<usize> {
        if self.nominated.is_some() {
            return None;
        }
        (0..self.pairs.len()).find(|&pair| {
            self.triggered_pending[pair]
                && self.states[pair] != PairState::Failed
                && !self.outstanding.iter().any(|item| item.pair == pair)
        })
    }

    /// Highest-priority pair that has not yet been checked.
    pub fn next_waiting_pair(&self) -> Option<usize> {
        if self.nominated.is_some() {
            return None;
        }
        self.states.iter().enumerate().position(|(pair, state)| {
            *state == PairState::Waiting && !self.outstanding.iter().any(|item| item.pair == pair)
        })
    }

    /// Highest-priority valid pair awaiting controlling-side nomination.
    ///
    /// The initial policy is conservative: a lower-priority valid pair is not
    /// offered for nomination while any higher-priority pair may still succeed.
    /// Host policy may choose to nominate earlier, but doing so is an explicit
    /// latency/quality trade-off rather than the default checklist behavior.
    pub fn nomination_candidate(&self) -> Option<usize> {
        if self.role != ReachRole::Offerer || self.nominated.is_some() {
            return None;
        }
        for pair in 0..self.pairs.len() {
            if self.valid[pair] && !self.outstanding.iter().any(|item| item.pair == pair) {
                return Some(pair);
            }
            if self.states[pair] != PairState::Failed {
                return None;
            }
        }
        None
    }

    /// Mark one pair failed because local policy cannot or must not probe it further.
    ///
    /// This is intended for host/driver security policy such as probe-budget
    /// exhaustion. It does not signal failure to the peer; outstanding local
    /// transactions for the pair are simply abandoned.
    pub fn fail_pair(&mut self, pair: usize) {
        if pair >= self.pairs.len() {
            return;
        }
        self.outstanding.retain(|item| item.pair != pair);
        self.states[pair] = PairState::Failed;
        self.valid[pair] = false;
        self.triggered_pending[pair] = false;
        if self.nomination_pending_controlled == Some(pair) {
            self.nomination_pending_controlled = None;
        }
    }

    /// High-level checklist status.
    pub fn status(&self) -> PathChecklistStatus {
        if let Some(pair) = self.nominated {
            return PathChecklistStatus::Selected { pair };
        }
        if self.states.iter().all(|state| *state == PairState::Failed) {
            return PathChecklistStatus::NoDirectPath;
        }
        PathChecklistStatus::Running
    }

    /// Begin a challenge or nomination transaction with caller-generated random transaction bytes.
    pub fn start_probe(
        &mut self,
        pair: usize,
        kind: PathProbeKind,
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        now_ms: u64,
    ) -> Result<Vec<PathAction>, ReachError> {
        if pair >= self.pairs.len() || kind == PathProbeKind::Response {
            return Err(ReachError::WireFormat("invalid probe start"));
        }
        if self.nominated.is_some() || self.states[pair] == PairState::Failed {
            return Err(ReachError::WireFormat("pair is not probeable"));
        }
        if self.outstanding.len() >= self.config.max_outstanding {
            return Err(ReachError::WireFormat("too many outstanding probes"));
        }
        if self.used_transactions.contains(&transaction) {
            return Err(ReachError::WireFormat("transaction reuse"));
        }
        if self.outstanding.iter().any(|o| o.pair == pair) {
            return Err(ReachError::WireFormat(
                "pair transaction already outstanding",
            ));
        }
        if kind == PathProbeKind::Nomination
            && (self.role != ReachRole::Offerer
                || !self.valid[pair]
                || self.nomination_failures[pair] >= self.config.max_nomination_attempts)
        {
            return Err(ReachError::WireFormat("nomination not permitted"));
        }
        self.triggered_pending[pair] = false;
        self.states[pair] = PairState::InProgress;
        self.used_transactions.insert(transaction);
        self.outstanding.push(Outstanding {
            pair,
            kind,
            transaction,
            deadline_ms: now_ms.saturating_add(self.config.timeout_ms),
            next_send_ms: now_ms.saturating_add(self.config.initial_rto_ms),
            rto_ms: self.config.initial_rto_ms,
            attempts_sent: 1,
        });
        self.last_probe_send_ms = Some(now_ms);
        Ok(vec![self.send_action(pair, kind, transaction)])
    }

    /// Process an authenticated inbound probe observed on exact outer tuple `local`/`remote`.
    ///
    /// `now_ms` is monotonic receive time. Expired transactions are retired
    /// before the probe is considered, so a late response cannot resurrect a pair.
    pub fn on_probe(
        &mut self,
        probe: &PathProbe,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> Vec<PathAction> {
        self.expire(now_ms);
        let Some(pair) = self.pair_ids.iter().position(|id| id == &probe.pair_id) else {
            return vec![];
        };
        if local != self.local_bases[pair] || remote != self.remote_addr(pair) {
            // Initial validation is exact-tuple validation. An authenticated
            // response for an outstanding transaction on the wrong outer tuple
            // is not merely ignored: it proves this candidate-pair check did
            // not complete on the tuple being validated.
            if probe.kind == PathProbeKind::Response {
                if let Some(pos) = self
                    .outstanding
                    .iter()
                    .position(|o| o.pair == pair && o.transaction == probe.transaction)
                {
                    self.outstanding.remove(pos);
                    self.states[pair] = PairState::Failed;
                    self.valid[pair] = false;
                    self.triggered_pending[pair] = false;
                    if self.nomination_pending_controlled == Some(pair) {
                        self.nomination_pending_controlled = None;
                    }
                }
            }
            return vec![];
        }
        match probe.kind {
            PathProbeKind::Challenge | PathProbeKind::Nomination => {
                if probe.kind == PathProbeKind::Nomination && self.states[pair] == PairState::Failed
                {
                    return vec![];
                }
                let mut out = vec![PathAction::SendProbe {
                    pair,
                    kind: PathProbeKind::Response,
                    transaction: probe.transaction,
                    local,
                    remote,
                }];
                let already_nominated = self.nominated == Some(pair);
                if probe.kind == PathProbeKind::Nomination {
                    if self.nominated.is_some_and(|n| n != pair) {
                        return vec![];
                    }
                    if !already_nominated {
                        self.nomination_pending_controlled = Some(pair);
                    }
                }
                let needs_trigger = (probe.kind == PathProbeKind::Nomination && !already_nominated)
                    || !self.valid[pair];
                if needs_trigger
                    && !self.triggered_pending[pair]
                    && !self.outstanding.iter().any(|o| o.pair == pair)
                {
                    self.triggered_pending[pair] = true;
                    out.push(PathAction::NeedTriggeredCheck { pair });
                }
                out
            }
            PathProbeKind::Response => {
                let Some(pos) = self
                    .outstanding
                    .iter()
                    .position(|o| o.pair == pair && o.transaction == probe.transaction)
                else {
                    return vec![];
                };
                let done = self.outstanding.remove(pos);
                self.states[pair] = PairState::Succeeded;
                self.valid[pair] = true;
                if (done.kind == PathProbeKind::Nomination && self.role == ReachRole::Offerer)
                    || self.nomination_pending_controlled == Some(pair)
                {
                    self.nominated = Some(pair);
                    self.nomination_pending_controlled = None;
                }
                vec![]
            }
        }
    }

    /// Drive retransmissions and transaction expiry using monotonic time.
    pub fn poll(&mut self, now_ms: u64) -> PathPoll {
        self.expire(now_ms);
        let mut actions = Vec::new();
        let pace_ready = self.last_probe_send_ms.map_or(0, |last| {
            last.saturating_add(self.config.min_probe_interval_ms)
        });
        if pace_ready <= now_ms {
            let due = self
                .outstanding
                .iter()
                .enumerate()
                .filter(|(_, o)| {
                    o.attempts_sent < self.config.max_attempts && o.next_send_ms <= now_ms
                })
                .min_by_key(|(_, o)| o.next_send_ms)
                .map(|(index, _)| index);
            if let Some(index) = due {
                let (pair, kind, transaction) = {
                    let item = &self.outstanding[index];
                    (item.pair, item.kind, item.transaction)
                };
                let item = &mut self.outstanding[index];
                item.attempts_sent = item.attempts_sent.saturating_add(1);
                item.rto_ms = item.rto_ms.saturating_mul(2).min(self.config.max_rto_ms);
                item.next_send_ms = now_ms.saturating_add(item.rto_ms);
                self.last_probe_send_ms = Some(now_ms);
                actions.push(self.send_action(pair, kind, transaction));
            }
        }
        PathPoll {
            actions,
            next_wake_ms: self.next_wake_ms(),
        }
    }

    /// Expire outstanding transactions at `now_ms`.
    pub fn expire(&mut self, now_ms: u64) {
        let mut i = 0;
        while i < self.outstanding.len() {
            if now_ms < self.outstanding[i].deadline_ms {
                i += 1;
                continue;
            }
            let done = self.outstanding.remove(i);
            let pair = done.pair;
            if done.kind == PathProbeKind::Nomination && self.role == ReachRole::Offerer {
                self.nomination_failures[pair] = self.nomination_failures[pair].saturating_add(1);
                if self.nomination_failures[pair] < self.config.max_nomination_attempts {
                    self.states[pair] = PairState::Succeeded;
                } else {
                    self.states[pair] = PairState::Failed;
                    self.valid[pair] = false;
                }
            } else {
                self.states[pair] = PairState::Failed;
                self.valid[pair] = false;
            }
            if self.states[pair] == PairState::Failed {
                self.triggered_pending[pair] = false;
            }
            if self.nomination_pending_controlled == Some(pair) {
                self.nomination_pending_controlled = None;
            }
        }
    }

    /// Next time at which `poll` should be called, if any transaction is outstanding.
    pub fn next_wake_ms(&self) -> Option<u64> {
        let mut wake = None;
        let pace_ready = self.last_probe_send_ms.map_or(0, |last| {
            last.saturating_add(self.config.min_probe_interval_ms)
        });
        for item in &self.outstanding {
            consider(&mut wake, item.deadline_ms);
            if item.attempts_sent < self.config.max_attempts {
                consider(&mut wake, item.next_send_ms.max(pace_ready));
            }
        }
        wake
    }

    fn remote_addr(&self, pair: usize) -> SocketAddr {
        match self.role {
            ReachRole::Offerer => self.pairs[pair].joiner.address,
            ReachRole::Joiner => self.pairs[pair].offerer.address,
        }
    }

    fn send_action(
        &self,
        pair: usize,
        kind: PathProbeKind,
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
    ) -> PathAction {
        PathAction::SendProbe {
            pair,
            kind,
            transaction,
            local: self.local_bases[pair],
            remote: self.remote_addr(pair),
        }
    }
}

fn consider(wake: &mut Option<u64>, candidate: u64) {
    *wake = Some(wake.map_or(candidate, |current: u64| current.min(candidate)));
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::path::ReachCandidate;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("checklist test fixture")
    }

    fn fixture(role: ReachRole) -> PathChecklist {
        let pair = CandidatePair::new(
            ReachCandidate::host(addr("192.0.2.1:4000")),
            ReachCandidate::host(addr("192.0.2.2:4000")),
        );
        let base = match role {
            ReachRole::Offerer => addr("192.0.2.1:4000"),
            ReachRole::Joiner => addr("192.0.2.2:4000"),
        };
        PathChecklist::new(role, vec![pair], vec![[7; 16]], vec![base])
            .expect("checklist test fixture")
    }

    fn fixture_two(role: ReachRole, config: ChecklistConfig) -> PathChecklist {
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
        let bases = match role {
            ReachRole::Offerer => vec![addr("192.0.2.1:4000"), addr("192.0.2.1:4001")],
            ReachRole::Joiner => vec![addr("192.0.2.2:4000"), addr("192.0.2.2:4001")],
        };
        PathChecklist::with_config(role, pairs, vec![[7; 16], [8; 16]], bases, config)
            .expect("checklist test fixture")
    }

    #[test]
    fn wrong_tuple_response_fails_transaction_and_exact_response_validates() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        let out = c
            .start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        assert!(matches!(
            out[0],
            PathAction::SendProbe {
                kind: PathProbeKind::Challenge,
                ..
            }
        ));
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        assert!(c
            .on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.3:4000"), 0)
            .is_empty());
        assert_eq!(c.states()[0], PairState::Failed);
        assert!(!c.valid()[0]);
    }

    #[test]
    fn challenge_gets_response_and_trigger_and_expiry_fails_pair() {
        let mut c = fixture(ReachRole::Joiner);
        let challenge = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [3; 16],
            pair_id: [7; 16],
        };
        let out = c.on_probe(
            &challenge,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            0,
        );
        assert!(matches!(
            out[0],
            PathAction::SendProbe {
                kind: PathProbeKind::Response,
                ..
            }
        ));
        assert!(matches!(out[1], PathAction::NeedTriggeredCheck { pair: 0 }));
        let tx = [4; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        c.expire(4_000);
        assert_eq!(c.states()[0], PairState::Failed);
    }

    #[test]
    fn controlling_nomination_selects_valid_pair() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        let ntx = [2; 16];
        c.start_probe(0, PathProbeKind::Nomination, ntx, 1)
            .expect("checklist test fixture");
        let nr = PathProbe {
            kind: PathProbeKind::Response,
            transaction: ntx,
            pair_id: [7; 16],
        };
        c.on_probe(&nr, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 1);
        assert_eq!(c.nominated(), Some(0));
    }
    #[test]
    fn controlled_side_confirms_nomination_with_triggered_success() {
        let mut c = fixture(ReachRole::Joiner);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.2:4000"), addr("192.0.2.1:4000"), 0);
        let nomination = PathProbe {
            kind: PathProbeKind::Nomination,
            transaction: [8; 16],
            pair_id: [7; 16],
        };
        let out = c.on_probe(
            &nomination,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            0,
        );
        assert!(matches!(
            out[0],
            PathAction::SendProbe {
                kind: PathProbeKind::Response,
                ..
            }
        ));
        assert!(matches!(out[1], PathAction::NeedTriggeredCheck { pair: 0 }));
        assert_eq!(c.nominated(), None);
        let trigger_tx = [5; 16];
        c.start_probe(0, PathProbeKind::Challenge, trigger_tx, 1)
            .expect("checklist test fixture");
        let trigger_response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: trigger_tx,
            pair_id: [7; 16],
        };
        c.on_probe(
            &trigger_response,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            1,
        );
        assert_eq!(c.nominated(), Some(0));
    }
    #[test]
    fn retransmission_uses_same_transaction_and_reports_wakeup() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [6; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 1_000)
            .expect("checklist test fixture");
        let early = c.poll(1_499);
        assert!(early.actions.is_empty());
        assert_eq!(early.next_wake_ms, Some(1_500));
        let due = c.poll(1_500);
        assert_eq!(due.actions.len(), 1);
        let PathAction::SendProbe {
            kind,
            transaction: got_tx,
            ..
        } = due.actions[0]
        else {
            panic!("expected retransmitted challenge");
        };
        assert_eq!(kind, PathProbeKind::Challenge);
        assert_eq!(got_tx, tx);
        assert_eq!(due.next_wake_ms, Some(2_500));
    }

    #[test]
    fn nomination_expiry_allows_bounded_retry_then_fails_direct_path() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert_eq!(c.nomination_candidate(), Some(0));

        let n1 = [2; 16];
        c.start_probe(0, PathProbeKind::Nomination, n1, 1)
            .expect("checklist test fixture");
        c.expire(4_001);
        assert!(c.valid()[0]);
        assert_eq!(c.states()[0], PairState::Succeeded);
        assert_eq!(c.nominated(), None);

        let n2 = [3; 16];
        c.start_probe(0, PathProbeKind::Nomination, n2, 4_002)
            .expect("checklist test fixture");
        c.expire(8_002);
        assert_eq!(c.states()[0], PairState::Failed);
        assert!(!c.valid()[0]);
        assert_eq!(c.status(), PathChecklistStatus::NoDirectPath);
        assert!(c
            .start_probe(0, PathProbeKind::Nomination, [4; 16], 8_003)
            .is_err());
    }
    #[test]
    fn duplicate_nomination_after_selection_is_answered_without_new_trigger() {
        let mut c = fixture(ReachRole::Joiner);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.2:4000"), addr("192.0.2.1:4000"), 0);
        let nomination = PathProbe {
            kind: PathProbeKind::Nomination,
            transaction: [8; 16],
            pair_id: [7; 16],
        };
        c.on_probe(
            &nomination,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            0,
        );
        let trigger_tx = [5; 16];
        c.start_probe(0, PathProbeKind::Challenge, trigger_tx, 1)
            .expect("checklist test fixture");
        let trigger_response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: trigger_tx,
            pair_id: [7; 16],
        };
        c.on_probe(
            &trigger_response,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            1,
        );
        assert_eq!(c.nominated(), Some(0));
        let duplicate = c.on_probe(
            &nomination,
            addr("192.0.2.2:4000"),
            addr("192.0.2.1:4000"),
            1,
        );
        assert_eq!(duplicate.len(), 1);
        assert!(matches!(
            duplicate[0],
            PathAction::SendProbe {
                kind: PathProbeKind::Response,
                ..
            }
        ));
    }
    #[test]
    fn max_outstanding_transactions_is_enforced() {
        let config = ChecklistConfig {
            max_outstanding: 1,
            ..ChecklistConfig::default()
        };
        let mut c = fixture_two(ReachRole::Offerer, config);
        c.start_probe(0, PathProbeKind::Challenge, [1; 16], 0)
            .expect("checklist test fixture");
        assert!(c
            .start_probe(1, PathProbeKind::Challenge, [2; 16], 0)
            .is_err());
    }

    #[test]
    fn pacing_does_not_starve_an_earlier_due_pair() {
        let config = ChecklistConfig {
            timeout_ms: 1_000,
            initial_rto_ms: 10,
            max_rto_ms: 20,
            max_attempts: 4,
            max_outstanding: 2,
            min_probe_interval_ms: 20,
            max_nomination_attempts: 2,
        };
        let mut c = fixture_two(ReachRole::Offerer, config);
        c.start_probe(0, PathProbeKind::Challenge, [1; 16], 0)
            .expect("checklist test fixture");
        c.start_probe(1, PathProbeKind::Challenge, [2; 16], 0)
            .expect("checklist test fixture");
        let first = c.poll(20);
        assert_eq!(first.actions.len(), 1);
        assert!(matches!(
            first.actions[0],
            PathAction::SendProbe { pair: 0, .. }
        ));
        assert_eq!(first.next_wake_ms, Some(40));
        assert!(c.poll(39).actions.is_empty());
        let second = c.poll(40);
        assert_eq!(second.actions.len(), 1);
        assert!(matches!(
            second.actions[0],
            PathAction::SendProbe { pair: 1, .. }
        ));
    }
    #[test]
    fn constructor_prunes_redundant_base_remote_pairs() {
        let remote = ReachCandidate::host(addr("192.0.2.2:4000"));
        let pairs = vec![
            CandidatePair::new(ReachCandidate::host(addr("192.0.2.1:4000")), remote),
            CandidatePair::new(
                ReachCandidate::server_observed(addr("198.51.100.1:4000")),
                remote,
            ),
        ];
        let c = PathChecklist::new(
            ReachRole::Offerer,
            pairs,
            vec![[7; 16], [8; 16]],
            vec![addr("192.0.2.1:4000"), addr("192.0.2.1:4000")],
        )
        .expect("checklist test fixture");
        assert_eq!(c.pair_count(), 1);
    }
    #[test]
    fn nomination_waits_for_higher_priority_pair_resolution() {
        let mut c = fixture_two(ReachRole::Offerer, ChecklistConfig::default());
        assert_eq!(c.next_waiting_pair(), Some(0));
        c.start_probe(0, PathProbeKind::Challenge, [0; 16], 0)
            .expect("checklist test fixture");
        c.start_probe(1, PathProbeKind::Challenge, [1; 16], 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: [1; 16],
            pair_id: [8; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4001"), addr("192.0.2.2:4001"), 0);
        assert!(c.valid()[1]);
        assert_eq!(c.nomination_candidate(), None);
        c.expire(4_000);
        assert_eq!(c.nomination_candidate(), Some(1));
    }
    #[test]
    fn wrong_or_replayed_response_does_not_validate_pair() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let wrong = PathProbe {
            kind: PathProbeKind::Response,
            transaction: [8; 16],
            pair_id: [7; 16],
        };
        c.on_probe(&wrong, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert_eq!(c.states()[0], PairState::InProgress);
        assert!(!c.valid()[0]);
        let right = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&right, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert!(c.valid()[0]);
        c.on_probe(&right, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert_eq!(c.states()[0], PairState::Succeeded);
    }

    #[test]
    fn transaction_reuse_is_rejected_while_outstanding() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        assert!(c.start_probe(0, PathProbeKind::Challenge, tx, 1).is_err());
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert!(c.start_probe(0, PathProbeKind::Challenge, tx, 2).is_err());
    }
    #[test]
    fn exact_response_validates_pair() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"), 0);
        assert_eq!(c.states()[0], PairState::Succeeded);
        assert!(c.valid()[0]);
    }
    #[test]
    fn expired_response_does_not_validate_pair() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(
            &response,
            addr("192.0.2.1:4000"),
            addr("192.0.2.2:4000"),
            4_000,
        );
        assert_eq!(c.states()[0], PairState::Failed);
        assert!(!c.valid()[0]);
    }
}
