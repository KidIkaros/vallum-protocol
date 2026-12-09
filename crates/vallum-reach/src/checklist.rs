// SPDX-License-Identifier: Apache-2.0

//! Sans-IO direct-path candidate checklist.
//!
//! This module consumes already-authenticated `VRP2` probes and owns pair
//! state, exact initial tuples, transaction uniqueness/expiry, valid pairs,
//! and nomination state. It deliberately does not encode/decode probes, own
//! sockets, choose random transactions, or implement retransmission timers.

use std::net::SocketAddr;

use crate::path::{CandidatePair, ReachRole};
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
}

/// ICE-lite checklist state for one Reach pairing session.
#[derive(Debug, Clone)]
pub struct PathChecklist {
    role: ReachRole,
    pairs: Vec<CandidatePair>,
    pair_ids: Vec<[u8; 16]>,
    local_bases: Vec<SocketAddr>,
    states: Vec<PairState>,
    valid: Vec<bool>,
    outstanding: Vec<Outstanding>,
    nomination_pending_controlled: Option<usize>,
    nominated: Option<usize>,
}

impl PathChecklist {
    /// Construct a checklist. `local_bases[i]` is the private base used for `pairs[i]` on this host.
    pub fn new(
        role: ReachRole,
        pairs: Vec<CandidatePair>,
        pair_ids: Vec<[u8; 16]>,
        local_bases: Vec<SocketAddr>,
    ) -> Result<Self, ReachError> {
        if pairs.is_empty() || pairs.len() != pair_ids.len() || pairs.len() != local_bases.len() {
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
        let len = pairs.len();
        Ok(Self {
            role,
            pairs,
            pair_ids,
            local_bases,
            states: vec![PairState::Waiting; len],
            valid: vec![false; len],
            outstanding: Vec::new(),
            nomination_pending_controlled: None,
            nominated: None,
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

    /// Begin a challenge or nomination transaction with caller-generated random transaction bytes.
    pub fn start_probe(
        &mut self,
        pair: usize,
        kind: PathProbeKind,
        transaction: [u8; PATH_PROBE_TRANSACTION_LEN],
        now_ms: u64,
        timeout_ms: u64,
    ) -> Result<Vec<PathAction>, ReachError> {
        if pair >= self.pairs.len() || kind == PathProbeKind::Response {
            return Err(ReachError::WireFormat("invalid probe start"));
        }
        if self
            .outstanding
            .iter()
            .any(|o| o.transaction == transaction)
        {
            return Err(ReachError::WireFormat("transaction reuse"));
        }
        if self.outstanding.iter().any(|o| o.pair == pair) {
            return Err(ReachError::WireFormat(
                "pair transaction already outstanding",
            ));
        }
        if kind == PathProbeKind::Nomination
            && (self.role != ReachRole::Offerer || !self.valid[pair] || self.nominated.is_some())
        {
            return Err(ReachError::WireFormat("nomination not permitted"));
        }
        self.states[pair] = PairState::InProgress;
        self.outstanding.push(Outstanding {
            pair,
            kind,
            transaction,
            deadline_ms: now_ms.saturating_add(timeout_ms),
        });
        Ok(vec![self.send_action(pair, kind, transaction)])
    }

    /// Process an authenticated inbound probe observed on exact outer tuple `local`/`remote`.
    pub fn on_probe(
        &mut self,
        probe: &PathProbe,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Vec<PathAction> {
        let Some(pair) = self.pair_ids.iter().position(|id| id == &probe.pair_id) else {
            return vec![];
        };
        if local != self.local_bases[pair] || remote != self.remote_addr(pair) {
            return vec![];
        }
        match probe.kind {
            PathProbeKind::Challenge | PathProbeKind::Nomination => {
                let mut out = vec![PathAction::SendProbe {
                    pair,
                    kind: PathProbeKind::Response,
                    transaction: probe.transaction,
                    local,
                    remote,
                }];
                if probe.kind == PathProbeKind::Nomination && self.valid[pair] {
                    if self.nominated.is_some_and(|n| n != pair) {
                        return vec![];
                    }
                    self.nomination_pending_controlled = Some(pair);
                }
                let needs_trigger = probe.kind == PathProbeKind::Nomination || !self.valid[pair];
                if needs_trigger && !self.outstanding.iter().any(|o| o.pair == pair) {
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

    /// Expire outstanding transactions at `now_ms`; expired pairs become failed.
    pub fn expire(&mut self, now_ms: u64) {
        let mut i = 0;
        while i < self.outstanding.len() {
            if now_ms >= self.outstanding[i].deadline_ms {
                let pair = self.outstanding.remove(i).pair;
                self.states[pair] = PairState::Failed;
                if self.nomination_pending_controlled == Some(pair) {
                    self.nomination_pending_controlled = None;
                }
            } else {
                i += 1;
            }
        }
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

    #[test]
    fn exact_response_validates_and_wrong_tuple_does_not() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [9; 16];
        let out = c
            .start_probe(0, PathProbeKind::Challenge, tx, 0, 100)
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
            .on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.3:4000"))
            .is_empty());
        assert_eq!(c.states()[0], PairState::InProgress);
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"));
        assert_eq!(c.states()[0], PairState::Succeeded);
        assert!(c.valid()[0]);
    }

    #[test]
    fn challenge_gets_response_and_trigger_and_expiry_fails_pair() {
        let mut c = fixture(ReachRole::Joiner);
        let challenge = PathProbe {
            kind: PathProbeKind::Challenge,
            transaction: [3; 16],
            pair_id: [7; 16],
        };
        let out = c.on_probe(&challenge, addr("192.0.2.2:4000"), addr("192.0.2.1:4000"));
        assert!(matches!(
            out[0],
            PathAction::SendProbe {
                kind: PathProbeKind::Response,
                ..
            }
        ));
        assert!(matches!(out[1], PathAction::NeedTriggeredCheck { pair: 0 }));
        let tx = [4; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0, 10)
            .expect("checklist test fixture");
        c.expire(10);
        assert_eq!(c.states()[0], PairState::Failed);
    }

    #[test]
    fn controlling_nomination_selects_valid_pair() {
        let mut c = fixture(ReachRole::Offerer);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0, 100)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"));
        let ntx = [2; 16];
        c.start_probe(0, PathProbeKind::Nomination, ntx, 1, 100)
            .expect("checklist test fixture");
        let nr = PathProbe {
            kind: PathProbeKind::Response,
            transaction: ntx,
            pair_id: [7; 16],
        };
        c.on_probe(&nr, addr("192.0.2.1:4000"), addr("192.0.2.2:4000"));
        assert_eq!(c.nominated(), Some(0));
    }
    #[test]
    fn controlled_side_confirms_nomination_with_triggered_success() {
        let mut c = fixture(ReachRole::Joiner);
        let tx = [1; 16];
        c.start_probe(0, PathProbeKind::Challenge, tx, 0, 100)
            .expect("checklist test fixture");
        let response = PathProbe {
            kind: PathProbeKind::Response,
            transaction: tx,
            pair_id: [7; 16],
        };
        c.on_probe(&response, addr("192.0.2.2:4000"), addr("192.0.2.1:4000"));
        let nomination = PathProbe {
            kind: PathProbeKind::Nomination,
            transaction: [8; 16],
            pair_id: [7; 16],
        };
        let out = c.on_probe(&nomination, addr("192.0.2.2:4000"), addr("192.0.2.1:4000"));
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
        c.start_probe(0, PathProbeKind::Challenge, trigger_tx, 1, 100)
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
        );
        assert_eq!(c.nominated(), Some(0));
    }
}
