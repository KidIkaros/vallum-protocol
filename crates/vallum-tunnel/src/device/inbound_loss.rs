// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Receiver-side inbound counter-gap loss estimation.
//!
//! The estimator is deliberately conservative about reordering. A counter skipped
//! by later authenticated traffic is first only an unresolved gap: UDP may still
//! deliver it out of order. It becomes aged-out evidence only when the replay
//! window has advanced far enough that the packet can no longer open, or when the
//! epoch carrying it is retired. Nothing here is sender-visible, exact, or a
//! verdict on the whole path.

use std::collections::BTreeSet;

/// A receiver-side inbound counter-gap loss estimate for the current path.
///
/// This is **not** exact loss and not sender-visible loss. It is inferred only
/// from authenticated packet counters observed by this receiver. Counter positions
/// after the highest observed counter are unknowable and excluded. Reordering is
/// not treated as loss while the skipped counter can still open; positions that
/// age past the replay window or epoch-retention boundary become `aged_out_gaps`.
///
/// After a migration reset in the middle of a counter epoch, the first newly
/// observed counter is the measurement baseline. Earlier positions are excluded
/// because the receiver cannot separate traffic sent before the path change from
/// traffic sent after it. A later epoch starts at counter zero and is measured
/// from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InboundCounterGapLossEstimate {
    /// Distinct authenticated data datagrams counted inside the measurement
    /// baselines since the current path's measurement state began.
    pub authenticated_received: u64,
    /// Skipped counter positions that may still arrive out of order.
    ///
    /// These are evidence of either reordering or loss and are deliberately
    /// excluded from the loss-ratio numerator and denominator.
    pub unresolved_counter_gaps: u64,
    /// Skipped counter positions that can no longer open because the replay
    /// window advanced past them or their epoch stopped being accepted.
    pub aged_out_gaps: u64,
    /// `aged_out_gaps / (aged_out_gaps + authenticated_received)` in parts per
    /// million, rounded to the nearest ppm. `None` before any resolved traffic
    /// exists. Unresolved gaps are excluded until they either arrive or age out.
    pub estimated_loss_ppm: Option<u32>,
}

/// One epoch's counter stream.
///
/// Counters restart at zero on every rekey, so gaps must never be compared across
/// the epoch boundary. `base` is the first counter position measurement may infer
/// from: zero for an epoch whose start was observed, or the first post-reset
/// observation when migration reset state in the middle of the epoch.
#[derive(Debug)]
struct EpochCounterGaps {
    epoch: u64,
    base: Option<u64>,
    highest: Option<u64>,
    received: u64,
    aged_out: u64,
    /// Skipped positions still inside the replay-acceptance horizon. Bounded by
    /// construction to `REPLAY_WINDOW - 2` entries for one epoch.
    unresolved: BTreeSet<u64>,
}

impl EpochCounterGaps {
    fn from_zero(epoch: u64) -> Self {
        Self {
            epoch,
            base: Some(0),
            highest: None,
            received: 0,
            aged_out: 0,
            unresolved: BTreeSet::new(),
        }
    }

    fn from_first_observation(epoch: u64) -> Self {
        Self {
            epoch,
            base: None,
            highest: None,
            received: 0,
            aged_out: 0,
            unresolved: BTreeSet::new(),
        }
    }

    fn observe(&mut self, counter: u64, floor: u64) {
        if self.base.is_none() {
            self.base = Some(counter);
        }
        let base = self.base.unwrap_or(counter);

        let Some(highest) = self.highest else {
            self.highest = Some(counter);
            self.received = self.received.saturating_add(1);
            self.insert_gap_range(base, counter, floor);
            return;
        };

        if counter > highest {
            self.expire_before(floor);
            let start = highest.saturating_add(1).max(base);
            self.insert_gap_range(start, counter, floor);
            self.highest = Some(counter);
            self.received = self.received.saturating_add(1);
        } else if counter < highest && counter >= base && self.unresolved.remove(&counter) {
            // A late arrival is received traffic, not loss. It does not matter
            // whether the network reordered it or a rekey retained it: the
            // counter stream and epoch were authenticated before this call.
            self.received = self.received.saturating_add(1);
        }
    }

    /// Insert the half-open gap range `[start, end)`, splitting it between
    /// positions already outside the replay horizon and positions that may
    /// still arrive. `end` is the newly observed counter and is not itself a gap.
    fn insert_gap_range(&mut self, start: u64, end: u64, floor: u64) {
        if start >= end {
            return;
        }
        let expired_end = end.min(floor);
        if start < expired_end {
            self.aged_out = self.aged_out.saturating_add(expired_end - start);
        }
        let unresolved_start = start.max(floor);
        for counter in unresolved_start..end {
            self.unresolved.insert(counter);
        }
    }

    /// Move every unresolved position below `floor` into aged-out evidence.
    fn expire_before(&mut self, floor: u64) {
        let still_unresolved = self.unresolved.split_off(&floor);
        let expired = self.unresolved.len() as u64;
        self.aged_out = self.aged_out.saturating_add(expired);
        self.unresolved = still_unresolved;
    }

    /// Close the stream because its receiver is no longer retained. Anything
    /// still unresolved can never open now, so it becomes aged-out evidence.
    fn finish(mut self) -> (u64, u64) {
        self.aged_out = self.aged_out.saturating_add(self.unresolved.len() as u64);
        (self.received, self.aged_out)
    }
}

/// The per-peer, path-scoped multi-epoch estimator.
///
/// The tunnel rotates this state in step with `Session`: the current epoch sends
/// and receives, exactly one superseded epoch remains receive-only, and older
/// receiver state is closed. Archived counts preserve completed epochs without
/// keeping unbounded per-epoch state.
#[derive(Debug, Default)]
pub(super) struct InboundCounterGapEstimator {
    current: Option<EpochCounterGaps>,
    previous: Option<EpochCounterGaps>,
    archived_received: u64,
    archived_aged_out: u64,
}

impl InboundCounterGapEstimator {
    /// Start a session for which no prior epoch is retained.
    pub(super) fn start_session(&mut self, epoch: u64) {
        self.close_current();
        self.close_previous();
        self.current = Some(EpochCounterGaps::from_zero(epoch));
    }

    /// Rotate into a freshly zeroed counter epoch, retaining the prior epoch
    /// receive-only. Any older epoch is no longer openable and is archived.
    pub(super) fn advance_epoch(&mut self, epoch: u64) {
        if let Some(previous) = self.previous.take() {
            self.archive(previous);
        }
        if let Some(current) = self.current.take() {
            self.previous = Some(current);
        }
        self.current = Some(EpochCounterGaps::from_zero(epoch));
    }

    /// Close the retained epoch because its key retention expired.
    pub(super) fn expire_previous(&mut self) {
        self.close_previous();
    }

    /// Close every epoch because the session itself is gone. Counts remain part
    /// of the same path estimate; only a validated migration resets them.
    pub(super) fn end_session(&mut self) {
        self.close_current();
        self.close_previous();
    }

    /// Discard all measurement state for a new exact path.
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    /// Observe one authenticated, non-replayed data counter.
    ///
    /// `retained_previous` comes from the session's index-based demultiplexing,
    /// not from the untrusted outer counter alone.
    pub(super) fn observe(
        &mut self,
        epoch: u64,
        counter: u64,
        oldest_acceptable_counter: u64,
        retained_previous: bool,
    ) {
        if retained_previous {
            if self
                .previous
                .as_ref()
                .is_none_or(|track| track.epoch != epoch)
            {
                if let Some(previous) = self.previous.take() {
                    self.archive(previous);
                }
                self.previous = Some(EpochCounterGaps::from_first_observation(epoch));
            }
            if let Some(previous) = self.previous.as_mut() {
                previous.observe(counter, oldest_acceptable_counter);
            }
            return;
        }

        if self.current.is_none() {
            self.current = Some(EpochCounterGaps::from_first_observation(epoch));
        } else if self
            .current
            .as_ref()
            .is_some_and(|track| track.epoch != epoch)
        {
            // Defensive reconciliation: the session's authenticated metadata is
            // authoritative if lifecycle tracking ever drifts. A current epoch's
            // counter stream always starts at zero, even if this estimator first
            // learns about it here.
            self.advance_epoch(epoch);
        }
        if let Some(current) = self.current.as_mut() {
            current.observe(counter, oldest_acceptable_counter);
        }
    }

    /// The current path-scoped estimate.
    pub(super) fn estimate(&self) -> InboundCounterGapLossEstimate {
        let mut received = self.archived_received;
        let mut aged_out = self.archived_aged_out;
        let mut unresolved = 0u64;
        for track in [&self.current, &self.previous].into_iter().flatten() {
            received = received.saturating_add(track.received);
            aged_out = aged_out.saturating_add(track.aged_out);
            unresolved = unresolved.saturating_add(track.unresolved.len() as u64);
        }
        InboundCounterGapLossEstimate {
            authenticated_received: received,
            unresolved_counter_gaps: unresolved,
            aged_out_gaps: aged_out,
            estimated_loss_ppm: loss_ppm(aged_out, received),
        }
    }

    fn close_current(&mut self) {
        if let Some(current) = self.current.take() {
            self.archive(current);
        }
    }

    fn close_previous(&mut self) {
        if let Some(previous) = self.previous.take() {
            self.archive(previous);
        }
    }

    fn archive(&mut self, track: EpochCounterGaps) {
        let (received, aged_out) = track.finish();
        self.archived_received = self.archived_received.saturating_add(received);
        self.archived_aged_out = self.archived_aged_out.saturating_add(aged_out);
    }
}

/// Rounded parts-per-million ratio. Uses a wide intermediate because the
/// counters are peer-lifetime quantities even though realistic values are small.
fn loss_ppm(aged_out: u64, received: u64) -> Option<u32> {
    let total = u128::from(aged_out) + u128::from(received);
    if total == 0 {
        return None;
    }
    let ppm = (u128::from(aged_out) * 1_000_000 + total / 2) / total;
    u32::try_from(ppm).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vallum_core::REPLAY_WINDOW;

    /// Most test counters are far inside the window, where zero is the floor.
    fn observe(
        estimator: &mut InboundCounterGapEstimator,
        epoch: u64,
        counter: u64,
        retained_previous: bool,
    ) {
        observe_with_floor(estimator, epoch, counter, 0, retained_previous);
    }

    fn observe_with_floor(
        estimator: &mut InboundCounterGapEstimator,
        epoch: u64,
        counter: u64,
        floor: u64,
        retained_previous: bool,
    ) {
        estimator.observe(epoch, counter, floor, retained_previous);
    }

    fn observe_many(
        estimator: &mut InboundCounterGapEstimator,
        epoch: u64,
        counters: impl IntoIterator<Item = u64>,
    ) {
        for counter in counters {
            observe(estimator, epoch, counter, false);
        }
    }

    #[test]
    fn in_order_traffic_has_no_gaps() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe_many(&mut estimator, 0, 0..10);

        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 10);
        assert_eq!(estimate.unresolved_counter_gaps, 0);
        assert_eq!(estimate.aged_out_gaps, 0);
        assert_eq!(estimate.estimated_loss_ppm, Some(0));
    }

    #[test]
    fn reordering_is_not_loss_when_the_gap_fills() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        assert_eq!(estimator.estimate().unresolved_counter_gaps, 2);

        observe(&mut estimator, 0, 1, false);
        observe(&mut estimator, 0, 0, false);
        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 3);
        assert_eq!(estimate.unresolved_counter_gaps, 0);
        assert_eq!(estimate.aged_out_gaps, 0);
    }

    #[test]
    fn a_gap_ages_out_only_after_the_replay_horizon_passes_it() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 1, false);
        assert_eq!(estimator.estimate().unresolved_counter_gaps, 1);
        assert_eq!(estimator.estimate().aged_out_gaps, 0);

        // Counter zero becomes unacceptable exactly when highest reaches
        // REPLAY_WINDOW - 1: `0 + REPLAY_WINDOW <= (W - 1) + 1`. Before that
        // it is reordering evidence.
        observe_many(&mut estimator, 0, 2..(REPLAY_WINDOW - 2));
        assert_eq!(estimator.estimate().unresolved_counter_gaps, 1);
        assert_eq!(estimator.estimate().aged_out_gaps, 0);
        observe(&mut estimator, 0, REPLAY_WINDOW - 2, false);
        assert_eq!(estimator.estimate().unresolved_counter_gaps, 1);
        observe_with_floor(&mut estimator, 0, REPLAY_WINDOW - 1, 1, false);

        let estimate = estimator.estimate();
        assert_eq!(estimate.unresolved_counter_gaps, 0);
        assert_eq!(estimate.aged_out_gaps, 1);
        assert_eq!(estimate.authenticated_received, REPLAY_WINDOW - 1);
        // One aged-out gap among W-1 received, rounded to the nearest ppm.
        let expected_ppm =
            ((1_000_000u128 + u128::from(REPLAY_WINDOW) / 2) / u128::from(REPLAY_WINDOW)) as u32;
        assert_eq!(estimate.estimated_loss_ppm, Some(expected_ppm));
    }

    #[test]
    fn a_rekey_starts_a_new_counter_stream_without_erasing_the_retained_one() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        estimator.advance_epoch(1);
        observe(&mut estimator, 1, 0, false);

        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 2);
        assert_eq!(estimate.unresolved_counter_gaps, 2);
        assert_eq!(estimate.aged_out_gaps, 0);
    }

    #[test]
    fn a_retained_epoch_straggler_fills_its_own_counter_gap() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        estimator.advance_epoch(1);
        observe(&mut estimator, 1, 0, false);
        observe(&mut estimator, 0, 1, true);

        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 3);
        assert_eq!(estimate.unresolved_counter_gaps, 1);
        assert_eq!(estimate.aged_out_gaps, 0);
    }

    #[test]
    fn retiring_the_previous_epoch_ages_out_what_can_no_longer_open() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        estimator.advance_epoch(1);
        observe(&mut estimator, 0, 1, true);
        estimator.expire_previous();

        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 2);
        assert_eq!(estimate.unresolved_counter_gaps, 0);
        assert_eq!(estimate.aged_out_gaps, 1);
    }

    #[test]
    fn migration_reset_does_not_invent_gaps_before_the_new_baseline() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        estimator.reset();

        observe(&mut estimator, 0, 100, false);
        let reset = estimator.estimate();
        assert_eq!(reset.authenticated_received, 1);
        assert_eq!(reset.unresolved_counter_gaps, 0);
        assert_eq!(reset.aged_out_gaps, 0);

        observe(&mut estimator, 0, 103, false);
        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 2);
        assert_eq!(estimate.unresolved_counter_gaps, 2);
    }

    #[test]
    fn session_teardown_preserves_same_path_counts_but_closes_open_gaps() {
        let mut estimator = InboundCounterGapEstimator::default();
        estimator.start_session(0);
        observe(&mut estimator, 0, 2, false);
        estimator.end_session();

        let estimate = estimator.estimate();
        assert_eq!(estimate.authenticated_received, 1);
        assert_eq!(estimate.unresolved_counter_gaps, 0);
        assert_eq!(estimate.aged_out_gaps, 2);
    }
}
