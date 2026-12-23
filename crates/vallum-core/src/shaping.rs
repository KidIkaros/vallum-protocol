// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Traffic-analysis shaping: probabilistic machines that pad and delay.
//!
//! A tunnel that is cryptographically flawless still leaks through its
//! **metadata**: which packets are large, which direction dominates, how long
//! the silences are. That is what traffic analysis keys on, and no amount of
//! cipher strength touches it. This module is Vallum's answer, modelled on
//! Maybenot's: a defense is a small **probabilistic state machine**, the
//! transport feeds it **events**, and it answers with **actions**.
//!
//! The framework is the deliverable, not any one defense. Attacks and defenses
//! both move; a machine is data, and a new defense is a new table, not a new
//! release of the protocol.
//!
//! ```text
//! transport ──Event──▶ Shaper ──Effect(Action)──▶ transport
//!   NormalSent  ─┬─▶ machine 0 : Pad { target: 1400 } ─▶ seal_padded(pkt, 1400)
//!   NormalRecv  ─┼─▶ machine 1 : Inject { count: 1 } ─▶ seal_padded(&[], size)
//!   Timeout     ─┴─▶ machine 2 : Block { timeout_ms } ─▶ hold outgoing
//! ```
//!
//! # The privacy parameter
//!
//! A shaped tunnel's residual signal is described by two things, and they are
//! what a machine trades bandwidth and latency against:
//!
//! * **the size set** — the set of distinct observable packet lengths. Its
//!   *cardinality* is the length channel's capacity in the worst case: one
//!   length carries no information, `n` lengths carry `log₂ n` bits per packet.
//!   [`Machine::pad_to_size`] collapses the set to one value, closing the length
//!   channel entirely; that is the strongest statement this module can make.
//! * **the timing and volume profile** — inter-packet gaps and packet-count
//!   bursts. [`Machine::min_interval`] edits the gaps;
//!   [`Machine::respond_with_padding`] edits the counts. Neither is closed, only
//!   blurred, and the cost is the point: every injected packet is bandwidth and
//!   every block is latency. `docs/proof/traffic-shaping.md` measures both.
//!
//! # Where the padding actually goes
//!
//! A `Pad` action names the length of the **sealed plaintext**
//! ([`crate::data::Sender::seal_padded`]): the ciphertext's length is then a
//! chosen quantity rather than a leak of the payload's size, and the true length
//! travels *inside* the AEAD, so it cannot be forged. Nothing here is
//! unauthenticated — a padding scheme you can strip from the outside would be
//! worse than none, because it would tell an observer precisely which packets
//! were padded.
//!
//! Shaping is **off by default**: build no [`Shaper`], or give it an empty
//! machine list, and the transport pads nothing. Nothing in the handshake or the
//! key schedule depends on this module.
//!
//! # What this is not
//!
//! Not a port of Maybenot. Deliberately omitted, and not claimed:
//!
//! * **framework-wide fraction limits** — Maybenot's global cost budget over
//!   total blocking duration. Vallum bounds cost per machine and per state
//!   ([`UNLIMITED`] to opt out), which is coarser and simpler; a deployment that
//!   wants a global budget should bound the machines it installs.
//! * **the sampled-timeout scheduler** — here a machine acts on the event it
//!   sees and a long-lived action carries its own duration. The transport owns
//!   the clock, exactly as it does for [`crate::timer::Timers`].
//! * **machine negotiation and replacement** — which machines run is local
//!   policy on each end, like identity mode. Padding changes the size of a
//!   packet, not its meaning, so the two ends need not agree on machines at all.
//! * **the network model** — the simulator in the gate artefact measures the
//!   *local* cost of shaping (bytes added, packets held), not an adversary's
//!   inference. A defense that is measured cheap and a defense that is measured
//!   *effective* are different claims, and this module only makes the first.

use core::fmt;

/// A next-state value meaning "the machine is done".
pub const MACHINE_END: u16 = u16::MAX;

/// A state limit meaning "no limit".
pub const UNLIMITED: u32 = u32::MAX;

/// The shortest interval a constant-rate floor may be built with.
///
/// The floor is the one machine whose cost is unbounded by construction — it
/// injects for as long as the tunnel is idle — so the bound has to be in the
/// interval. 100 ms against a 1400-byte padding packet is a ceiling of roughly
/// 114 kbit/s per tunnel per direction, which is expensive but survivable; the
/// value is a safety rail, not a recommendation. `docs/proof/traffic-shaping.md`
/// measures what the useful settings cost.
pub const FLOOR_MIN_INTERVAL_MS: u64 = 100;

/// The most padding packets a front burst may contain.
///
/// Front padding is spent at the front of a peer's life, where the traffic is
/// most revealing and also least voluminous. Sixty packets against a 1400-byte
/// target is roughly 85 KiB, once — a cost a user notices in a monthly total
/// and nowhere else. The rail exists because `count` is the only thing bounding
/// the burst: unlike the floor, this machine ends.
pub const FRONT_MAX_PACKETS: u32 = 60;

/// The most packets one volume window may normalise.
///
/// A window is padded up to the next power of two, so the cap is also the point
/// at which a window needs no padding at all: a run of `VOLUME_MAX_PACKETS`
/// closes itself. It is clamped here because the state chain is one state per
/// count, and because a window of 4 096 is not a window a VPN's traffic has.
pub const VOLUME_MAX_PACKETS: u32 = 32;

/// The shortest volume window.
///
/// Below a second, a window closes on every conversational pause and the
/// machine pads constantly, which is a floor with extra steps and a worse story.
/// One second is also the scale at which a burst under observation stops being
/// a burst.
pub const VOLUME_MIN_WINDOW_MS: u64 = 1_000;

/// The longest spacing between the packets of a front burst.
///
/// A burst spread over more than a minute is not a front: it is a floor with a
/// fixed lifetime, which is a different machine with a different cost story.
/// Capping the interval also caps the window at `FRONT_MAX_PACKETS` seconds.
pub const FRONT_MAX_INTERVAL_MS: u64 = 1_000;

/// What the transport tells the framework.
///
/// Events are the transport's, not the protocol's: nothing here is on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// About to seal and send a normal (non-padding) packet.
    ///
    /// Fires *before* the seal, so a [`Action::Pad`] produced in response
    /// applies to this packet. This is the one place Vallum's timing differs
    /// from Maybenot's `NormalSent`, which is a post-send notification.
    NormalSent,
    /// A normal packet arrived.
    NormalRecv,
    /// About to send a padding (keepalive) packet.
    TunnelSent,
    /// A padding packet arrived.
    TunnelRecv,
    /// The duration of an [`Action::Block`] has elapsed.
    ///
    /// Delivered only to machines that are currently blocked, and it releases
    /// all of them: the transport has one clock, and a machine that is blocked
    /// is precisely one that is waiting for this event.
    Timeout,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::NormalSent => "NormalSent",
            Self::NormalRecv => "NormalRecv",
            Self::TunnelSent => "TunnelSent",
            Self::TunnelRecv => "TunnelRecv",
            Self::Timeout => "Timeout",
        };
        f.write_str(name)
    }
}

/// What a machine asks the transport to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Pad the packet being sent so its sealed plaintext is `target` bytes.
    ///
    /// `target` must be at least the payload's length plus
    /// [`crate::data::PAYLOAD_LEN_SIZE`], and at most what
    /// [`crate::wire::MAX_DATA_MESSAGE`] can frame; a machine that asks for
    /// either extreme gets a [`crate::error::DataError`] from the seal rather
    /// than a silently unpadded packet.
    Pad {
        /// The sealed-plaintext length to pad to.
        target: u16,
    },
    /// Send `count` padding packets, each with `size` bytes of sealed plaintext.
    ///
    /// A padding packet is a keepalive — an empty payload — padded to `size`.
    /// The peer discards it on open, so no message type is needed for it.
    Inject {
        /// How many packets to send.
        count: u16,
        /// Each one's sealed-plaintext length.
        size: u16,
    },
    /// Hold normal outgoing traffic for `timeout_ms`.
    ///
    /// The transport reports the wait's end with [`Event::Timeout`]. Blocking is
    /// what buys timing obscurity, and it is paid for in latency.
    Block {
        /// How long to hold.
        timeout_ms: u64,
    },
}

/// One branch out of a state: a weighted choice of what to do and where to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Branch {
    /// Relative weight. Weights need not sum to anything; the sample is
    /// `draw mod Σweight`, so a weight of `0` is never chosen (and a set of all
    /// zero weights is a dead end).
    pub weight: u32,
    /// What to do if this branch is taken, if anything.
    pub action: Option<Action>,
    /// The state to move to, or [`MACHINE_END`].
    pub next: u16,
}

impl Branch {
    /// A branch that acts and moves on.
    #[must_use]
    pub const fn act(weight: u32, action: Action, next: u16) -> Self {
        Self {
            weight,
            action: Some(action),
            next,
        }
    }

    /// A branch that only moves.
    #[must_use]
    pub const fn pass(weight: u32, next: u16) -> Self {
        Self {
            weight,
            action: None,
            next,
        }
    }
}

/// One state: what to do per event, and how often it may act at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// How long the state stays armed for [`Event::Timeout`], if at all.
    ///
    /// This is the timer a [`Action::Block`] cannot express: a block *holds*
    /// outgoing traffic, whereas a wake-up only asks to be told when time has
    /// passed, so the transport can act on an idle tunnel it has nothing to
    /// hold. The transport resets the deadline whenever it feeds the machine an
    /// event, so a machine in an armed state measures *silence*: the clock
    /// starts at the last thing that happened.
    ///
    /// The shaper itself keeps no clock — it is still a pure function of
    /// `(state, event, draw)` — and reports the armed interval through
    /// [`Shaper::wake_after`].
    pub wake_after_ms: Option<u64>,
    /// How many actions this state may produce before it goes quiet.
    ///
    /// The state keeps transitioning — only the *action* is suppressed. Use
    /// [`UNLIMITED`] for no cap. This is the cost bound: a machine that injects
    /// padding cannot be talked into injecting without end.
    pub limit: u32,
    /// Event-keyed branches. An event with no entry is a no-op, not an error:
    /// machines see events they do not care about all the time.
    pub on: Vec<(Event, Vec<Branch>)>,
}

impl State {
    /// A state with the given limit and no transitions.
    #[must_use]
    pub const fn new(limit: u32) -> Self {
        Self {
            wake_after_ms: None,
            limit,
            on: Vec::new(),
        }
    }

    /// Arm [`Event::Timeout`] for `after_ms` of silence.
    ///
    /// See [`Self::wake_after_ms`] for what "silence" means.
    #[must_use]
    pub const fn wake(mut self, after_ms: u64) -> Self {
        self.wake_after_ms = Some(after_ms);
        self
    }

    /// Add the branches taken on `event`.
    #[must_use]
    pub fn on(mut self, event: Event, branches: Vec<Branch>) -> Self {
        self.on.push((event, branches));
        self
    }
}

/// A shaping defense: a probabilistic finite state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The states. State `0` is where the machine starts.
    pub states: Vec<State>,
}

impl Machine {
    /// A machine over the given states, starting in state `0`.
    ///
    /// # Panics
    ///
    /// If `states` is empty — a machine with nowhere to be is a construction
    /// bug, not a runtime condition, and silently doing nothing would hide it.
    #[must_use]
    pub fn new(states: Vec<State>) -> Self {
        assert!(
            !states.is_empty(),
            "a shaping machine needs at least one state"
        );
        Self { states }
    }

    /// Pad every normal packet to `target` bytes of sealed plaintext.
    ///
    /// The strongest statement in this module: the observable size set becomes
    /// `{target}`, so packet length carries no information at all. It is also
    /// the most expensive in bandwidth, because a small packet is padded to the
    /// same length as a large one.
    #[must_use]
    pub fn pad_to_size(target: u16) -> Self {
        Self::new(vec![State::new(UNLIMITED).on(
            Event::NormalSent,
            vec![Branch::act(1, Action::Pad { target }, 0)],
        )])
    }

    /// With probability `injections / (injections + 1)`, answer a received
    /// packet with one padding packet of `size` bytes, up to `cap` times.
    ///
    /// The weights are integer, so the odds are exact and the sampler needs only
    /// a `u64`. `injections = 0` makes the machine inert — useful in a config
    /// file where a defense is written down but disabled.
    #[must_use]
    pub fn respond_with_padding(size: u16, injections: u32, cap: u32) -> Self {
        Self::new(vec![State::new(cap).on(
            Event::NormalRecv,
            vec![
                Branch::act(injections, Action::Inject { count: 1, size }, 0),
                Branch::pass(1, 0),
            ],
        )])
    }

    /// Inject one padding packet after every `interval_ms` of silence.
    ///
    /// This is the constant-rate floor: a tunnel that says nothing still emits
    /// something, so an observer cannot read "nothing to say" from a gap. It is
    /// the defence a VPN needs most, because a VPN is idle far more than a web
    /// session is, and silence is the cheapest thing to classify.
    /// Every event the transport feeds a machine restarts the interval, so
    /// traffic of any kind — a normal packet, a keepalive, one the floor itself
    /// injected — keeps the floor from adding to a burst that is already moving.
    /// Only silence is filled.
    ///
    /// The cost is flat and continuous: one packet of `size` sealed bytes per
    /// interval, whether or not anyone is using the tunnel. `interval_ms` is
    /// clamped to [`FLOOR_MIN_INTERVAL_MS`], because this is the one machine
    /// whose rate is limited only by its own parameter, and a config file must
    /// not be able to describe a flood.
    #[must_use]
    pub fn constant_rate_floor(interval_ms: u64, size: u16) -> Self {
        let interval = interval_ms.max(FLOOR_MIN_INTERVAL_MS);
        // The self-loop on `Timeout` re-enters this state, so the floor re-arms
        // itself: no second state and no accumulating counter is needed.
        let state = State::new(UNLIMITED)
            .wake(interval)
            .on(Event::NormalSent, vec![Branch::pass(1, 0)])
            .on(Event::NormalRecv, vec![Branch::pass(1, 0)])
            .on(Event::TunnelSent, vec![Branch::pass(1, 0)])
            .on(Event::TunnelRecv, vec![Branch::pass(1, 0)])
            .on(
                Event::Timeout,
                vec![Branch::act(1, Action::Inject { count: 1, size }, 0)],
            );
        Self::new(vec![state])
    }

    /// Inject up to `count` padding packets at the front of the peer's life.
    ///
    /// A flow's first seconds carry the most information — the size and timing
    /// of its opening packets are what a classifier keys on — so this machine
    /// spends a fixed burst there and then ends for good. Two things spend it:
    /// a normal packet leaving, which is accompanied by one padding packet, and
    /// `interval_ms` of silence, which is filled by one. A busy front spends the
    /// burst on its own traffic; an idle front is filled like a short floor.
    ///
    /// The bound is `count`, and it is exact: the machine walks a chain of
    /// `count` states and reaches [`MACHINE_END`] after the last one, so no
    /// amount of traffic can make it emit more. `count` is clamped to
    /// [`FRONT_MAX_PACKETS`] and `interval_ms` to [`FRONT_MAX_INTERVAL_MS`],
    /// because a config file must not be able to describe a longer front than
    /// the mechanism is meant to cover.
    ///
    /// "The front" is the front of this machine's life, which the transport
    /// gives it: for a daemon, that is the start of the peer rather than the
    /// start of each session. Padding a rekey would be a per-session burst, and
    /// every session is a fresh chance for a classifier, so that shape would
    /// cost `count` packets per rekey — a rate, not a front.
    #[must_use]
    pub fn front_padding(count: u32, interval_ms: u64, size: u16) -> Self {
        let burst = count.min(FRONT_MAX_PACKETS);
        if burst == 0 {
            // A burst of zero is a defence written down and disabled, which the
            // config allows: an inert machine rather than a panic or a silent
            // fallback to some default burst nobody asked for.
            return Self::new(vec![State::new(0)]);
        }
        let interval = interval_ms.min(FRONT_MAX_INTERVAL_MS);
        let mut states = Vec::with_capacity(burst as usize);
        for index in 0..burst {
            let next = if index + 1 == burst {
                MACHINE_END
            } else {
                // `burst` is at most `FRONT_MAX_PACKETS`, so this fits.
                u16::try_from(index + 1).unwrap_or(MACHINE_END)
            };
            let inject = vec![Branch::act(1, Action::Inject { count: 1, size }, next)];
            states.push(
                State::new(1)
                    .wake(interval)
                    .on(Event::Timeout, inject.clone())
                    .on(Event::NormalSent, inject),
            );
        }
        Self::new(states)
    }

    /// A constant-rate floor whose interval is drawn afresh on every tick.
    ///
    /// A floor at a fixed interval removes the "nothing is happening" signal and
    /// replaces it with a metronome — and a metronome is a signature of its own:
    /// an observer measures the gap once and knows the defence for as long as it
    /// runs. This machine draws one of three intervals per packet, from
    /// `base - jitter`, `base` and `base + jitter` with weights 1, 2 and 1, so the
    /// gaps vary around the configured rate while the mean stays there.
    ///
    /// The noise is per *firing* rather than per session on purpose: a draw taken
    /// once when the peer is built is stable for the life of the daemon, which is
    /// exactly the window an observer measures in. Drawing each gap means the
    /// signature is a distribution, and an observer who wants it has to estimate
    /// one from the traffic rather than read a constant out of it.
    ///
    /// `jitter_ms` is clamped to half the interval, so no drawn interval can
    /// reach zero, and every interval is clamped up to [`FLOOR_MIN_INTERVAL_MS`],
    /// so the noisy floor cannot be configured into a flood any more than the
    /// plain one. `jitter_ms = 0` is the plain floor, expressed the same way.
    #[must_use]
    pub fn jittered_floor(interval_ms: u64, jitter_ms: u64, size: u16) -> Self {
        let base = interval_ms.max(FLOOR_MIN_INTERVAL_MS);
        let jitter = jitter_ms.min(base / 2);
        let intervals = [
            base.saturating_sub(jitter).max(FLOOR_MIN_INTERVAL_MS),
            base,
            base.saturating_add(jitter).max(FLOOR_MIN_INTERVAL_MS),
        ];
        // 1, 2, 1: the configured interval is the mode and the mean, so a noisy
        // floor costs what the plain one costs. A flat draw would put the mean
        // at the configured value while making every interval equally likely,
        // which reads as a wider band than it is.
        const WEIGHTS: [u32; 3] = [1, 2, 1];
        let mut states = Vec::with_capacity(intervals.len());
        for (index, interval) in intervals.iter().enumerate() {
            let on_timeout = WEIGHTS
                .iter()
                .enumerate()
                .map(|(next, weight)| {
                    let next = u16::try_from(next).unwrap_or(0);
                    Branch::act(*weight, Action::Inject { count: 1, size }, next)
                })
                .collect();
            let here = u16::try_from(index).unwrap_or(0);
            states.push(
                State::new(UNLIMITED)
                    .wake(*interval)
                    .on(Event::NormalSent, vec![Branch::pass(1, here)])
                    .on(Event::NormalRecv, vec![Branch::pass(1, here)])
                    .on(Event::TunnelSent, vec![Branch::pass(1, here)])
                    .on(Event::TunnelRecv, vec![Branch::pass(1, here)])
                    .on(Event::Timeout, on_timeout),
            );
        }
        Self::new(states)
    }

    /// Normalise each window of packets up to the next power of two.
    ///
    /// Volume is the channel the size and timing shapes leave open: a page load
    /// that takes eleven packets and one that takes nine are different flows
    /// even when every packet is the same length and no gap is outstanding. This
    /// machine counts the packets in a window, and when the window closes it
    /// injects padding until the count is a power of two — so an observer can
    /// tell a ``busy'' window from a quieter one, but not 9 from 11.
    ///
    /// A window closes on either of two events, and both are things the transport
    /// already tells a machine:
    ///
    /// * a pause of `window_ms` (the armed wake), which is where a burst ends in
    ///   practice; and
    /// * a run of `max_packets` packets, which needs no padding — it is already a
    ///   power of two — so the count simply resets.
    ///
    /// The cost is therefore bounded twice over: at most `next_pow2(n) - n`
    /// packets per window, and no window larger than the cap. `max_packets` is
    /// clamped to [`VOLUME_MAX_PACKETS`] and rounded **down** to a power of two,
    /// so the configured value is an upper bound rather than a target; the
    /// interval is clamped up to [`VOLUME_MIN_WINDOW_MS`].
    #[must_use]
    pub fn volume_padding(window_ms: u64, max_packets: u32, size: u16) -> Self {
        let window = window_ms.max(VOLUME_MIN_WINDOW_MS);
        let cap = round_down_power_of_two(max_packets.clamp(2, VOLUME_MAX_PACKETS));
        let mut states = Vec::with_capacity(cap as usize + 1);
        for count in 0..=cap {
            // A full window is a power of two already: nothing to add when it
            // closes, and the packet after it opens the next window rather than
            // falling outside every window.
            let settled = if count == cap {
                1
            } else {
                u16::try_from(count + 1).unwrap_or(MACHINE_END)
            };
            let missing = next_power_of_two(count).saturating_sub(count);
            let close = match u16::try_from(missing) {
                Ok(0) | Err(_) => vec![Branch::pass(1, 0)],
                Ok(missing) => vec![Branch::act(
                    1,
                    Action::Inject {
                        count: missing,
                        size,
                    },
                    0,
                )],
            };
            states.push(
                State::new(UNLIMITED)
                    .wake(window)
                    .on(Event::NormalSent, vec![Branch::pass(1, settled)])
                    .on(Event::Timeout, close),
            );
        }
        Self::new(states)
    }

    /// Normalise each window's **bytes** to a power of two, by fixing the packet
    /// size first.
    ///
    /// A byte target is meaningless while packets have arbitrary sizes: injecting
    /// until the byte count lands on a bucket says nothing if the next packet may
    /// be 40 bytes or 1 400. So this shape pads every packet to `size` and counts
    /// the result, which makes bytes exactly `count * size` and a power-of-two
    /// byte target exactly a power-of-two packet count — the same window machine,
    /// with the size channel held still underneath it.
    ///
    /// Windows close the same two ways as [`Self::volume_padding`]: a pause of
    /// `window_ms`, or a run of `window_bytes / size` packets. `window_bytes` is
    /// rounded **down** to a whole number of `size` packets, clamped to
    /// [`VOLUME_MAX_PACKETS`], so a configured target binds the cost and never
    /// describes a burst larger than the count shape could.
    ///
    /// A payload larger than `size` cannot be padded down: the transport seals it
    /// as it is, so that packet counts as more bytes than the window accounts for.
    /// A deployment that pairs this with a target smaller than its largest packet
    /// has a window with a floor under it, not a lie — the padding after the close
    /// is still the arithmetic the count promises.
    #[must_use]
    pub fn byte_volume_padding(window_ms: u64, window_bytes: u32, size: u16) -> Self {
        let window = window_ms.max(VOLUME_MIN_WINDOW_MS);
        // A pad target below the length prefix cannot hold even an empty payload.
        let size = size.max(u16::try_from(crate::data::PAYLOAD_LEN_SIZE).unwrap_or(2));
        let unit = u32::from(size);
        let cap = round_down_power_of_two((window_bytes / unit).clamp(2, VOLUME_MAX_PACKETS));

        let mut states = Vec::with_capacity(cap as usize + 1);
        for count in 0..=cap {
            let settled = if count == cap {
                1
            } else {
                u16::try_from(count + 1).unwrap_or(MACHINE_END)
            };
            let missing = next_power_of_two(count).saturating_sub(count);
            let close = match u16::try_from(missing) {
                Ok(0) | Err(_) => vec![Branch::pass(1, 0)],
                Ok(missing) => vec![Branch::act(
                    1,
                    Action::Inject {
                        count: missing,
                        size,
                    },
                    0,
                )],
            };
            states.push(
                State::new(UNLIMITED)
                    .wake(window)
                    // Padding every packet is what makes the count equal the
                    // bytes; the branch carries both the `Pad` and the step.
                    .on(
                        Event::NormalSent,
                        vec![Branch::act(1, Action::Pad { target: size }, settled)],
                    )
                    .on(Event::Timeout, close),
            );
        }
        Self::new(states)
    }

    /// Hold further outgoing packets for `interval_ms` after each normal send.
    ///
    /// A crude rate limiter: it turns a burst into a train, which is what makes
    /// the timing channel fuzzy. The cost is exactly `interval_ms` of added
    /// latency per packet, paid in full.
    #[must_use]
    pub fn min_interval(interval_ms: u64) -> Self {
        Self::new(vec![
            State::new(UNLIMITED).on(
                Event::NormalSent,
                vec![Branch::act(
                    1,
                    Action::Block {
                        timeout_ms: interval_ms,
                    },
                    1,
                )],
            ),
            State::new(UNLIMITED).on(Event::Timeout, vec![Branch::pass(1, 0)]),
        ])
    }
}

/// The next power of two at or above `count`, or `count` itself at the top of
/// its range. `0` stays `0`: an empty window needs no padding.
fn next_power_of_two(count: u32) -> u32 {
    if count <= 1 {
        return count;
    }
    count.checked_next_power_of_two().unwrap_or(count)
}

/// The largest power of two at or below `value`, never less than 2.
fn round_down_power_of_two(value: u32) -> u32 {
    let mut cap: u32 = 2;
    while cap.saturating_mul(2) <= value {
        cap *= 2;
    }
    cap
}

/// An action, and the machine that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effect {
    /// The index of the machine in the [`Shaper`]'s list.
    pub machine: usize,
    /// What to do.
    pub action: Action,
}

/// One running machine.
#[derive(Debug, Clone)]
struct Running {
    machine: Machine,
    state: u16,
    /// How many actions each state has produced so far.
    activations: Vec<u32>,
}

impl Running {
    fn new(machine: Machine) -> Self {
        let activations = vec![0; machine.states.len()];
        Self {
            machine,
            state: 0,
            activations,
        }
    }

    /// Whether the machine has reached [`MACHINE_END`].
    fn ended(&self) -> bool {
        self.state == MACHINE_END
    }

    /// The current state's armed wake-up interval, if it has one.
    fn wake_armed(&self) -> bool {
        self.machine
            .states
            .get(usize::from(self.state))
            .is_some_and(|state| state.wake_after_ms.is_some())
    }

    /// Take one step, returning the action to take if any.
    fn step(&mut self, event: Event, draw: u64) -> Option<Action> {
        let index = usize::from(self.state);
        let state = self.machine.states.get(index)?;

        let branches = state
            .on
            .iter()
            .find(|(candidate, _)| *candidate == event)
            .map(|(_, branches)| branches)?;

        let total: u64 = branches.iter().map(|b| u64::from(b.weight)).sum();
        if total == 0 {
            return None;
        }

        // Sample `draw` uniformly in `[0, total)`. A caller-supplied draw rather
        // than an internal generator keeps this module free of any RNG, and
        // keeps a machine's behaviour reproducible under test.
        let mut point = draw % total;
        let mut chosen = None;
        for branch in branches {
            if point < u64::from(branch.weight) {
                chosen = Some(branch);
                break;
            }
            point -= u64::from(branch.weight);
        }
        let chosen = chosen?;

        // The limit suppresses the *action*, not the transition: a machine that
        // has spent its budget still tracks the traffic, it just stops acting.
        let action = match chosen.action {
            Some(action) => {
                let spent = self.activations.get(index).copied().unwrap_or(u32::MAX);
                if spent < state.limit {
                    if let Some(slot) = self.activations.get_mut(index) {
                        *slot = spent.saturating_add(1);
                    }
                    Some(action)
                } else {
                    None
                }
            }
            None => None,
        };

        self.state = chosen.next;
        action
    }
}

/// A set of shaping machines, driven by the transport.
///
/// The shaper is deliberately passive: it holds no clock, no sockets, and no
/// keys. It is a pure function of `(state, event, draw)`, which is what makes a
/// defense reviewable and its cost measurable.
#[derive(Debug, Clone)]
pub struct Shaper {
    machines: Vec<Running>,
    /// Which machines have a [`Action::Block`] outstanding.
    awaiting: Vec<bool>,
}

impl Shaper {
    /// A shaper over the given machines. An empty list is the default: no
    /// shaping happens and `handle` returns nothing.
    #[must_use]
    pub fn new(machines: Vec<Machine>) -> Self {
        let awaiting = vec![false; machines.len()];
        Self {
            machines: machines.into_iter().map(Running::new).collect(),
            awaiting,
        }
    }

    /// The number of machines installed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.machines.len()
    }

    /// Whether no machines are installed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.machines.is_empty()
    }

    /// The current state of machine `index`, if it exists and has not ended.
    #[must_use]
    pub fn state_of(&self, index: usize) -> Option<u16> {
        let running = self.machines.get(index)?;
        (!running.ended()).then_some(running.state)
    }

    /// The shortest armed wake-up interval across the machines, if any.
    ///
    /// The transport owns the clock, so it asks this after feeding an event and
    /// sets its deadline to `now + interval`. `None` means no machine is waiting
    /// on time at all, and the transport can leave its timer unarmed.
    #[must_use]
    pub fn wake_after(&self) -> Option<u64> {
        self.machines
            .iter()
            .filter(|running| !running.ended())
            .filter_map(|running| {
                running
                    .machine
                    .states
                    .get(usize::from(running.state))
                    .and_then(|state| state.wake_after_ms)
            })
            .min()
    }

    /// Feed one event, returning everything the machines want done.
    ///
    /// `draw` is the caller's randomness: one uniform `u64` is enough for every
    /// machine (each takes it modulo its own weight total). Reusing the same
    /// draw for two machines correlates them; the transport should draw once per
    /// event from a source an observer cannot predict.
    ///
    /// [`Event::Timeout`] reaches the machines that are blocked and the ones
    /// whose state is armed for a wake-up ([`State::wake_after_ms`]); a machine
    /// that is neither never sees time pass.
    pub fn handle(&mut self, event: Event, draw: u64) -> Vec<Effect> {
        let mut effects = Vec::new();

        for index in 0..self.machines.len() {
            let blocked = self.awaiting.get(index).copied().unwrap_or(false);
            if event == Event::Timeout {
                let armed = self.machines.get(index).is_some_and(Running::wake_armed);
                if !blocked && !armed {
                    continue;
                }
                if let Some(slot) = self.awaiting.get_mut(index) {
                    *slot = false;
                }
            }

            let Some(running) = self.machines.get_mut(index) else {
                continue;
            };
            let Some(action) = running.step(event, draw) else {
                continue;
            };

            if matches!(action, Action::Block { .. }) {
                if let Some(slot) = self.awaiting.get_mut(index) {
                    *slot = true;
                }
            }

            effects.push(Effect {
                machine: index,
                action,
            });
        }

        effects
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_acts_only_on_its_own_event() {
        let mut shaper = Shaper::new(vec![Machine::pad_to_size(1400)]);

        assert_eq!(
            shaper.handle(Event::NormalSent, 0),
            vec![Effect {
                machine: 0,
                action: Action::Pad { target: 1400 },
            }]
        );
        assert!(shaper.handle(Event::NormalRecv, 0).is_empty());
        assert!(
            shaper.handle(Event::Timeout, 0).is_empty(),
            "nothing blocked"
        );
        assert_eq!(shaper.len(), 1);
        assert!(!shaper.is_empty());
        assert_eq!(shaper.state_of(0), Some(0));
    }

    #[test]
    fn the_weights_are_exact_and_draw_driven() {
        // 2/3 chance of injecting, 1/3 of passing: 3 total weight.
        let mut shaper = Shaper::new(vec![Machine::respond_with_padding(300, 2, UNLIMITED)]);

        for draw in 0..6u64 {
            let effects = shaper.handle(Event::NormalRecv, draw);
            let expected = if draw % 3 < 2 {
                vec![Effect {
                    machine: 0,
                    action: Action::Inject {
                        count: 1,
                        size: 300,
                    },
                }]
            } else {
                Vec::new()
            };
            assert_eq!(effects, expected, "draw {draw}");
        }
    }

    #[test]
    fn a_state_limit_caps_the_actions_it_can_produce() {
        let mut shaper = Shaper::new(vec![Machine::respond_with_padding(300, 1, 2)]);

        // Weights 1 and 1: even draws inject, odd draws pass. Take three
        // injecting draws; the third is refused by the cap.
        assert_eq!(shaper.handle(Event::NormalRecv, 0).len(), 1);
        assert_eq!(shaper.handle(Event::NormalRecv, 2).len(), 1);
        assert!(
            shaper.handle(Event::NormalRecv, 4).is_empty(),
            "cap reached"
        );
        // The machine also still tracks a non-acting branch.
        assert!(shaper.handle(Event::NormalRecv, 1).is_empty());
    }

    #[test]
    fn an_inert_machine_does_nothing() {
        let mut shaper = Shaper::new(vec![Machine::respond_with_padding(300, 0, UNLIMITED)]);
        for draw in 0..4u64 {
            assert!(shaper.handle(Event::NormalRecv, draw).is_empty());
        }
    }

    #[test]
    fn a_block_arms_and_only_a_timeout_disarms_it() {
        let mut shaper = Shaper::new(vec![Machine::min_interval(50)]);

        assert_eq!(
            shaper.handle(Event::NormalSent, 0),
            vec![Effect {
                machine: 0,
                action: Action::Block { timeout_ms: 50 },
            }]
        );
        assert_eq!(shaper.state_of(0), Some(1), "moved into the waiting state");

        // A timeout that arrives while blocked is delivered.
        assert!(
            shaper.handle(Event::Timeout, 0).is_empty(),
            "no action, but seen"
        );
        assert_eq!(shaper.state_of(0), Some(0));

        // A second timeout with nothing outstanding reaches no machine.
        assert!(shaper.handle(Event::Timeout, 0).is_empty());
    }

    #[test]
    fn a_machine_that_reaches_the_end_stops() {
        let machine = Machine::new(vec![State::new(UNLIMITED).on(
            Event::NormalSent,
            vec![Branch::act(1, Action::Pad { target: 64 }, MACHINE_END)],
        )]);
        let mut shaper = Shaper::new(vec![machine]);

        assert_eq!(shaper.handle(Event::NormalSent, 0).len(), 1);
        assert_eq!(shaper.state_of(0), None, "the machine has ended");
        assert!(shaper.handle(Event::NormalSent, 0).is_empty());
    }

    #[test]
    fn an_empty_shaper_is_a_no_op() {
        let mut shaper = Shaper::new(Vec::new());
        assert!(shaper.is_empty());
        assert!(shaper.handle(Event::NormalSent, 7).is_empty());
        assert!(shaper.handle(Event::Timeout, 7).is_empty());
    }

    #[test]
    fn the_floor_injects_after_silence_and_rearms_itself() {
        let mut shaper = Shaper::new(vec![Machine::constant_rate_floor(1000, 1400)]);

        assert_eq!(shaper.wake_after(), Some(1000), "armed from the start");

        let injected = Action::Inject {
            count: 1,
            size: 1400,
        };
        assert_eq!(
            shaper.handle(Event::Timeout, 0),
            vec![Effect {
                machine: 0,
                action: injected,
            }]
        );
        assert_eq!(
            shaper.handle(Event::Timeout, 0),
            vec![Effect {
                machine: 0,
                action: injected,
            }],
            "the self-loop keeps the floor running while the tunnel stays idle"
        );
        assert_eq!(shaper.wake_after(), Some(1000), "still armed");
    }

    #[test]
    fn the_floor_says_nothing_when_traffic_is_moving() {
        let mut shaper = Shaper::new(vec![Machine::constant_rate_floor(1000, 1400)]);

        for event in [
            Event::NormalSent,
            Event::NormalRecv,
            Event::TunnelSent,
            Event::TunnelRecv,
        ] {
            assert!(
                shaper.handle(event, 0).is_empty(),
                "{event} is traffic, not silence"
            );
        }
        assert_eq!(
            shaper.wake_after(),
            Some(1000),
            "the transport restarts the interval on every event"
        );
    }

    #[test]
    fn the_floor_interval_cannot_be_shortened_into_a_flood() {
        let mut shaper = Shaper::new(vec![Machine::constant_rate_floor(1, 1400)]);
        assert_eq!(shaper.wake_after(), Some(FLOOR_MIN_INTERVAL_MS));
        assert_eq!(shaper.handle(Event::Timeout, 0).len(), 1);
    }

    #[test]
    fn a_front_burst_spends_its_count_and_then_ends() {
        let mut shaper = Shaper::new(vec![Machine::front_padding(3, 200, 1400)]);
        let injected = vec![Effect {
            machine: 0,
            action: Action::Inject {
                count: 1,
                size: 1400,
            },
        }];

        assert_eq!(shaper.wake_after(), Some(200), "the front is armed");
        for expected_state in 0..3u16 {
            assert_eq!(shaper.state_of(0), Some(expected_state));
            assert_eq!(shaper.handle(Event::Timeout, 0), injected);
        }
        assert_eq!(shaper.state_of(0), None, "the burst is over");
        assert!(shaper.handle(Event::Timeout, 0).is_empty(), "and it ends");
        assert_eq!(shaper.wake_after(), None, "an ended machine has no clock");
    }

    #[test]
    fn a_busy_front_spends_the_burst_on_traffic_instead_of_silence() {
        let mut shaper = Shaper::new(vec![Machine::front_padding(2, 1000, 300)]);

        // The first two packets out are each accompanied by padding; the third
        // is not, because the burst was two packets and it is spent.
        for _ in 0..2 {
            assert_eq!(shaper.handle(Event::NormalSent, 0).len(), 1);
        }
        assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        // Silence afterwards is not filled either: this machine is bounded, and
        // the floor is the machine for a tunnel that stays quiet.
        assert!(shaper.handle(Event::Timeout, 0).is_empty());
        assert_eq!(shaper.state_of(0), None);
    }

    #[test]
    fn a_front_burst_cannot_be_configured_past_its_rails() {
        // A count past the rail is clamped, not honoured: count is the only
        // thing bounding this machine.
        let mut shaper = Shaper::new(vec![Machine::front_padding(10_000, 1, 1400)]);
        let mut injected = 0u32;
        for _ in 0..(FRONT_MAX_PACKETS * 4) {
            injected += shaper.handle(Event::Timeout, 0).len() as u32;
        }
        assert_eq!(injected, FRONT_MAX_PACKETS);

        // And the interval is clamped too, so the window cannot be stretched
        // into a long-lived floor by a config file.
        let shaper = Shaper::new(vec![Machine::front_padding(2, 60_000, 1400)]);
        assert_eq!(shaper.wake_after(), Some(FRONT_MAX_INTERVAL_MS));
    }

    #[test]
    fn a_front_burst_of_zero_is_inert() {
        let mut shaper = Shaper::new(vec![Machine::front_padding(0, 100, 1400)]);
        assert_eq!(shaper.wake_after(), None);
        assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        assert!(shaper.handle(Event::Timeout, 0).is_empty());
    }

    #[test]
    fn a_volume_window_pads_up_to_the_next_power_of_two() {
        // A window of at most 8 packets, closing on a pause.
        let mut shaper = Shaper::new(vec![Machine::volume_padding(1000, 8, 1400)]);
        let inject = |count| {
            vec![Effect {
                machine: 0,
                action: Action::Inject { count, size: 1400 },
            }]
        };

        // Three packets in the window, then the pause: one packet takes the
        // window from 3 to 4.
        for _ in 0..3 {
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        }
        assert_eq!(shaper.state_of(0), Some(3), "the state is the count");
        assert_eq!(shaper.handle(Event::Timeout, 0), inject(1));
        assert_eq!(shaper.state_of(0), Some(0), "the window resets");

        // Five packets: three are missing to reach 8.
        for _ in 0..5 {
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        }
        assert_eq!(shaper.handle(Event::Timeout, 0), inject(3));
    }

    #[test]
    fn a_volume_window_that_is_already_a_power_of_two_costs_nothing() {
        let mut shaper = Shaper::new(vec![Machine::volume_padding(1000, 4, 1400)]);

        for _ in 0..2 {
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        }
        assert!(
            shaper.handle(Event::Timeout, 0).is_empty(),
            "two packets is already a power of two"
        );
        assert!(
            shaper.handle(Event::Timeout, 0).is_empty(),
            "an empty window needs nothing either"
        );
    }

    #[test]
    fn a_full_volume_window_closes_itself() {
        let mut shaper = Shaper::new(vec![Machine::volume_padding(1000, 4, 1400)]);

        // Four packets fill the window, and a full window is a power of two, so
        // closing it adds nothing and the fifth packet opens the next window.
        // This is what bounds a flow that never pauses.
        for count in 0..4u16 {
            assert_eq!(shaper.state_of(0), Some(count));
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        }
        assert_eq!(shaper.state_of(0), Some(4), "a full window");
        assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        assert_eq!(shaper.state_of(0), Some(1), "the next window starts here");
        assert!(shaper.handle(Event::Timeout, 0).is_empty());
    }

    #[test]
    fn a_volume_window_cannot_be_configured_past_its_rails() {
        // A cap past the rail is clamped, and rounded down to a power of two, so
        // the configured value is an upper bound: 1 000 becomes 32 packets, not
        // 1 000.
        let mut shaper = Shaper::new(vec![Machine::volume_padding(1, 1_000, 1400)]);
        for count in 0..VOLUME_MAX_PACKETS {
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
            assert_eq!(
                shaper.state_of(0),
                Some(u16::try_from(count + 1).expect("a small count")),
                "counted, not capped"
            );
        }
        assert!(
            shaper.handle(Event::Timeout, 0).is_empty(),
            "nothing missing"
        );
        assert_eq!(
            shaper.wake_after(),
            Some(VOLUME_MIN_WINDOW_MS),
            "a window shorter than a second is a floor with extra steps"
        );

        // A cap between two powers of two rounds down: 20 is 16.
        let mut shaper = Shaper::new(vec![Machine::volume_padding(1000, 20, 1400)]);
        for _ in 0..16 {
            assert!(shaper.handle(Event::NormalSent, 0).is_empty());
        }
        assert_eq!(shaper.state_of(0), Some(16), "20 rounded down to 16");
    }

    #[test]
    fn a_byte_window_pads_every_packet_and_then_normalises_the_bytes() {
        // 4 000 bytes of window against 1 000-byte packets is four packets, which
        // is a power of two already; the interesting part is the padding.
        let mut shaper = Shaper::new(vec![Machine::byte_volume_padding(1_000, 4_000, 1_000)]);

        // Every normal packet is padded to the window's unit, which is what makes
        // bytes equal to count * size.
        for _ in 0..3 {
            assert_eq!(
                shaper.handle(Event::NormalSent, 0),
                vec![Effect {
                    machine: 0,
                    action: Action::Pad { target: 1_000 },
                }]
            );
        }
        // Three packets of 1 000 bytes is 3 000 bytes; closing the window pads it
        // to 4 000, which is one more packet.
        assert_eq!(
            shaper.handle(Event::Timeout, 0),
            vec![Effect {
                machine: 0,
                action: Action::Inject {
                    count: 1,
                    size: 1_000,
                },
            }]
        );
    }

    #[test]
    fn a_byte_window_is_bounded_in_packets_not_just_in_bytes() {
        // A window of 100 000 bytes would be 100 packets of 1 000, past the cap:
        // the cap binds, so the window is 32 packets and the target is advisory.
        let mut shaper = Shaper::new(vec![Machine::byte_volume_padding(1_000, 100_000, 1_000)]);
        for count in 0..VOLUME_MAX_PACKETS {
            assert_eq!(shaper.handle(Event::NormalSent, 0).len(), 1);
            assert_eq!(
                shaper.state_of(0),
                Some(u16::try_from(count + 1).expect("a small count"))
            );
        }
    }

    #[test]
    fn a_noisy_floor_varies_the_interval_and_keeps_the_mean() {
        const BASE: u64 = 1_000;
        const JITTER: u64 = 400;

        let mut shaper = Shaper::new(vec![Machine::jittered_floor(BASE, JITTER, 1400)]);
        let mut seen = std::collections::BTreeSet::new();
        let mut total = 0u64;
        const DRAWS: u64 = 400;

        for draw in 0..DRAWS {
            let interval = shaper.wake_after().expect("always armed");
            seen.insert(interval);
            total += interval;
            assert_eq!(
                shaper.handle(Event::Timeout, draw),
                vec![Effect {
                    machine: 0,
                    action: Action::Inject {
                        count: 1,
                        size: 1400,
                    },
                }],
                "every interval injects"
            );
        }

        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            vec![BASE - JITTER, BASE, BASE + JITTER],
            "three intervals, drawn per packet"
        );
        // Weights 1, 2, 1 over the four draws of the sampler: the mean is the
        // configured interval, so noise costs what the plain floor costs.
        let mean = total / DRAWS;
        assert!(mean.abs_diff(BASE) <= 2, "mean {mean} should sit at {BASE}");
    }

    #[test]
    fn a_noisy_floor_is_rail_bounded_like_the_plain_one() {
        let mut shaper = Shaper::new(vec![Machine::jittered_floor(1, 60_000, 1400)]);
        // Interval clamped up to the floor's minimum, and jitter to half of it:
        // the drawn intervals are 100 ms and 150 ms, never faster than the rail.
        for draw in 0..32u64 {
            let interval = shaper.wake_after().expect("always armed");
            assert!(
                (FLOOR_MIN_INTERVAL_MS..=FLOOR_MIN_INTERVAL_MS * 2).contains(&interval),
                "drawn interval {interval} is outside the rail"
            );
            assert_eq!(shaper.handle(Event::Timeout, draw).len(), 1);
        }

        // Zero jitter is the plain floor, not a slower one.
        let plain = Shaper::new(vec![Machine::constant_rate_floor(2_000, 1400)]);
        let noisy = Shaper::new(vec![Machine::jittered_floor(2_000, 0, 1400)]);
        assert_eq!(plain.wake_after(), noisy.wake_after());
    }

    #[test]
    fn a_shaper_with_no_armed_machine_has_no_deadline() {
        let shaper = Shaper::new(vec![Machine::pad_to_size(1400)]);
        assert_eq!(shaper.wake_after(), None);
    }

    #[test]
    #[should_panic(expected = "at least one state")]
    fn a_machine_without_states_is_a_bug() {
        let _ = Machine::new(Vec::new());
    }
}
