# ADR-0067: Byte-axis usage limits as epoch-sizing rule

**Date**: 2026-12-11
**Status**: accepted — direction operator ratified in-session; constants agent-proposed
**Deciders**: operator (direction: merge origin-channel usage-limit machinery into vallum as epoch sizing); agent (specific constants, pending operator ratification)
**Related**: `docs/proof/ratchet-pcs.md` (why epochs re-handshake rather than chain), origin-channel `AeadUsageTracker` (reference design)

---

## Context

Vallum's data layer carried two rekey disciplines of WireGuard lineage:

- **Message count**: `REKEY_AFTER_MESSAGES = 2^48`, `REJECT_AFTER_MESSAGES = 2^49`
- **Time**: rekey at 120 s, reject at 180 s

It had **no byte axis**. origin-channel — the classical-era reference crate in
origin-tools — has long carried a mature per-direction usage tracker
(`AeadUsageTracker`, hard-fail at configurable message/byte volumes). As part
of the A3 machinery merge, the operator directed adopting that discipline into
vallum rather than redesigning it.

The architectural observation that shaped the constants: within a vallum epoch
the directional key is **fixed** — the design deliberately rejects symmetric
ratchet chains (documented in `docs/proof/ratchet-pcs.md`). Therefore
everything sealed in an epoch is one key's exposure unit. Time-only sizing
means the exposure per key compromise *scales with throughput*: a 180-second
epoch at service-transport rates carries tens of gibibytes per key, while an
interactive session carries almost nothing. That is backwards — the
higher-value traffic should not get the larger exposure unit.

## Decision

Add a byte axis to the sender discipline:

- `REKEY_AFTER_BYTES = 4 GiB` — the epoch asks for rehandshake at this volume
- `REJECT_AFTER_BYTES = 8 GiB` — hard stop, mirroring the 2× message-count shape
- `Sender` tracks plaintext bytes sealed per epoch key; accounting happens
  only on successful seal (same rule as the counter, for the same reason)
- `needs_rekey()` fires on **either** axis; `seal_padded` hard-stops on either
- Predicates factored pure (`rekey_needed`, `reject_required`) so boundary
  logic is testable at real constants without pumping gibibytes through AEAD

Because a fresh epoch constructs a fresh `Sender`, the byte counter resets
exactly when the key does — no reset logic, no drift window.

## Why 4 GiB — the exposure-granularity argument

This is **not** a cryptographic-exhaustion bound. Message count and time both
bind long before ChaCha20-BLAKE3 tag wear is measurable at these volumes. It is
an exposure-granularity bound:

| Rate | Epoch lifetime at 4 GiB | vs. time discipline (120 s) |
|---|---|---|
| interactive (~KB/s) | never binds | timer fires first — byte axis inert |
| 100 MiB/s | ~43 s | byte axis binds |
| 1 GiB/s | ~4 s | byte axis binds |

At the binding end, the cost is a ~21 ms tri-hybrid handshake every ~4
seconds — under 1% overhead at 1 GiB/s — in exchange for per-key exposure
capped uniformly at 4 GiB regardless of throughput. The byte axis is inert
precisely where it would cost handshake churn for nothing, and binding
precisely where exposure would otherwise scale unboundedly.

The rekey/reject 2× relationship mirrors the message-count discipline: a peer
that ignores the rekey request still has headroom while a handshake is in
flight, but cannot stretch the exposure unit without bound.

## Contrast with origin-channel

In origin-channel the usage limit is an emergency boundary: hitting it means
the key is spent and re-keying is a security event. In vallum the epoch
architecture already re-handshakes continuously, so the limit becomes the
**epoch-sizing rule** rather than an emergency path — strictly simpler, and
the enforcement is structural: there is no "extend the key" option because
keys are not extended under any circumstances.

## Consequences

- Behavior change: high-throughput sessions rehandshake more often than the
  120 s timer alone would cause. At service rates this is the intent; the
  handshake cost is measured at ~21 ms (ADR-0061 dogfooding) and amortizes
  below 1% at any rate where the byte axis binds before the timer.
- `REJECT_AFTER_BYTES` hard stop: at 8 GiB under one epoch key, `seal_padded`
  errors `CounterExhausted` rather than sealing. A correctly functioning peer
  never sees this — the rekey at 4 GiB completes in milliseconds. Reaching it
  means rekey machinery itself is broken, which is exactly when silence is
  wrong.
- The receiver needs no byte tracking: rekeys are symmetric full handshakes,
  so sender-side triggers suffice.
- Connection economics at service-traffic patterns (epoch cadence under real
  load) is now measurable end-to-end — the A3 measurement program has its
  first concrete question instrumented.

## Alternatives considered

- **Time-only sizing (status quo)**: rejected — exposure scales with
  throughput, backwards.
- **Chain the keys within an epoch (adopt origin-channel's ratchet)**:
  rejected long ago, see `docs/proof/ratchet-pcs.md` — chains are
  non-additive synchronous stream ciphers with TMTO exposure bounded by state
  size. Nothing about this ADR revisits that.
- **Larger constant (16 GiB, origin-channel's default)**: rejected as the
  *epoch-sizing* value — it reintroduces rate-scaled exposure at the rates
  service transport actually runs. origin-channel's 16 GiB is an emergency
  ceiling for a chain design, a different quantity answering a different
  question.
