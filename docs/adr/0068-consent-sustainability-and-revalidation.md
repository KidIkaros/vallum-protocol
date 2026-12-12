# ADR-0068: Consent sustainability and same-tuple revalidation

**Date**: 2026-12-11
**Status**: accepted — operator ratified in-session 2026-12-12
**Deciders**: operator (ratified in-session); implementation by agent, drafted under operator instruction to harden the protocol against the networking literature
**Builds on**: [ADR-0064](0064-reach-path-validation-state-machine.md), [ADR-0065](0065-tunnel-endpoint-validation-composition.md)

> **Implementation note (2026-12-12):** two contract points the review pass
> pinned down. (1) The revalidation challenge schedule is independent of
> `data_active`: `set_data_active(false)` must not clear it while
> revalidating, or a host that pauses on expiry — the expected integration —
> could defer the very probes that restore the path. (2) Revalidation
> termination is deliberately not machine-bounded: freshness state is per
> exact-path context, so revalidation ends only on restoration, on context
> rotation (migration/re-validation), or on host teardown. The patience
> budget before escalating to full path validation is deployment policy;
> hosts SHOULD bound it. Neither point changes any mechanism decided here.

---

## Context

RFC 7675 consent freshness is continuous: a selected path is re-proved every
4–6 s for as long as it carries traffic, and consent expires after 30 s without
a valid response. The Reach implementation split that duty across two machines:

- `ConsentFreshness` emits the periodic challenges and consumes the responses
  that renew consent;
- the migration validator's echo responder answers *inbound* challenges, under
  lifetime caps (8 answers per remote tuple, 32 per session, 20 ms spacing) and
  a 3× received-byte anti-amplification budget.

Three defects compounded into a silent path death:

1. **N1 — renewal echoes were capped.** A peer's consent challenges arrive on
   the *active* exact tuple carrying the peer's direction-specific exact-path
   id (never equal to our own). The echo responder treated them like any
   unknown-tuple challenge and counted them against the lifetime caps. After 8
   answers (~40–60 s of a healthy session) it stopped answering; the peer's
   consent then expired at 30 s with no recovery path.
2. **N3 — expiry was terminal.** `ConsentFreshness` had no way to re-probe an
   expired path on the same tuple. A briefly unreachable peer, or a NAT mapping
   that was re-created, could not recover consent without a full re-pairing.
3. **N4 — validation budgets never reset.** `max_validations` (8) and the echo
   session cap were lifetime bounds. A mobile peer that roamed more than eight
   times in a long session silently stopped roaming.

The reference host (`vallum-demo`) only logged `ConsentExpired`; it kept sending
ordinary data, violating the fail-closed obligation ADR-0065 places on hosts.

## Decision

### 1. Active-path consent renewal is exempt from the unvalidated-tuple caps

A challenge arriving on the active exact tuple is continuous RFC 7675 renewal
on an already-validated path, not an unknown tuple asking for echo credit. The
echo responder exempts it from the per-tuple and session *count* caps. The
20 ms rate spacing and the 3× received-byte budget still apply to every echo,
active or not, so the exemption cannot become an amplification oracle: an
authenticated peer can already send traffic, and 1:1 echoes stay inside the
byte budget. Unknown-tuple echoes remain fully capped.

### 2. Validation and echo budgets are burst bounds between successes

A successful migration commit resets `validation_attempts` and the answered-
challenge session count. The caps bound consecutive failed validations and
unvalidated-tuple echo bursts, not the lifetime of a long-lived roaming session.

### 3. Expired consent can be revalidated on the same exact tuple

`ConsentFreshness::begin_revalidation(now)` (surfaced through the consent and
selected-path drivers) resumes challenges immediately on the same tuple,
independent of `data_active`. A valid response echoing a fresh unpredictable
transaction restores consent and emits `ConsentAction::ConsentRestored`; stale
pre-expiry transactions are still rejected. Expiry remains terminal for
*ordinary traffic* until restoration — status stays `Expired` while
revalidating, so a host that pauses on expiry stays paused until proof arrives.

### 4. The reference host fails closed and recovers

`vallum-demo` pauses ordinary outbound data on `ConsentExpired`, begins
revalidation, and resumes only on `ConsentRestored`. Migration success and
socket rotation rebuild the consent context and clear the pause.

## Consequences

Positive:

- a healthy active path never expires because its renewal echoes were capped
  (regression-tested over 120 s of simulated time, both exchange roles);
- a briefly unreachable peer or re-created NAT mapping recovers without
  re-pairing;
- long-lived roaming sessions are not silently bounded by lifetime caps;
- the reference host demonstrates the fail-closed-then-recover contract.

Negative / costs:

- the active-path exemption is a deliberate relaxation of the echo caps; it is
  safe only because rate spacing and the 3× byte budget still bind, and because
  the challenger is an authenticated peer on a validated path;
- hosts must handle `ConsentRestored` to resume traffic; a host that ignores it
  stays paused (fail closed).

No wire-format change: `ConsentRestored` is a local action, and the exemption
and reset are receiver-side policy. Literature: RFC 7675 §3–§4 (consent
freshness), RFC 9000 §8.2/§9 (anti-amplification), RFC 8445 §19 (consent as
reflection mitigation).