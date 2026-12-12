# ADR-0069: Handshake round-trip as endpoint evidence

**Date**: 2026-12-11
**Status**: accepted — operator ratified in-session 2026-12-12
**Deciders**: operator (ratified in-session); implementation by agent, drafted under operator instruction to harden the protocol against the networking literature
**Builds on**: [ADR-0065](0065-tunnel-endpoint-validation-composition.md) (resolves the §3 deferral), [ADR-0019](0019-passive-side-reinitiates.md)

---

## Context

ADR-0065 §3 deferred a question: may a rekey handshake serve as path-validation
evidence, and under what tuple/cookie/anti-amplification semantics? Until this
decision the tunnel committed `endpoint = Some(source)` on *every* handshake
completion (`on_resp_hello`, `on_init_conf`), gated only by endpoint pinning.

That bypassed the ADR-0065 composition contract for unpinned peers. An on-path
attacker who could rewrite the outer source of a handshake message could
redirect a peer's endpoint at every rekey (~120 s), because authentication of
the handshake payload was treated as proof of the outer tuple. Encryption
proves *who* sent a message, not *which tuple* is willing to receive traffic —
the same distinction ADR-0064/0065 draw for data packets.

## Decision

A handshake round trip is endpoint evidence **only for the tuple it actually
proved**. The two completion sites apply the rule symmetrically:

### Responder (`on_init_conf`)

The responder sent `RespHello` to the `InitHello`'s source (the challenged
tuple). It commits the endpoint only when the authenticated `InitConf` arrives
**from that same source**. A confirmation from the challenged tuple proves it
is bidirectional: the initiator received our reply there and answered from it.
A confirmation from any other tuple proves the key but not the path (an on-path
redirect of the confirmation): the session installs, the validated endpoint is
retained, and a rate-limited `EndpointValidationRequired` trigger is emitted.

### Initiator (`on_resp_hello`)

- No endpoint yet (initial establishment / reinit dial): commit the dialled
  source — we sent `InitHello` there and the answer came back from it.
- Answer from the committed endpoint: no-op commit.
- Answer from a *changed* tuple: we dialled the old endpoint, so this tuple has
  no round-trip proof. Install the session, retain the endpoint, emit the
  validation trigger.

### Anti-amplification and pinning

The trigger shares the data plane's per-peer 500 ms cadence
(`ENDPOINT_VALIDATION_TRIGGER_INTERVAL_MS`), so a rekey storm cannot flood the
host. Pinned peers are unchanged: `endpoint_allowed` still refuses a mismatch
before any commit. The handshake admission gate (mac1/mac2, cookie under load)
still precedes any KEM work, and the cached-response rule (ADR-0065 rule 7)
still bounds initiation amplification.

## Consequences

Positive:

- an on-path source rewrite of a rekey message can no longer redirect an
  unpinned peer's endpoint; commitment requires a proven round-trip tuple or
  explicit Reach validation;
- legitimate restart and roaming flows are preserved: a restart completes the
  round trip on the new tuple, so it still commits transparently (the existing
  restart/rekey integration tests pass unchanged);
- the ADR-0065 §3 deferral is resolved with the explicit tuple analysis it
  demanded.

Negative / costs:

- a rekey answered from a changed tuple no longer commits instantly; the host
  must compose the validation trigger with Reach to move the endpoint (the
  ADR-0065 contract, now enforced for rekeys too);
- the initiator sends `InitConf` to the answering source even when it does not
  commit it — normal handshake flow, not an endpoint commitment.

No wire-format change. Regression coverage:
`a_confirmation_from_an_unchallenged_tuple_does_not_commit_the_endpoint` and
`a_rekey_answered_from_a_changed_tuple_does_not_commit_the_endpoint`
(`vallum-protocol-tests/tests/tunnel.rs`). Literature: WireGuard §5.4 (cookie /
address validation), RFC 9000 §8.2 (path validation before sending), RFC 8445
§7.2 (consent via connectivity checks).