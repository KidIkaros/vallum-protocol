# ADR-0073: Deliberate-rebind re-establishment

**Date**: 2026-12-13
**Status**: agent default — pending operator ratification
**Deciders**: agent (implementation and drafting); operator ratification pending
**Builds on**: [ADR-0019](0019-passive-side-reinitiates.md), [ADR-0064](0064-reach-path-validation-state-machine.md), [ADR-0069](0069-handshake-round-trip-endpoint-evidence.md), [ADR-0070](0070-reinit-reflection-bound-and-candidate-egress-policy.md)

## Context

The reference product's runtime socket rebind (its ADR-0003) was designed on a
premise this protocol no longer satisfies: "the tunnel survives (peers roam to
the new source)". When a daemon deliberately moves its listen port under a live
tunnel, everything it sends from then on originates at the new tuple. Before
the migration-security tranche, passive roaming absorbed that silently — the
peer adopted any tuple that produced authenticated traffic.

The migration-security decisions deliberately removed that behavior:
authenticated payload traffic is proof of key possession, never proof that a
tuple is willing or safe to receive traffic, so the data plane is fail-closed
and only validation commits a migration (ADR-0064). The passive reinit offer
cannot substitute either: it fires only for datagrams whose sender index names
no session — but the rebinding peer's session is cryptographically alive, its
traffic decrypts, and nothing about it is unknown-index. The result, measured
in the product's two-namespace end-to-end test: a runtime listen-port rebind
blackholes the tunnel. The rebinding side knows exactly what it did and takes
no action; the peer sees authenticated traffic on an unvalidated path and is
correctly forbidden from acting on it. Recovery waits for session expiry —
minutes of outage for an operator action that used to cost nothing.

## Decision

### The host reports the rebind; the device re-establishes

New device input, `Event::LocalTransportRebound`: the host's way of saying
"my local transport tuple changed; the endpoint evidence every live session
was established under is stale on my peers' side." The device answers with the
only evidence that commits endpoints — fresh handshakes, one toward each peer
whose endpoint is known, leaving through the new tuple by construction. The
ADR-0069 evidence chain then does the work unmodified: the responder commits
the new tuple because the confirmation arrives from the tuple it challenged;
the initiator commits because the answer comes from the endpoint it dialled.
Nothing is committed by the event itself, no validation trigger is needed, and
no migration-security invariant is weakened — the handshake was always the
establishment path.

Peers with no known endpoint are not dialled: they must call us, and their
initiation is accepted on arrival as ever. Peers with a handshake already in
flight are left alone: the retransmission timer fires within seconds and the
retransmit leaves through the new socket, so the in-flight attempt self-heals
without doubling the initiation burst.

### Confirmation intake is keyed to the in-flight response, not the peer

The rebind tests surfaced a latent confirmation-intake bug the feature cannot
be correct without. The initiator retransmits its `InitConf` until data comes
back, so a silent responder overlaps those retransmissions with the next
handshake attempt as a matter of course. The intake resolved the receiver
index to a peer and consumed whatever handshake state was there — but a
straggler confirmation from a *completed* handshake names the installed
session's index, which resolves to the same peer. Consumed against the
in-flight response it fails `WrongReceiverIndex`, and the healthy attempt dies
with it; against an initiating state it simply evaporated the attempt. The
straggler now drops before any state is touched, keyed on the in-flight
response's own chosen index, and only a confirmation for the live response is
processed at all.

## Alternatives considered

### Passive recovery (do nothing)
Session expiry eventually forces re-establishment — minutes of blackhole for a
deliberate operator action, and the regression test the product has every
reason to keep. Rejected.

### Host-side peer reset
The host could remove and re-add its peers around a rebind, forcing fresh
handshakes through existing paths. It also wipes operator-visible session
state and counters, and loses learned-only endpoints — the roaming client the
endpoint was learned from can no longer be dialled, and its calls die at the
old tuple. Rejected: destructive and strictly worse than asking the device to
do what it already knows how to do.

### Extending passive reinit to authenticated-stale traffic
The peer could offer a re-handshake toward the source of authenticated traffic
that arrives on an unvalidated path. That is precisely the reflection surface
ADR-0070 bounded: a malicious peer can mint authenticated datagrams and spoof
their source at victim addresses, and the offer dials the victim. The
rate limit is the only defence there, and it exists for unauthenticated
unknown-index traffic — extending it to key-proven traffic multiplies the
surface for no consent gain. Rejected.

## Consequences

### Positive
- Runtime rebinds recover in one handshake round trip instead of after session
  expiry, with the ADR-0069 evidence chain carrying every commit.
- The straggler-confirmation kill is closed for every handshake, not only
  rebind-driven ones: silent-responder deployments overlapping rekeys with
  retransmitted confirmations no longer lose healthy rekeys.
- No wire change: the event is host input, the wire format is untouched, and
  mixed-version peers interoperate — the older side simply never sends the
  event and behaves exactly as before.

### Negative
- A rebind against many peers emits one initiation each, in one burst. The
  burst is operator-triggered and bounded by peer count; jittered rekey
  timers do not apply because this is not a timer path. Documented, not
  metered.
- A host that swaps sockets for reasons unrelated to reachability (a pure
  fwmark move) still re-establishes every session: correct — a mark change can
  reroute egress and thereby change the tuple peers observe — but occasionally
  unnecessary work. The cost is one handshake per peer, bounded, operator
  triggered.
