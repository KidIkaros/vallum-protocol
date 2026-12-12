# ADR-0070: Passive re-init reflection bound and candidate egress policy

**Date**: 2026-12-11
**Status**: accepted — operator ratified in-session 2026-12-12
**Deciders**: operator (ratified in-session); implementation by agent, drafted under operator instruction to harden the protocol against the networking literature
**Builds on**: [ADR-0019](0019-passive-side-reinitiates.md), [ADR-0064](0064-reach-path-validation-state-machine.md)

> **Implementation note (2026-12-12):** the N7 policy surface now exists.
> `CandidateEgressPolicy` in `vallum-reach::egress` implements the filter at
> the peer-candidate ingestion boundary — `Allow` (default, unchanged) or
> `GlobalOnly` — with the non-global classification following the IANA
> special-purpose registries conservatively. The reference host exposes it as
> `vallum-demo --strict-egress`. The decision this ADR deferred is now
> literally a configuration flip: no default changed, and none of the
> standing mitigations (shape validation, consent, amplification bounds) are
> altered.

---

## Context

The gap audit raised two low-severity reflection/egress questions:

- **N8 — passive re-init amplification.** A stale-session datagram with an
  unknown sender index (~58 B) can elicit a full PQ `InitHello` (~2.4–3.5 kB)
  to the datagram's source: a ~40–60× per-packet factor. The audit recommended a
  byte-ratio bound like the migration validator's 3× budget.
- **N7 — candidate egress filtering.** Remote candidate addresses are validated
  for shape (no loopback/broadcast/multicast/link-local/v4-mapped) but not for
  scope: an authenticated peer can advertise RFC1918/CGNAT addresses and direct
  bounded UDP probes at internal hosts.

## Decision

### N8 — the device-wide temporal gate is the circuit breaker; no byte gate

A per-packet 3× byte-ratio gate was implemented and **rejected**: it breaks
legitimate recovery. The common restart shape is a client sending *small*
packets (interactive SSH/RPC, a few dozen bytes) to a server that lost its
session; a byte gate sized to the `InitHello` would never grant the offer, and
the tunnel would stay down — reintroducing the very outage ADR-0019 fixed. The
integration test `a_restarted_server_reinitiates_when_a_client_keeps_sending`
fails under such a gate.

The existing **device-wide** reinit interval (`PASSIVE_REINIT_INTERVAL_MS`,
15 s, `last_reinit_global_ms`) already bounds aggregate reflection: at most one
`InitHello` per 15 s across *all* sources, regardless of how many spoofed
sources spray. That is ~233 B/s device-wide — the RFC 8085 §3.1.5
circuit-breaker property. The per-packet factor is high but the absolute volume
is negligible, and the gate is device-wide so a source spray cannot multiply
it. A flood test
(`a_spoofed_source_flood_cannot_amplify_beyond_the_device_wide_reinit_gate`)
pins this: ten spoofed sources inside one interval yield exactly one offer.

### N7 — candidate egress filtering is deployment policy, deferred to the operator

Filtering non-global candidates by default conflicts with a primary use case:
Vallum is a LAN/mesh tunnel, and the reference host pairs over RFC1918
addresses. A default-deny on private ranges would break the demo and LAN mesh.

The residual risk is already mitigated by the trust model and the consent
machinery: candidates come from an *authenticated* peer (already trusted to
route traffic via `allowed_ips`), probes are anti-amplification bounded
(ADR-0064), and consent freshness (ADR-0068) means we only probe a path the peer
continues to consent to. RFC 8445 §19 identifies consent as the reflection
mitigation for exactly this reason.

A strict egress filter (reject non-global candidates) is therefore recorded as
an **operator policy decision** for internet-facing deployments, not a silent
default flip. It belongs with the tranche-3 policy work and needs ratification
because it changes LAN behavior. No code default changes here.

## Consequences

- N8 is resolved as a documented tradeoff with a concrete flood regression
  test, not a liveness-breaking byte gate;
- N7 is resolved as a documented policy deferral; the shape validation and
  consent/amplification bounds remain the standing mitigation;
- both decisions are low-severity and reversible; flipping N7 to default-deny
  later is a one-line policy change plus an opt-out for LAN hosts.

Literature: RFC 8085 §3.1.5 (circuit breaker), §6 (amplification); RFC 9000
§8.2/§21.3 (anti-amplification); RFC 8445 §5.1.1/§19 (candidate gathering and
consent); RFC 5128 (NAT traversal survey).