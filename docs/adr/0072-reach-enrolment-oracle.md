# ADR-0072: Reach as a protocol-agnostic enrolment oracle — design constraint adopted, implementation deferred

**Date**: 2026-12-12
**Status**: proposed — pending operator ratification
**Proposer**: agent (analysis in `docs/POSITIONING.md`, drafted in-session at operator direction); the operator has **not** ratified any part of this decision
**Informs**: the enrolment-layer boundary of [ADR-0062](0062-vrc2-cpace-reach-pairing.md), [ADR-0063](0063-reach-direct-path-manager.md); positioning in `docs/POSITIONING.md`

---

## Context

Rosenpass demonstrated the insertion-pattern for PQ key exchange into
incumbent infrastructure: a standalone daemon performs a post-quantum key
exchange and injects the result into stock WireGuard's pre-shared-key slot.
Operators keep their data plane; the new crypto arrives as a bolt-on. The
pattern is proven — Mullvad's `wgephemeralpeer` does the same at consumer
scale — and it begs the inverse question for this project: **can Vallum's
uncontested strengths be inserted into foreign deployments before Vallum's
data plane earns adoption of its own?**

The uncontested strength is enrolment. Every system in the landscape —
WireGuard past and announced-future, Nebula even after its PQ retrofit,
ZeroTier Quantum, OpenVPN, stock IPsec — enrols peers through ceremonies
that are either manual key copying, CA signing rituals, or centralized
coordination servers. Reach is the only decentralized zero-trust enrolment
design in the space: CPace-authenticated 3-word phrases, a blind rendezvous
mailbox, capability-scoped admission, confirmation-spark verification, and a
validated direct path at the end. The positioning analysis identifies this
as potentially the highest-leverage asymmetric move available — and equally
as a dilution trap for a pre-audit, single-maintainer project. Both things
are true, which is why this is a decision record rather than a roadmap item.

### The decision space

Two distinct plays are often conflated under "inverse-Rosenpass." They are
different in kind:

**Variant A — the enrolment oracle.** Reach runs as the pairing and
rendezvous layer, then delivers enrolment artifacts consumable by a *foreign
data plane*: the authenticated channel established by the pairing exchange
transports whatever key material and configuration the target system needs
(WireGuard peer keys and endpoint, an OpenVPN profile, IPsec credentials).
Vallum's own enrolment becomes the first consumer of a payload type that is
not inherently Vallum-specific. Nothing about the tunnel protocol ships in
this variant — the consumer never runs a Vallum data plane.

**Variant B — the PSK feeder.** Vallum's hybrid PQ handshake runs as a key
oracle continuously refreshing the PSK slot of stock WireGuard peers —
exactly the Rosenpass pattern, differentiated only by dual-KEM diversity
(lattice + code-based rather than Rosenpass's McEliece/Kyber line) and by
having real enrolment underneath instead of manual key distribution.

### Facts that shape the choice

- `vallum-reach` already depends only on `vallum-crypto` — the trait layer —
  and not on `vallum-tunnel` or any wire-protocol machinery. The structural
  separation the oracle requires *already exists*; what it carries today
  (`public_line`, candidates, capability, tunnel CIDR, assigned IP) is
  close to data-plane-agnostic by accident of design rather than by
  contract.
- Variant B is occupied territory. Rosenpass and Mullvad both ship it, both
  are ahead, and the differentiation Vallum would bring (dual-KEM,
  enrolment) does not change what the consumer experiences: another root
  daemon feeding a slot. It is also a maintenance surface proportional to
  the quirks of foreign systems, paid forever.
- Variant A is uncontested. No system in the landscape offers decentralized,
  protocol-agnostic, zero-trust enrolment as a consumable layer.
- Neither variant has an audience yet. Building either before the protocol
  itself is credible is building for hypothetical consumers — the dilution
  failure mode the positioning analysis warns against. The audit, the wire
  freeze, and honest positioning artifacts come first; they are what make
  either variant legible to the operators who would adopt it.
- One cryptographic rule constrains any future design: key material must
  never be *reused* across protocols. The oracle transports foreign keys
  inside the authenticated channel; it does not map Vallum keys onto foreign
  data planes.

## Decision

Three parts, in force upon ratification:

1. **The design constraint is adopted now.** The Reach enrolment layer —
   the pairing exchange, the rendezvous interaction, and the artifacts it
   produces — is contractually data-plane-agnostic. Specifically: the reach
   crate must never come to depend on the tunnel or wire-protocol crates;
   enrolment payloads are carried as opaque-to-the-channel typed content
   with Vallum's own enrolment as the first consumer rather than the
   defining case; and pairing-produced key material is never reused across
   protocol boundaries. This constraint costs almost nothing today because
   the separation already exists — it exists precisely to prevent the
   accidental entanglement that would foreclose the oracle direction.
2. **Implementation of any oracle or feeder product surface is deferred**
   until all of the following trigger conditions hold: (a) the Phase-1
   external audit has completed without the enrolment layer requiring
   redesign; (b) the wire format has survived one full release cycle
   without a breaking change; (c) there is concrete demonstrated demand —
   an operator, community member, or downstream consumer asking to enrol a
   foreign data plane — rather than hypothetical demand.
3. **Variant B (the PSK feeder) is declined.** Occupied territory, no
   consumer-visible differentiation, permanent maintenance surface. If the
   trigger conditions above ever fire, they fire for Variant A only.

## Consequences

- The constraint is testable: a crate-graph check (vallum-reach must not
  depend on tunnel/wire crates) can and should be enforced in CI rather
  than by memory. This is cheap and should be done whenever convenient; it
  is not urgent because no such dependency pressure exists today.
- Nothing is built. No oracle translation layer, no foreign-config writer,
  no feeder daemon exists or is scheduled. Any PR adding one before the
  triggers fire should be rejected citing this ADR.
- The enrolment documentation may describe the layering accurately — Reach
  as an enrolment protocol with Vallum as its first consumer — since that
  is already true and costless to say honestly.
- If the audit forces enrolment-layer redesign, this ADR survives intact:
  the constraint is about dependency direction and payload opacity, not
  about any current message format.
- Reversal is cheap in both directions: the constraint can be dropped if
  the oracle direction dies, and the deferral can be lifted early by
  operator decision without amending the constraint itself.

## Alternatives considered and rejected

**Implement Variant A now.** Rejected: pre-credibility building for
hypothetical consumers is the dilution failure mode. The constraint
preserves the option at near-zero cost; the implementation would cost real
surface at the worst possible time.

**Implement Variant B ever.** Rejected above: occupied, undifferentiated in
consumer experience, permanently expensive.

**No constraint — decide everything later.** Rejected: the accidental-
entanglement risk is real precisely because it is accidental. Dependency
direction erodes silently; every month of downstream product pressure is a
month in which "just import the tunnel type here" is the path of least
resistance. Recording the constraint while the separation is still natural
is the whole point.
