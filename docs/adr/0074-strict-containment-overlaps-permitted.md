# ADR-0074: Strict-containment overlaps permitted in cryptokey routing

**Date**: 2026-12-14
**Status**: operator ratified
**Deciders**: operator (in session, on presentation of the conflict between
the invariant and the mesh mechanism); agent (analysis and drafting)
**Amends**: the overlap-refusal invariant documented in the reference
product's ADR-0014 (`docs/adr/0014` there) and encoded here since the first
peer table
**Builds on**: the longest-prefix routing engine in `device/routing.rs`,
which has resolved narrow-before-broad since it was written

## Context

Cryptokey routing in this protocol has refused *any* overlap between two
peers' `allowed_ips` since the first implementation. The justification was
sound as far as it went: two peers claiming the same address is either a
mistake or a shadowing attempt, and resolving the tie by configuration order
would make routing depend on file order.

The reference product's enrolled-peer mesh (its ADR-0069) then ran into the
invariant head-on. The mesh's entire mechanism is exception routing: a mesh
peer entry carries another client's overlay `/32` while the full-tunnel
server peer carries `0.0.0.0/0`. Every mesh entry is strictly contained in
the tunnel peer's default route — which means the invariant, as written,
makes meshing impossible on any full-tunnel client. Not difficult:
impossible, at configuration-validation time, before any packet moves.

Two facts repositioned the question.

**The routing engine already resolves containment deterministically.**
`Device::route` is longest-prefix match and always has been — its own
documentation names the narrow-beats-broad rule as the *anti-shadowing*
mechanism. For containment overlaps there is no tie to break and no
configuration order to depend on: the `/32` wins its host, the `/0` keeps
everything else, and the outcome is the same in every implementation of the
rule.

**CIDR algebra collapses the overlap taxonomy.** CIDR blocks are aligned
binary intervals; two of them are disjoint, identical, or one strictly
inside the other. Partial crossings cannot exist. So the overlap question
has exactly one meaningful distinction — same length or different length —
and same length *means identical*. The shadowing shape the refusal exists
against (two peers claiming the same block) is precisely the equal-length
case, and only that case.

## Decision

**Overlap validation distinguishes containment from identity.** The device
refuses a peer-table change only when an overlapping pair of prefixes has
*equal* length — the identical-block shape, the true tie. Strict
containment — different lengths, one inside the other — is permitted, in
construction (`Device::new`) and in the live-update paths
(`set_allowed_ips`, `add_allowed_ips`) alike. The new predicate is
`AllowedIps::conflicts`; `AllowedIps::overlaps` remains as raw intersection
detection for callers that want the query rather than the verdict.

## What this does not change

**Inbound source validation is untouched.** A packet is accepted from a
peer when its source falls inside that peer's own prefixes. Containment
does not widen or narrow what any single peer accepts; a `0.0.0.0/0` peer
accepted every source before and accepts every source now.

**Identical claims remain refused in both directions.** The shadowing shape
— two peers indistinguishably claiming one block — is as much a
configuration error as it ever was, and the error type is unchanged:
`ConfigError::OverlappingAllowedIps`, now meaning *identical* overlap.

**The wire format and the handshake are untouched.** This is a
configuration-validation semantic, invisible to the protocol on the wire.
Peers running older and newer validation interoperate without knowing the
difference, because the difference is only in what a local operator may
configure.

## The honest cost: shadowing by containment is now possible — by design

The invariant previously conflated two defences. One — determinism — is
preserved exactly: no ties, no configuration-order dependence, ever. The
other — prevention of exception routes — is deliberately dropped *at the
routing layer*, because that layer cannot tell a legitimate exception from
a malicious one, and the attempt to make it do so priced the mesh out of
existence. A peer table can now express "this host is reached through a
different peer than its subnet," and nothing in the tunnel knows whether
the operator meant it.

That defence moves to where it belongs: the control plane. Who may write
peer entries at all — the control socket's filesystem permissions, and in
the reference product the mesh scope's filter, which confines mesh-written
entries to single-host overlay shapes — is now the whole answer to
shadowing-by-containment. Operators and downstream control planes should
understand the post-amendment posture plainly: **the tunnel guarantees
deterministic resolution; it no longer guarantees the absence of exception
routes.** Configuration that wants the old strictness can have it by not
writing contained entries — the refusal was never a property traffic could
observe, only a property configuration could enforce, and a control plane
may still enforce it for itself.

## Consequences

- The mesh mechanism — client-overlay `/32` inside full-tunnel `/0` — is
  expressible, and longest-prefix match gives it the semantics the mesh
  design assumed.
- `conflicts` is the validation predicate; equal-length overlapping pairs
  refuse exactly as before, so no previously-refused configuration becomes
  accepted except strict-containment ones, and no previously-accepted
  configuration changes meaning.
- Regression coverage: containment permitted at construction and through
  both live-update paths; identical claims still refused at both; routing
  under containment resolves narrow for the host and broad for the rest.
