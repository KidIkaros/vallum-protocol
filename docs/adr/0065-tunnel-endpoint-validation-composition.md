# ADR-0065: Tunnel endpoint validation composition boundary

**Date**: 2026-12-08
**Status**: agent default — pending operator ratification
**Deciders**: agent; operator instruction in-session to improve the protocol within the direct-connectivity boundary
**Builds on**: [ADR-0064](0064-reach-path-validation-state-machine.md)

---

## Context

`vallum-tunnel` currently commits a peer endpoint when an authenticated data packet opens successfully:

```text
self.peers[index].endpoint = Some(source)
```

That rule is simple and preserves roaming, but ADR-0064 established that it is not sufficient migration security. Encryption proves which peer sent a packet; it does not prove that the outer source tuple is willing to receive ordinary traffic, is controlled by that peer, or is safe to migrate toward. An authenticated peer can also be malicious or compromised, so peer authentication is not victim-consent evidence for a third-party tuple.

Reach now has sans-IO migration validation implementing the needed challenge/response semantics. The remaining architectural question is where the two state machines meet. Making `vallum-tunnel` depend directly on `vallum-reach` would couple the transport to pairing/path-management types even when peers are statically configured, and would hide an important composition boundary inside the tunnel crate.

## Decision

### 1. The tunnel emits validation triggers; it does not own Reach validation

`vallum-tunnel` remains independent of `vallum-reach`. When authenticated ordinary traffic arrives from a source tuple different from the peer's committed endpoint, the tunnel treats that tuple as a migration candidate and emits an explicit endpoint-validation-required action. It does not commit the endpoint as a side effect of packet authentication.

Inbound authenticated payloads may still be decrypted and delivered according to the existing session and `allowed_ips` rules. Outbound ordinary traffic continues to use the last committed endpoint until validation succeeds.

### 2. Endpoint commitment becomes an explicit validated event

The host/runtime composes tunnel actions with Reach migration validation. After `MigrationProbeDriver` reports success, the host injects an explicit validated-endpoint event or calls an equivalent tunnel API. Only that event commits the new endpoint in the peer table.

This preserves sans-IO boundaries:

```text
authenticated tunnel packet on new tuple
    -> tunnel emits validation-required action
    -> host feeds exact tuple/bytes into Reach migration validation
    -> Reach emits validated exact path
    -> host injects validated endpoint into tunnel
```

A host that ignores validation-required actions fails closed: roaming does not occur, but endpoint redirection does not occur either.

### 3. Initial handshake establishment is distinct from passive data-plane roaming

A completed tunnel handshake involves fresh unpredictable handshake messages and round-trip proof of possession of handshake key material. Initial endpoint establishment through that handshake remains distinct from passive endpoint learning through ordinary data packets. This decision does not automatically classify every future rekey as migration validation; if rekey handshakes are later used as path-validation evidence, that requires explicit analysis of tuple, cookie, and anti-amplification semantics.

Pinned endpoints remain unchanged: a pinned peer may not roam merely because validation was requested, and validation policy must not silently override operator pinning.

> **Resolved by [ADR-0069](0069-handshake-round-trip-endpoint-evidence.md) (2026-12-11):** the
> tuple/cookie/anti-amplification analysis was carried out. A rekey commits an endpoint only on
> the tuple the round trip actually proved — the responder requires the confirmation to arrive
> from the challenged source, the initiator requires the answer from the endpoint it dialled;
> any other tuple is a validation trigger, not a commit.

### 4. No tunnel-to-Reach dependency is introduced

The tunnel exposes tuple, peer, and validation outcome events. The composition layer owns:

- Reach path keys and exchange roles;
- validation epochs;
- exact local destination metadata;
- migration driver instances;
- anti-amplification byte accounting;
- mapping Reach success back to the correct tunnel peer.

This keeps statically configured tunnel users free of Reach pairing machinery while making the secure composition explicit and testable.

## Consequences

Positive:

- authenticated payload traffic can no longer directly redirect a peer endpoint;
- failure behavior is closed rather than silently insecure;
- Reach migration validation remains reusable outside the tunnel crate;
- the host integration seam exposes exactly where exact receive metadata and byte accounting are required.

Negative / costs:

- roaming no longer works transparently inside `vallum-tunnel` alone;
- hosts must implement the composition loop before mobility is restored end-to-end;
- existing tests and downstream integrations that implicitly rely on passive roaming must be updated;
- initial endpoint establishment, rekey interactions, and pinned-peer policy need explicit regression coverage.

Follow-up implementation must update tunnel documentation, actions/events, integration tests, and the downstream product composition together. Until then this ADR remains pending operator ratification.
