# ADR-0064: Reach path validation, nomination, and migration state machine

**Date**: 2026-12-08
**Status**: agent default — pending operator ratification
**Deciders**: agent; operator instruction in-session to improve the protocol within the direct-connectivity boundary
**Builds on**: [ADR-0063](0063-reach-direct-path-manager.md)
**Design memo**: [Reach path-validation design memo](../design/reach-path-validation.md)

---

## Context

ADR-0063 established that Reach owns direct-path management and that Vallum does not implement a relay network. The first implementation slice added typed candidates, deterministic pair ordering, and authenticated `VRP2` probe codecs, but the primary-source review exposed missing semantics that must be decided before those primitives harden:

- ICE models candidates as transport addresses with a **base**, type, priority, and related metadata. A server-reflexive candidate is not generally the local socket/base from which probes are sent.
- ICE initial connectivity checks are exact-tuple validations, while QUIC migration validation intentionally treats response-arrival location differently.
- QUIC separates unpredictable path validation from ordinary authenticated traffic and uses anti-amplification limits for unvalidated addresses.
- RFC 7675 separates NAT keepalive from authenticated consent freshness.
- `vallum-tunnel` currently learns endpoints from authenticated traffic alone, which is insufficient for migration security under ADR-0063.

The design must therefore distinguish initial candidate-pair validation, nomination, consent freshness, and post-selection migration/rebinding instead of treating all UDP reachability as one operation.

## Decision

### 1. Candidate identity is split into public wire identity and private local inventory

The candidate exchanged on the wire is an **advertised candidate**:

```text
address + provenance + local preference
```

The wire does not include the candidate's base. The local path manager separately maintains a **local candidate inventory** binding each advertised local candidate to the local base/socket/interface from which probes and Vallum traffic are actually sent.

For a host candidate, the base is normally the candidate itself. For server-observed, configured, and port-mapped candidates, the base is the local socket/interface correspondence supplied by host integration. If host integration cannot establish that correspondence, the candidate cannot be used as a local probe source. It may still be used as a remote target if supplied by the peer.

The base is intentionally not wire-visible: the peer does not need it, and publishing private interface structure is unnecessary.

### 2. Candidate priority is explicit and ICE-shaped

Provenance-only ordering is insufficient for multihomed hosts. Reach candidates carry a 16-bit local preference chosen by the sending host. Candidate priority is a 31-bit positive integer computed as:

```text
candidate_priority = (type_preference << 24) | (local_preference << 8)
```

Initial type preferences are:

| provenance | type preference |
|---|---:|
| host | 126 |
| configured | 120 |
| port-mapped | 110 |
| server-observed | 100 |

There is only one Reach path component, so no ICE component-id term is used. A host with multiple candidates should assign unique local preferences reflecting interface, address-family, cost, privacy, or operator policy. The peer treats these values as ordering input only, never as evidence of reachability.

Reach uses the ICE pair-priority shape:

```text
pair_priority = 2^32 * min(G,D) + 2 * max(G,D) + (G > D ? 1 : 0)
```

The **offerer is the Reach controlling side**, so `G` is computed from the offerer candidate and `D` from the joiner candidate. This removes role-conflict resolution from the first implementation. Candidate-pair ordering remains deterministic and uses exact candidate identity as the final tie-break.

### 3. Initial validation is exact-tuple ICE-lite checking

Initial candidate-pair validation uses only candidates exchanged in the Reach payloads. A challenge is sent from the local candidate's base to the advertised remote candidate. The responder answers from the address/socket on which the challenge was received back to the challenge source.

For initial validation, the challenger accepts a response only when all are true:

- the `VRP2` tag authenticates under the Reach path key;
- the sender role is correct;
- the transaction identifier matches an outstanding challenge;
- the pair identifier matches the exact role-oriented candidate pair;
- the outer source/destination tuple is the inverse of the tuple on which the challenge was sent;
- the transaction is unexpired and has not already been consumed.

A successful transaction makes the pair valid. A timeout or exact-tuple mismatch fails that transaction; exhaustion of the pair's retry policy fails the pair. Failure of one pair does not fail other pairs sharing a base or foundation.

Both sides may initiate ordinary checks. Receiving an authenticated challenge on a pair that is not already valid triggers a reciprocal check, subject to pacing and checklist caps. This triggered-check behavior is needed because either peer may be behind a NAT mapping created only by its own outbound packet.

### 4. `VRP2` must add an explicit nomination request before the state machine is frozen

`VRP2` challenge/response is sufficient for validation but not selection. Before implementation, the wire primitive gains a nomination request kind or an equivalent authenticated nomination flag.

The offerer is the controlling side and eventually nominates exactly one valid pair. The initial default nomination policy is conservative: a lower-priority valid pair is not nominated while a higher-priority pair may still succeed, although host policy may explicitly trade path quality for lower latency. Nomination is a challenge-like transaction on a pair the controlling side believes is valid. If the controlled side has not yet validated that pair, the nomination triggers validation rather than being discarded:

- the joiner answers the nomination and performs a triggered validation transaction on that pair if one is not already outstanding, regardless of whether the pair was previously valid on the controlled side;
- the joiner marks the pair nominated only when that triggered transaction succeeds, so it has positive evidence rather than assuming its nomination response arrived;
- the offerer marks the pair nominated when the authenticated response to its nomination transaction succeeds;
- loss is repaired by retransmitting the same nomination transaction until it expires, after which the controlling side may retry nomination of the same pair with a fresh transaction subject to the validation-session budget;
- failure of the nomination or triggered transaction removes that pair from nomination consideration for the session;
- there is no aggressive nomination and no re-nomination of a different pair within one Reach path-validation session once a pair has become nominated.

The initial implementation uses only the nominated pair for ordinary Vallum payload traffic. Valid but unnominated pairs may carry probes only. This is deliberately stricter than ICE, which permits data on any valid pair, because Vallum does not need pre-nomination media latency and benefits from a smaller state machine.

### 5. Peer-reflexive initial discovery is deferred

Full ICE peer-reflexive candidate support requires dynamic candidate construction, foundation bookkeeping, updated candidate signaling, and additional pair-state behavior. It is not part of the first implementation.

Consequently, initial pairing uses only exchanged candidates. If no exchanged candidate pair validates, Reach reports explicit direct-path failure. This does not prevent later addition of peer-reflexive candidates, and it does not prevent post-selection NAT rebinding from being handled as migration validation.

### 6. Probe identity is epoch- and context-specific

Initial candidate probes use the Reach `path_key` and a pair identifier computed from the two advertised candidates. That identifier must commit to candidate identity, not mutable ordering metadata such as local preference.

Post-selection freshness and migration probes cannot always use an advertised-candidate pair identifier because a NAT-rebound or migrated tuple may not correspond to any exchanged candidate. They use the same `VRP2` datagram shape only if their identifier is instead a domain-separated exact-path identifier computed from the validation epoch and endpoint tuples in the challenger's local/remote perspective. Exact-path identifiers are direction-specific: peers cannot generally share one after NAT rebinding because they may observe different public mappings. Exact-path responses therefore echo the identifier opaquely rather than recomputing it. Initial candidate pair identifiers and migration/freshness exact-path identifiers must never be interchangeable. If the session key schedule does not yet expose a suitable validation key or epoch binding, that is required implementation work rather than a reason to reuse the wrong identifier.

### 7. Endpoint migration and NAT rebinding require validation, but authenticated traffic no longer commits endpoints

Once a path is selected, an authenticated Vallum packet from a different outer source tuple is evidence only that the peer's keys were used on a packet seen at that tuple. It is not proof that the tuple is safe, consented-to, or controlled by the peer.

The path manager therefore treats a new authenticated source tuple as a validation trigger:

1. retain the last validated active tuple;
2. rate-limit validation triggers and probe generation toward unvalidated tuples;
3. send an unpredictable challenge toward the observed tuple;
4. do not send ordinary payload traffic to that tuple while it is unvalidated;
5. if a correct response validates the challenge, select or provisionally select the new tuple according to path policy;
6. if validation fails, revert to or retain the last validated tuple.

For migration validation, a correct response validates the tuple that was challenged even if the response itself arrives through another currently valid path. This follows QUIC's migration model and differs deliberately from initial exact-tuple candidate checking. The response still must echo the outstanding unpredictable transaction and authenticate under the correct path context.

A port-only change may retain RTT/loss/path-quality state after successful validation because it is commonly NAT rebinding. An IP-address or interface change resets path-quality state. Statically configured or pinned peers may reject migration entirely under local policy.

The selected path starts at validation epoch zero. A migration candidate uses `active_epoch + 1`; failed candidates do not commit that epoch, while success advances the active epoch and rotates freshness into the new exact-path context. Because a NAT-rebound receiver may not know its new public mapping, it cannot necessarily recompute the challenger's exact-path identifier. It therefore echo-answers authenticated migration-domain challenges under strict rate limits. This echo does not authorize migration: only the challenger's unpredictable-transaction validation can commit the tuple. Migration commitment and freshness rotation are therefore asymmetric: the validating side rotates to the newly observed remote tuple, while the responding side keeps its own direction-specific view. Because exact-path identifiers are direction-specific, the rate-limited echo responder is the universal inbound exact-path challenge handler; the freshness machine primarily validates responses to its own outbound challenges. Implementations must not require both peers to derive the same exact-path identifier.

### 8. Anti-amplification is context-specific and remains a hard ceiling

QUIC's three-times-received rule cannot apply literally to the first exchanged-candidate probe: before that probe, zero bytes have been received from the candidate tuple, so the allowance would be zero and validation could never start. Vallum therefore separates initial candidate probing from post-selection migration instead of pretending one budget rule fits both.

For **initial exchanged-candidate validation**, the authenticated Reach exchange justifies only a small validation-session seed budget, not unlimited probing:

- locally initiated challenge probes toward an unvalidated tuple draw from both a per-remote-tuple seed byte budget and a whole-session seed byte budget;
- the initial per-tuple budget is 552 bytes: eight fixed-size 69-byte probes, enough for two complete default four-transmission transactions on that tuple;
- the initial whole-session budget is 16,384 bytes across all unvalidated tuples;
- nomination probes are not charged against this seed because nomination is permitted only after the pair has validated;
- once a tuple validates, the initial seed budget no longer constrains traffic to it;
- ordinary encrypted payload traffic is never authorized by the seed budget.

For **inbound initial probes**, even same-size responses can be reflected toward victim tuples if an authenticated peer spoofs or advertises victim addresses. Responses are therefore rate-limited as well as authenticated:

- at most eight challenge/nomination requests are answered per candidate pair during one validation session;
- at most 128 challenge/nomination requests are answered per validation session;
- answered requests on one pair are separated by at least 20 ms;
- retransmission tolerance is therefore bounded and never becomes an unlimited response oracle;
- invalid or unauthenticated datagrams create no response state.

For **post-selection migration and NAT rebinding**, the stricter QUIC-shaped rule applies: before the new remote tuple is validated, bytes sent to it must never exceed three times the bytes received from it. Only validation probes and required responses may be sent to unvalidated migration tuples; ordinary encrypted payload traffic waits for validation.

Probe triggers are rate-limited per peer, per tuple, and globally. Memory for outstanding probes, unvalidated tuples, and observed migration candidates is bounded and expires.

### 9. Consent freshness is authenticated request/response state, not NAT keepalive

Successful selection establishes consent on the nominated pair. Consent expires 30 seconds after the latest valid authenticated freshness response on that exact tuple.

While ordinary application data is active on the selected pair:

- freshness challenges use fresh unpredictable single-use transactions;
- challenges are sent every 4–6 seconds, randomized around a 5-second baseline;
- an individual freshness challenge is not retransmitted;
- a valid response renews consent for 30 seconds;
- ordinary authenticated Vallum payload traffic does not renew consent;
- after consent expires, ordinary traffic toward that tuple stops until fresh validation succeeds.

NAT keepalive remains separate. A one-way keepalive can preserve middlebox state but does not prove peer liveness or willingness to receive. If consent probes are active, they may incidentally keep NAT state warm, but the semantic distinction must remain visible in API and documentation.

### 10. The sans-IO core consumes tuple metadata; host integration owns sockets

The core path manager does not create or own UDP sockets. Host integration must provide every inbound datagram with:

```text
local destination/interface identity + remote source tuple + bytes + time
```

and must send outbound probes using the same UDP socket/port namespace that will carry Vallum traffic.

One socket may cover multiple local addresses on some platforms, but portable socket APIs do not always expose packet destination addresses. Linux packet-info mechanisms (`IP_PKTINFO` / `IPV6_PKTINFO`), multiple address-specific sockets, or platform-specific equivalents are host-integration choices. They must not leak into the sans-IO protocol core.

## Alternatives considered

### Treat server-observed candidates as ordinary socket addresses

- **Pros:** smaller types; no local inventory split.
- **Cons:** cannot express the ICE base relationship; probes cannot reliably be sent “from” the observed external address; exact pair state becomes ambiguous.
- **Why not:** incorrect for the common NAT case and would bake the wrong abstraction into the wire/API.

### Enforce exact response tuples for migration as well as initial checks

- **Pros:** one simple rule.
- **Cons:** contradicts QUIC migration behavior and can interact badly with forwarded/rebinding attacks; initial validation and migration answer different questions.
- **Why not:** use ICE exactness for initial candidate validation and QUIC response semantics for migration validation.

### Accept authenticated Vallum traffic as endpoint validation

- **Pros:** fewer probes; fast passive roaming.
- **Cons:** outer source addresses remain unauthenticated; replayed or forwarded authenticated packets can poison endpoint state or redirect traffic.
- **Why not:** violates the central ADR-0063 security requirement.

### Implement full ICE peer-reflexive behavior immediately

- **Pros:** handles more NAT asymmetry during initial pairing; closer to full ICE.
- **Cons:** substantially larger state machine and candidate-signaling surface; not necessary to validate the first direct-path architecture.
- **Why not:** defer explicitly rather than implement partially and accidentally.

### Permit ordinary data on any valid pair before nomination

- **Pros:** lower setup latency in rare cases; closer to ICE.
- **Cons:** multiple active sending paths complicate ordering, anti-amplification accounting, migration, and application-visible path identity.
- **Why not:** Vallum can afford stricter nomination-before-payload behavior because Reach is establishing a general secure connectivity path, not racing continuous media.

## Consequences

### Positive

- Server-observed and port-mapped candidates gain a coherent base/local-socket model.
- Multihomed candidate ordering can express real host policy instead of relying only on provenance labels.
- Initial validation, nomination, freshness, and migration become separate testable state machines rather than implicit punching behavior.
- Endpoint migration gains QUIC-like protection while initial candidate validation retains ICE-like exactness.
- `vallum-tunnel` can evolve away from passive endpoint poisoning without violating its sans-IO architecture.
- Direct-path failure remains explicit and composable with application-level forwarding or external indirection rather than hidden inside Vallum.

### Negative

- The candidate wire format must change again while `VRC3` remains unreleased: candidates need explicit local preferences.
- `VRP2` must change before state-machine implementation: nomination is missing.
- Initial direct connectivity will fail in some cases that full ICE peer-reflexive behavior might solve.
- Stricter no-payload-before-validation can add approximately one round trip to migration compared with optimistic data transmission.
- Hosts need packet destination/interface metadata or multiple sockets; this is unavoidable platform complexity.

### Risks

- Excessive probing can still be abusive if implementation caps are careless. Mitigation: bounded checklists, per-pair transactions, global pacing, unvalidated-tuple byte budgets, and trigger rate limits.
- A host may accidentally probe from a different socket than the eventual Vallum socket, validating the wrong path. Mitigation: explicit local-base inventory and integration tests on the real socket.
- Consent probes every 4–6 seconds may be unnecessary for quiet applications. Mitigation: freshness is required only while application data is active; NAT keepalive policy remains separate.
- The offerer-controlling rule may be suboptimal when the joiner is the more stable/public endpoint. Mitigation: roles are already fixed by the exchange; candidate preference controls ordering, while either side can initiate checks. A future restart/new session can reselect paths.

## Evidence anchors

- RFC 8445 sections 5.1.1, 5.1.2, 6.1.2, 7.2.5, 7.3.1, 8.1, and 11.
- RFC 9000 sections 8, 8.2, 9.1–9.4.
- RFC 7675 sections 5–5.2.
- Current `vallum-tunnel` endpoint-learning behavior documented in `crates/vallum-tunnel/src/device/mod.rs` and implemented in handshake/data receive paths.

## Validation expectations

Implementation of this ADR is not complete until the protocol has deterministic tests for:

- advertised-candidate/local-base inventory separation;
- candidate-priority and pair-priority ordering, including multihomed ties;
- exact-tuple initial challenge/response success and failure;
- redundant base/remote pair pruning, retransmission backoff, probe pacing, transaction expiry, outstanding-check caps, and bounded nomination retry;
- wrong transaction, wrong pair, wrong role, replay, tamper, and expired transaction handling;
- triggered reciprocal checks, including deferred triggered checks when outstanding-transaction capacity is exhausted;
- canonical checklist/wire identifier integration, authenticated datagram encode/decode, and exact send tuples in the sans-IO probe driver;
- nomination success, retransmission, double-nomination rejection, and nomination-before-payload enforcement;
- migration validation success/failure, old-path retention, port-only rebinding state retention, IP-change state reset, and pinned-peer rejection;
- initial probe seed-byte accounting, inbound probe response rate limiting, and migration anti-amplification byte accounting;
- consent refresh, random interval bounds, expiry, and non-renewal by ordinary payload traffic;
- explicit direct-path failure when no exchanged pair validates;
- fuzz coverage for updated candidate and `VRP2` wire decoding.
