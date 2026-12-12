# Reach path-validation design memo

**Date**: 2026-12-08
**Status**: design input to ADR-0064
**Scope**: direct Vallum UDP paths only; no relay semantics

## Primary-source findings

### ICE / RFC 8445

- A candidate is more than a socket address. Conceptually it has a transport address, type, priority, foundation, component, related address, and **base**. The base of a host candidate is itself; the base of a server-reflexive candidate is the host candidate from which the server-reflexive mapping was discovered.
- Connectivity checks are not sent “from” a server-reflexive or peer-reflexive address. They are sent from that candidate's **base**. Pair pruning likewise compares local bases plus identical remote candidates. Vallum therefore cannot correctly implement server-observed candidates with only one socket address in local path state.
- Initial connectivity checks are exact-tuple checks. ICE requires the response source tuple to equal the request destination tuple and the response destination tuple to equal the request source tuple; otherwise the pair fails.
- A successful response creates a **valid pair** whose local side is the mapped address observed in the response and whose remote side is the destination to which the request was sent. That valid pair may differ from the originally configured pair. Full peer-reflexive support is real functionality, not an optional cosmetic detail, but it can be deferred if explicitly scoped out.
- Pair formation is same-family. Pair priority is symmetric across the two agents and is computed from explicit candidate priorities. Type-only ordering is insufficient for multihomed hosts.
- RFC 8445 nomination is deliberately conservative: the controlling agent eventually nominates exactly one pair; re-nomination requires an ICE restart. Data may use valid pairs before nomination in ICE, but Vallum need not copy that looseness.
- ICE keepalives are NAT-binding maintenance, not consent freshness. RFC 8445 recommends a default 15-second keepalive when no packet has been sent on the selected pair.

### QUIC / RFC 9000

- Address validation exists primarily to prevent amplification. Before an address is validated, an endpoint must not send more than three times the bytes received from that address.
- Path validation uses unpredictable challenge data. A response must echo that data and is sent on the network path where the challenge was received.
- QUIC distinguishes the challenged path from the path on which the response arrives: a valid response validates the path on which the challenge was sent even if the response arrives elsewhere. QUIC warns not to enforce response-arrival location for migration validation because that can interact badly with migration attacks.
- Acknowledgement or other authenticated protocol traffic is not enough: only an echo of the unpredictable challenge validates the path.
- A NAT rebinding is an observed peer-address change, not proof of intentional migration. Any changed peer address must be validated unless recently validated.
- If validation of a new address fails, the endpoint must revert to the last validated peer address when one exists. Port-only changes may retain congestion/RTT state after validation; IP changes must reset path-quality state.
- Path validation failure is path failure, not automatically connection failure. Failure is terminal only when no usable validated path remains.

### Consent freshness / RFC 7675

- Consent is initially established by a successful connectivity check and expires after 30 seconds unless renewed by an authenticated request/response exchange on the same 5-tuple.
- Refresh requests normally occur every 4–6 seconds using randomization around a 5-second baseline. Each request uses a new transaction identifier and is transmitted once; loss is expected and is why the expiry horizon is much longer than the refresh interval.
- NAT keepalive and consent are separate mechanisms. Consent refresh often incidentally keeps NAT state alive, but a one-way keepalive does not prove willingness or ability to receive.
- After consent is lost, stale state must never auto-resume as live. Ordinary traffic pauses, and the path may be revalidated on the *same* tuple only through a fresh unpredictable challenge/response exchange (ADR-0068 `begin_revalidation`); a valid response restores consent, while replayed pre-expiry transactions do not. This is fresh validation on the same tuple, not a resume of stale state.

### Current Vallum tunnel behavior

`vallum-tunnel` currently commits a peer endpoint when authenticated handshake or data traffic arrives from a source address. That proves possession of session keys, but it does not prove that the outer source tuple is safe to use or consented to. For the ADR-0063 architecture this behavior must change: authenticated traffic may **trigger** validation of an observed tuple, but must not by itself select or commit a new active endpoint.

## Design consequences

### 1. Split advertised candidates from local candidate inventory

The wire needs only the candidate the peer is advertising:

```text
AdvertisedCandidate = address + provenance + local preference
```

The local path manager needs additional private metadata:

```text
LocalCandidate = advertised candidate + base/local socket identity + policy data
```

The base must not be sent on the wire. A peer does not need it, and publishing private interface structure is unnecessary. Host candidates normally have `base == advertised address`. Server-observed, configured, and port-mapped candidates need an explicit local base supplied by host integration. If the host cannot bind a candidate to a local socket/base, that candidate cannot be used as a local probe source; it may still be learned as a remote target.

### 2. Candidate priority must be explicit

Provenance-only ordering is too coarse for multihomed hosts. Vallum should carry a per-candidate local preference in the candidate exchange and compute deterministic candidate priorities from:

```text
candidate priority = type preference + per-candidate local preference
```

using an ICE-like pair-priority calculation. The offerer is the controlling side for Reach pairing, so the offerer candidate supplies the controlling priority input and the joiner candidate supplies the controlled input. Exact numeric type values are wire/protocol constants once implemented and must not be inferred independently by implementations.

### 3. Initial checks and migration checks are related but not identical

For initial candidate-pair validation, Vallum should follow ICE's exact-tuple rule:

- challenge: local base -> advertised remote candidate;
- response: receiving remote candidate -> challenge source;
- challenger accepts only the expected authenticated transaction, pair identifier, and outer tuple.

For migration/rebinding validation after a session exists, Vallum should follow QUIC more closely:

- an observed new tuple is only a trigger;
- challenge it with unpredictable transaction data;
- a correct authenticated response validates the challenged tuple even if the response arrives through another currently valid path;
- retain the last validated path while validation is outstanding;
- revert to the last validated path if validation fails;
- do not send ordinary payload traffic to an unvalidated tuple.

This is stricter than QUIC about payload traffic and simpler for Vallum: probes may go to unvalidated tuples, but ordinary encrypted payloads wait for validation.

### 4. `VRP2` nomination semantics

The `VRP2` codec therefore includes an explicit nomination request kind rather than overloading an ordinary challenge. A nomination is a challenge-like transaction on a pair the controlling side believes is valid. If the controlled side has not yet validated it, the nomination triggers validation rather than being discarded. The joiner answers it and also performs a triggered validation transaction on the same pair; it marks the pair nominated only when that triggered transaction succeeds, rather than assuming its nomination response arrived. The offerer marks the pair nominated when the response to its nomination succeeds. The default policy waits until higher-priority pairs have succeeded or failed before nominating a lower-priority valid pair; hosts may explicitly choose a lower-latency policy. Loss is handled first by retransmission of the same nomination transaction and then by a bounded retry with a fresh transaction. There is no aggressive re-nomination within one path-validation session.

### Probe identity after selection

Initial probes can be bound to an advertised candidate pair. Migration and freshness probes cannot always use that identifier because a rebound tuple may not correspond to any exchanged candidate. They need a domain-separated exact-path identifier bound to the validation epoch and endpoint tuples in the challenger's local/remote perspective. These identifiers are direction-specific because NAT rebinding can make a shared exact public tuple impossible for both peers to know. This is a required wire/key-schedule detail before migration implementation; initial candidate pair IDs must not be stretched to mean post-selection path IDs.

### 5. Peer-reflexive candidates are deferred, not denied

Full ICE peer-reflexive behavior requires dynamic local/remote candidate construction, foundation handling, updated candidate exchange, and additional pair-state complexity. That is larger than the first state-machine slice. The initial implementation should use only exchanged candidates and fail direct pairing honestly if no exchanged pair validates. NAT rebinding after session establishment is handled by the migration rules, not by pretending initial pairing supports peer-reflexive discovery.

### 6. Consent freshness uses the same authentication channel but different timers

On the selected pair:

- successful validation establishes consent;
- consent expires 30 seconds after the latest valid authenticated freshness response;
- while application data is active, freshness challenges are sent every 4–6 seconds with fresh single-use transactions and no retransmission of an individual challenge;
- ordinary authenticated Vallum packets do not refresh consent because they do not prove willingness to receive on the reverse tuple;
- loss of consent invalidates or downgrades the pair and pauses ordinary traffic; a fresh same-tuple revalidation exchange (ADR-0068) restores it, otherwise fresh path validation is required before ordinary traffic resumes.

NAT keepalive remains a separate host/transport concern. It may be an empty authenticated Vallum datagram or implementation-specific packet, but it must not be treated as consent.

### 7. Host socket integration must expose receive tuple metadata

The sans-IO core must not own sockets. Host integration must supply, for every inbound datagram:

```text
local destination address/interface identity + remote source address + bytes + time
```

A single UDP socket can often cover multiple local addresses, but portable Rust socket APIs do not always expose the packet destination address. Linux uses `IP_PKTINFO` / `IPV6_PKTINFO`; other platforms have different mechanisms. Therefore the core should be written against tuple metadata, while host integration decides whether to use one socket with packet-info ancillary data or several address-specific sockets. Probes must use the same UDP socket/port namespace that will carry Vallum traffic; otherwise validation does not validate the real path.

## Migration epoch and echo-response refinement

The selected path starts at validation epoch zero. A migration candidate uses `active_epoch + 1`; failed candidates do not commit that epoch, while success advances the active epoch and requires freshness state to rotate to the new exact-path context. Endpoint tuples remain part of the identifier, so retrying a different tuple under the same candidate epoch does not collide.

A NAT-rebound receiver generally does not know its new public remote mapping and therefore cannot recompute the challenger's migration exact-path identifier from the packet it receives. As in QUIC's echo-style path response model, the receiver answers an authenticated migration-domain challenge without needing to understand that identifier, but only under strict per-tuple/session rate limits. The response does not authorize migration by itself: the challenger still requires an unpredictable outstanding transaction and exact path context before committing the tuple. The rate-limited echo responder is therefore the universal inbound exact-path challenge handler. Freshness state primarily validates responses to its own outbound challenges; implementations must not require a matching inbound freshness identifier for interoperability.

The tunnel composition contract is now specified separately in [tunnel/Reach endpoint-validation composition](tunnel-reach-composition.md).

## Candidate egress scope policy (ADR-0070)

Shape validation is wire semantics and invariant: loopback, multicast, broadcast, unspecified, and v4-mapped candidates are always malformed. Scope is deployment policy instead. `CandidateEgressPolicy` in `vallum-reach` is the knob the ADR deferred: `Allow` (the default) probes any shape-valid candidate, which is correct for the LAN/mesh primary use case; `GlobalOnly` drops private, CGNAT, link-local, unique-local, documentation, benchmarking, discard, and reserved scopes from the peer's advertised set before checklist construction. The policy is a filter at the ingestion boundary, never wire behavior: it applies only to the peer's advertised candidates (never to self-configured local candidates, never to migration tuples learned from authenticated traffic), preserves order and provenance, and treats a fully filtered set as an honest empty checklist rather than an error. The non-global classification follows the IANA special-purpose registries conservatively — where forwardability is ambiguous the filter excludes, since a missed candidate costs less than a probe steered at internal space. The reference host exposes the posture as `vallum-demo --strict-egress`.

Per ADR-0068 the echo responder's lifetime count caps (eight per tuple, 32 per session) bound *unvalidated* tuples only. A challenge arriving on the active exact tuple is continuous RFC 7675 consent renewal and is exempt from those count caps, so a healthy path does not expire after a handful of refreshes; the 20-ms spacing and the three-times-received byte budget still bind every echo. A successful migration commit resets the validation-attempt and echo-session budgets, making them burst bounds between successes rather than lifetime caps on a long-lived roaming session.

Revalidation has no in-machine timeout, deliberately: freshness state is per exact-path context, so revalidation ends exactly when a valid response restores consent, when migration or re-validation rotates the context, or when the host tears the session down. The patience budget before escalating to full path validation or teardown is deployment policy, not protocol machinery — the machine's only cost while waiting is one challenge per refresh interval on the paused tuple.

## Implementation constants now chosen

The first sans-IO checklist uses explicit local-policy defaults: 4-second transaction lifetime, 500-ms initial retransmission timeout, 1.5-second maximum retransmission timeout, four total transmissions counting the initial send, at most eight outstanding local transactions, 20-ms spacing for timer-driven retransmissions, at most two fresh nomination attempts per pair, and at most 100 ordered candidate pairs. These values are not wire consensus constants, but they are documented and deterministically tested. QUIC's anti-amplification ceiling remains a hard security ceiling, not a performance target. For initial exchanged candidates Vallum uses explicit seed budgets instead: 552 bytes per unvalidated remote tuple and 16,384 bytes per validation session, with inbound challenge/nomination responses capped at eight per pair and 128 per session with 20-ms spacing. Post-selection migration uses the stricter three-times-received rule. The first wire-facing driver now encodes/decodes real `VRP2` datagrams, generates transactions from caller-supplied randomness, and enforces those initial probe budgets. A sans-IO consent-freshness machine now implements direction-specific exact-path identifiers, fresh single-use challenges, randomized 4–6 second scheduling, bounded outstanding-transaction eviction, 30 second expiry, and non-renewal by inbound challenges. A wire-facing consent driver now encodes and decodes those exact-path probes without owning sockets or randomness. A sans-IO migration validator now implements trigger-only endpoint learning, migration epochs, bounded retransmission, three-times-received accounting, old-path retention, echo-answer rate limits, and port-only rebinding classification; a wire-facing migration driver now encodes and decodes exact-path probes. `SelectedPathDriver` composes consent and migration behind one post-selection demultiplexing/rotation boundary.
