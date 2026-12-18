# ADR-0075: Reach LAN presence — key-continuity multicast beacons and the discovery trust boundary

**Date**: 2026-12-18 (revised same day after corpus review)
**Status**: ratified by the operator (2026-12-19) — cryptographer consultation complete (RATIFY WITH AMENDMENTS, eight amendments incorporated verbatim); directional-key refinement added at implementation contact
**Deciders**: agent draft from in-session design consultations; cryptographer consultation (qwen38, adversarial review, 2026-12-18); operator decision pending
**Builds on**: [ADR-0061](0061-suite-0x0007-decaf448-ed448.md), [ADR-0062](0062-vrc2-cpace-reach-pairing.md), [ADR-0063](0063-reach-direct-path-manager.md), [ADR-0064](0064-reach-path-validation-state-machine.md), [ADR-0069](0069-handshake-round-trip-endpoint-evidence.md)
**Design input**: in-session consultations (2026-12-18); operator corpus review — Note 30 (ECC incident), Note 26 (suite composition), the Reach pairing research report (ZRTP key-continuity precedent, magic-wormhole rendezvous analysis)

---

## Context

Vallum Reach today discovers peers exactly once, at introduction: the CPace pairing exchange (ADR-0062) may be invoked over LAN multicast, but the beacon is the encrypted `M1` of one pairing offer and dies with it. Nothing in the protocol answers the operational question *"is a machine I already trust present on this segment right now, and at what endpoint?"*

The motivating deployment is live and verified as of this ADR's date: two machines on one LAN, a loopback-only inference fleet reachable only through a `radcore` tunnel bridge, endpoints hard-coded — a DHCP lease change silently breaks a healthy pinned relationship. First real-world testing also established the empirical baseline: cross-machine cryptokey admission works (unauthorized identities receive silence), and the PQ handshake cost is operationally imperceptible on a LAN.

**Corpus constraint discovered during drafting**: an earlier draft of this ADR proposed Ed448-only beacon signatures, reasoning that presence spoofing is mere nuisance if classical cryptography falls. The operator's own incident analysis (Note 30) impeaches that reasoning: the architecture's invariant is that *no single-classical-leg surface may exist anywhere in the stack* — the incidents are precisely why. The correct reading, adopted here: **presence is not identity assertion**. Presence is continuity-of-presence — "the peer you know is here, at this hint" — and continuity is authenticated by symmetric key continuity (the ZRTP pattern, RFC 6189), not by signature. No public-key signature surface appears in the beacon stream at all; the AND-composition invariant is not violated because it is not invoked.

## Decision

### 1. Presence is a vallum-reach protocol concern; the edge owns sockets

The wire format, acceptance predicates, freshness logic, and peer-state transitions of LAN presence are defined in `vallum-reach` as a sans-IO state machine in the crate's established idiom: deterministic, clock-injected, action-returning. The edge crate (or embedding host) owns multicast membership, TTL, emission cadence, and the wall clock. Product policy — *when* to discover, what the operator is shown, what tunnels are dialed on the strength of presence — belongs to the embedding product.

The test applied: if a rule can be stated without the words "socket" or "timer," it belongs in the crate.

### 2. Discovery is never authorization — the pin is the only trust root

| tier | beacon received | effect |
|---|---|---|
| **unpinned / unverifiable** | anything | nothing — except type `0x01` offers, which may surface as an introduction opportunity requiring the full human-gated ceremony |
| **pinned peer** | valid keyed authenticator | peer is *present* — endpoint hint accepted as a *candidate* for path validation; reconnection may proceed automatically |

Pinning remains exclusively the product of the VRC3 pairing ceremony or deliberate manual pin exchange. Nothing in the presence mechanism can create, modify, or delete a pin. Two concurrent sources presenting valid authenticators for one pinned identity constitute a key-compromise alarm — surfaced, never silently resolved.

"Seamless" in this design means *seamless after consent*, and the word is not used to mean anything else.

### 3. `VRL1` — two message types, no signatures anywhere

```text
PRESENCE (type 0x00) — steady state, pinned peers only:

offset  size  field
------  ----  ---------------------------------------------------
0       4     magic "VRL1"
4       1     version (0x01)
5       1     type (0x00)
6       8     nonce — random 64-bit, unique per beacon instance
14      1     capabilities length N (0 ≤ N ≤ 4)
15      N     capabilities bitmap — coarse classes only
15+N    1     endpoint count E (1 ≤ E ≤ 4)
16+N    6×E   endpoint candidates (IPv4 address + port, packed)
;       32    keyed authenticator — full 256-bit keyed BLAKE3 over
              all preceding bytes, keyed by the pairwise presence key
; total: ~52 + N + 6E bytes (≈ 60-80 bytes in practice)
```

```text
PRESENCE+OFFER (type 0x01) — open pairing invitation:

same header, type 0x01, NO authenticator field; instead:
        2     offer length M (big-endian)
        M     encrypted pairing M1 (the existing VRC3 pairing-offer
              payload, unchanged)
```

Decisions embedded in this design:

- **Authentication is symmetric key continuity.** Presence keys are 256-bit pairwise symmetric keys, provisioned either by derivation from the VRC3 pairing transcript or — for manually pinned peers — exchanged inside the first authenticated tunnel session (see §5). A 256-bit symmetric key is the strongest authentication posture available in any cryptographic model relevant here: it does not depend on the outcome of the ECC incident, the lattice incident, or any future classical-or-quantum public-key result. This is deliberate and is the direct application of the portfolio philosophy to a context where signatures buy nothing.
- **The beacon payload carries no persistent identifier and is computationally indistinguishable from random to a keyless observer.** No public keys, no names, no version strings in the payload. The precise claim, after cryptographer review: the 6-byte header (magic, version, type) is public and constant — required for demultiplexing on the shared multicast socket — so "indistinguishable from noise" is false as literally stated and the claim is the precise one here. Correlation across time on a single LAN is possible via the IP header, which is already available to an observer for any traffic; the VRL1 payload adds no correlating material beyond it. Correlation across networks is not possible via the VRL1 payload. The magic must never collide with the first four bytes of any other protocol on the shared group — a constraint on sibling wire formats, not on VRL1.
- **Verification is trial-verification over the pin store.** The receiver has few pins (LAN scale); it attempts the authenticator against each pinned peer's presence key. A match identifies the peer; no match means drop. Key identifiers are deliberately absent — they would reintroduce correlatability.
- **Offer beacons are unsigned by design.** A forged offer M1 fails the PAKE — the attacker holds neither the passphrase nor the transcript. The human-verified three-word ceremony is the security boundary for introduction; the beacon is only its transport. This is the magic-wormhole result applied: the ceremony, not the channel, carries the trust. Flooding with forged type `0x01` beacons surfaces spurious introduction opportunities the operator must dismiss — a nuisance, never a breach, consistent with §4; offer beacons share the per-receiver ingestion budget of §6.
- **Capabilities are integrity-protected, not confidential.** A keyless observer reads the bitmap. Operators must not encode sensitive service details in it — coarse classes only, exactly as sized.
- **Endpoints are plural.** Up to 4 endpoint candidates per beacon — multihomed hosts announce all of them; ADR-0064 path validation chooses. The beacon never commits to a "primary." A peer with no valid endpoints does not emit at all: the absence of beacons is the signal of absence.

### 4. What presence authorizes — nothing beyond candidacy

A verified beacon makes its endpoints *candidates* for path validation — input to the ADR-0064 machinery, never verdicts. Traffic moves only through paths validated by `VRP2` probes and handshake round-trip evidence (ADR-0069). A compromised presence key therefore buys an attacker exactly this: the receiver may probe a wrong endpoint and time out. Proportional response to stale or failing authenticators is **log and surface**, escalating on persistence — not hard failure. Presence is advisory; abuse of it is nuisance, not breach.

### 5. Presence-key provisioning and lifecycle

- **Pairing-ceremony pins**: the presence key is derived from the VRC3 transcript at pairing completion (label-separated KDF output, full 256 bits, never truncated).
- **Manually pinned peers**: no symmetric material exists before first contact. The first authenticated tunnel session provisions the presence key inside the encrypted channel. The wire format is decided at implementation, but the invariants are protocol and fixed here: a single datagram, never a multi-message exchange; one 256-bit key plus a one-byte type tag; sent exactly once per tunnel session on first contact after pinning; authenticated by the tunnel's existing integrity protection — a standalone unauthenticated provisioning message is never acceptable; idempotent — the receiver stores the first key received for a peer and ignores every later provisioning message for that peer, so a retry after a failed session is a no-op when the original landed. Until provisioning completes, the peer simply does not emit verifiable presence *for that receiver* — nothing fails; discovery falls back to configured endpoints, exactly as today.
- **Directional separation of the pairwise key** *(implementation-contact amendment, 2026-12-19)*: the provisioned or transcript-derived 256-bit value is a **root**, never used directly as an authenticator key. Emission and verification keys are direction-separated derivations: `emit_key = BLAKE3-derive-key("vallum presence v1 directional {emitter_fp} {peer_fp}", root)`, and the verifier reverses the pair. The reason is a reflection analysis the draft missed: a symmetric pairwise key cannot distinguish sender from receiver, so a machine's own emission — looped back by multicast loopback-on, or reinjected by an attacker — would verify as the peer's presence. Directional keys make the reflection fail verification cryptographically, with two further consequences: the source-address self-reception filter the consultation amendment demanded becomes unnecessary (and was removed in implementation), and co-hosted processes on one machine — indistinguishable by source address — become exactly equivalent to two machines, restoring this section's original loopback-on intent. Both sides compute identical keys because both know both pin fingerprints; the fingerprint ordering (emitter first) is the only convention, and it is fixed here as wire consensus.
- **Rotation**: re-pairing rotates. Session rekeys do not affect presence keys — continuity across sessions is the point. There is no lightweight rotation path, deliberately: rotation costs what re-pairing costs, the same as every other key rotation in the system.
- **Un-pinning erases the presence key.** This is a product-level obligation, not a crate concern: the state machine assumes the pin store is the sole source of presence keys. A surviving key after un-pinning buys the stale peer one failed path probe per beacon — bounded, but wrong; erase at un-pin time.
- **Compromise posture**: a beacon failing authentication for a known pin is logged and surfaced ("stale presence key — re-pairing recommended"); persistent failure across multiple intervals escalates. The operator dismisses or investigates. Compare ZRTP cache-mismatch handling, softened proportionally to presence's advisory nature (§4).

### 6. Freshness and anti-replay without infrastructure

- Random 64-bit nonce per emission; receiver keeps a per-peer sliding window of recently seen nonces; repeats drop.
- Liveness is cadence-relative, not timestamp-based: the edge reports emission intervals; the state machine transitions *present → stale → absent* by the edge clock. No synchronized-time assumption exists anywhere in the design.
- **Per-receiver ingestion budget**, never per-source: in multicast the IP source is trivially spoofable, so the budget caps the receiver's total ingestion rate and excess is dropped before trial verification begins. Exact budgets are host tunables.
- The nonce window is sized to cover at least the freshness window — a replay older than the window cannot pass, and the invariant is stated because the two windows' relationship is what makes it true. At one beacon per second the 64-bit birthday collision probability is ≈ 0.14 per year; the cost of a collision is one dropped beacon, recovered at the next cadence tick. That arithmetic is why 64 bits is correct and 128 would be airtime wasted.
- **First distinct nonce wins within an interval**: the first valid beacon for a peer in a given freshness window populates the candidate set; later repeats of the same nonce in the same window are ignored. This blunts race-injection without ordering assumptions — and the worst case of a lost race is one failed path probe, proportional under §4. The state machine is idempotent under duplicate delivery of the identical datagram (the OS multicast stack can deliver twice); the nonce window handles it.

### 7. Emission discipline

- Cadence is slow: on the order of one beacon per 1–2 seconds per interface. Presence maintains a candidate list; it is not real-time tracking. Lower cadence means less airtime, less CPU, less battery — and wifi multicast has no link-layer retransmission, so small rare datagrams are also the reliability-optimal shape.
- Type `0x01` offer beacons are emitted **only while an operator has explicitly opened pairing**, and cease when it closes or expires. Offers are always deliberate; no implementation may emit them automatically.
- TTL 1, segment-confined, loopback-on (so co-hosted processes on one machine pair exactly like two machines). Self-reception via loopback is noise, not presence — but it is excluded cryptographically (directional keys, §5) rather than by source-address filtering, because source filtering cannot distinguish a co-hosted process from the machine itself and would kill the co-hosted case entirely. Presence is per-segment: a peer across a VLAN boundary is not discoverable this way, by design — cross-segment is the relay tier's problem and stays out of scope.

### 8. What must never happen automatically

Even between pinned peers, presence must never cause: acceptance of a changed identity key (loud, blocking, operator-visible); migration of traffic onto an unvalidated endpoint; creation of any inference/pairing/administrative authorization; emission of type `0x01` without explicit operator action.

### 9. Relationship to the product mesh tier

One identity model, one pin store: a key pinned by any path is the same pin. LAN presence and the server-centric mesh board differ in presence *transport*, not in trust semantics. LAN-validated paths win through the existing ADR-0064 preference machinery without new rules. The multicast group `239.255.73.17:51822` is shared with the VPN product's existing Tier-1 listener so one socket serves both.

## Consequences

- `vallum-reach` gains: the `VRL1` codec, the presence state machine, presence-key derivation at pairing completion, and the in-tunnel provisioning message for manually pinned peers. The crate's self-described domain becomes literally true.
- The pairing-scoped multicast in `vallum-demo` is superseded in the long run by presence drivers emitting type `0x01`; the demo remains valid as a minimal example until then.
- `radcore` gains: presence emission while serving; a `--discover` connect mode resolving pinned peers by presence instead of configured endpoints. DHCP churn stops being a silent failure. Endpoint configuration becomes bootstrap convenience, not a requirement.
- No signature verification cost or size is added anywhere in the beacon path; the identity-signature surface is untouched.
- **Deployment-order constraint** *(implementation contact, 2026-12-19)*: the in-band provisioning frame makes the tunnel session wire format self-describing only to VRL1-speaking peers, and both skew directions break — a new serve writes 37 bytes an old connect splices verbatim into the application stream (observed live in production), while a new connect blocks on a frame an old serve never writes. Presence provisioning is therefore a **breaking tunnel-protocol change** for a mesh: upgrade all members in one maintenance window. Once provisioned, losing the connect-side key cache is self-healing (the frame re-sends every session) but losing the serve-side store is a continuity break — new key, new verification failures, exactly the signal §5 says to surface. Two further failure-shape refinements landed at implementation contact: a serve that cannot provision closes the session rather than wedging the peer against a frame that never arrives, and a connect that cannot decode the frame closes rather than silently corrupting 37 bytes of application stream — loud failure over corruption in both directions.

## Out of scope

WAN or relayed presence; cross-segment discovery (the relay tier's problem, documented in the corpus at ~8% necessity even in the best case); IPv6 multicast; pin revocation; operator UX for unknown peers.

## Open questions for implementation

1. Exact capability class assignments — start minimal ("tunnel service", "pairing open"), resist growth.
2. Multihomed emission: one beacon per interface vs one beacon with all candidates — the edge owns this; the crate must not assume one-source-per-peer.
3. Whether the in-tunnel provisioning message rides the existing control channel or falls out of the handshake transcript directly — implementation detail with wire-format consequences; decide with the tunnel compose boundary (ADR-0065) in view. **Answered in implementation (2026-12-19)**: the tunnel handshake exposes no transcript-export API, and growing one solely for presence would widen the cryptographic surface for no security gain — the encrypted channel already provides the required authentication. Provisioning rides the established session as a single framed message (`VPR1` magic, one type byte, one 256-bit root key — 37 bytes, the single-datagram invariant made literal), written by the serving side before any application byte in the first session after pinning.
