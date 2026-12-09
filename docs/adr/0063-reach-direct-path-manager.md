# ADR-0063: Reach direct-path manager and the MOOR relay boundary

**Date**: 2026-12-08
**Status**: agent default — pending operator ratification
**Deciders**: agent; operator boundary constraint stated in-session
**Builds on**: [ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md), [ADR-0060](0060-canonical-protocol-boundary-and-carrier-split.md), [ADR-0062](0062-vrc2-cpace-reach-pairing.md)
**Refined by**: [ADR-0064](0064-reach-path-validation-state-machine.md)

---

## Context

Reach currently exchanges endpoint candidates during pairing but does not yet define a complete path-management architecture. The missing layer is not merely UDP hole punching. Real NAT traversal requires candidate provenance, pair ordering, authenticated connectivity checks, nomination, path state, rebinding rules, consent freshness, and explicit failure behavior.

The first evidence pass initially framed relaying as correctness infrastructure that Vallum should eventually provide. Online comparison with Tailscale, ZeroTier, NetBird, TURN, MASQUE, QUIC, ICE, and WireGuard refined that evidence but also exposed a boundary error: production mesh systems that race relay-first connectivity operate their own relay infrastructure. Vallum should not grow such infrastructure accidentally.

The operator boundary is explicit: **MOOR is the local post-RSA ecosystem's relay, indirection, anonymity, and censorship-resistant transport layer. Vallum is the direct authenticated-connectivity protocol.** MOOR demonstrates that production relaying is a specialized system involving consensus or directory trust, relay identities, abuse resistance, resource accounting, flow control, padding, exit policy, operator exposure, and traffic-analysis considerations. A small opaque relay embedded in Vallum would either be unsafe or slowly reinvent MOOR badly.

This boundary does not remove the need for Reach path management. Many Vallum consumers will be ordinary direct-connectivity applications: device synchronization, file transfer, administrative access, private overlay links, or the VPN product. Those uses need the best possible direct-path behavior and an honest answer when no direct path exists.

## Decision

1. **Reach owns direct-path management only.** Vallum candidates represent endpoints where the peer itself may be reached. They are not relay allocations, application-level forwarding nodes, onion routes, or promises of external indirection.

2. **Vallum does not standardize or operate a general data-plane relay network.** MOOR is the ecosystem layer for relayed, anonymous, or censorship-resistant connectivity. If a host application composes Vallum with MOOR, that composition is an explicit application/deployment mode with its own threat model and performance statement. It must not be represented as validated direct connectivity.

3. **Relay-shaped Reach wire/API surface must not harden accidentally.** `VRR1`, `relay_token`, and `relay_hint` are incompatible with this boundary if interpreted as a production Vallum relay commitment. They are removed from the Reach core rather than externalized: Vallum does not carry a half-specified relay format forward as a compatibility obligation. Because this removes trailing bytes from the encrypted offerer payload, the exchange is explicitly re-versioned as `VRC3`; `VRC2` frames are rejected at the public frame boundary rather than compatibility-parsed. The CPace + hybrid-KEM structure is retained, with Reach transcript/key-schedule labels re-domained as `v3` so the current wire/key schedule is unambiguous.

4. **Reach will use an ICE-lite direct-path manager, not ad-hoc punching.** The path manager must model:
   - typed candidate provenance: host, server-observed, configured static/administrative, or explicitly port-mapped;
   - candidate pairs rather than isolated addresses;
   - pair priority and ordering;
   - authenticated probes on the same UDP socket that will carry Vallum traffic;
   - unpredictable probe transaction material bound to the exact local/remote address tuple;
   - nomination or explicit selection of one active pair;
   - keepalive, path-quality observation, and failure detection;
   - hysteresis before switching away from a working path;
   - explicit terminal failure when no direct pair validates.

5. **Path validation is required before endpoint migration.** A validly authenticated Vallum packet proves which peer keys produced the packet, but it does not prove that the outer source address is a safe or consented-to path. Proactive migration to a new address tuple requires a fresh high-entropy challenge/response validation. Until validation succeeds, traffic toward the unvalidated tuple must be tightly byte- and rate-limited.

6. **NAT rebinding and deliberate migration are related but not identical.** A port-only change may often be NAT rebinding and can retain path-quality state after validation. An IP change, interface change, or intentional migration must reset path-quality state and undergo full validation. Statically configured peers need policy for whether roaming is permitted at all.

7. **Consent freshness is separate from NAT keepalive.** A one-way keepalive can maintain NAT state but cannot prove peer liveness or continuing willingness to receive traffic. The path manager must include request/response freshness on the active direct path; loss of freshness must downgrade or invalidate that path according to explicit policy.

8. **Direct failure is a valid protocol outcome.** If no direct candidate pair validates, Reach must report that result explicitly. The core protocol must not silently fall back to an external relay, TCP carrier, MOOR, or application-level forwarding path. Host applications may choose those modes, but they are separate policy decisions.

9. **Aggressive symmetric-NAT prediction is out of scope for the initial design.** Port-prediction, birthday-paradox probing, and large socket fanout techniques are provider-specific, measurement-dependent, and potentially antisocial. They must not become default Vallum behavior.

10. **NAT-PMP/PCP/UPnP are optional candidate sources, never correctness dependencies.** Host policy may enable them where appropriate, but Reach must remain correct when they are unavailable or prohibited.

## Alternatives considered

### Build a minimal Vallum UDP relay

- **Pros:** can improve connectivity in hard-NAT cases; superficially small wire surface.
- **Cons:** real relaying requires allocation binding, exact source validation, expiry, rate limits, anti-amplification behavior, resource accounting, abuse handling, operator posture, and metadata analysis. A half-relay creates risk without delivering production reliability.
- **Why not:** MOOR already exists for relaying/indirection, and the operator boundary explicitly assigns that problem outside Vallum.

### Copy production relay-first mesh architecture wholesale

- **Pros:** proven by systems such as Tailscale and ZeroTier; improves time-to-first-byte and hides direct-path latency.
- **Cons:** those systems operate relay infrastructure. Relay-first without an owned relay tier either becomes dishonest fallback behavior or forces Vallum to operate infrastructure it has deliberately rejected.
- **Why not:** Vallum's correct shape is direct validation with explicit failure/external handoff, not embedded relay-first racing.

### Raw WireGuard-style passive endpoint learning

- **Pros:** simple; supports passive roaming with little state.
- **Cons:** outer source addresses are unauthenticated. Replayed authenticated packets with rewritten source addresses can poison endpoint state and redirect or interrupt traffic.
- **Why not:** Vallum needs explicit path validation closer to QUIC/ICE before committing endpoint migration.

### Full ICE/TURN implementation

- **Pros:** mature standard, extensive operational history, well-defined candidate and check semantics.
- **Cons:** large dependency and state machine; includes relay architecture Vallum has deliberately excluded; wire format and operational model are not naturally post-quantum or Vallum-native.
- **Why not:** copy the necessary ICE-lite architecture, not the full WebRTC/TURN stack.

## Consequences

### Positive

- Vallum remains a small auditable direct-connectivity protocol rather than expanding into relay operations.
- P2P and non-VPN consumers can depend on Reach without inheriting VPN-specific or relay-specific assumptions.
- Direct-path failure becomes explicit and composable: applications can choose public endpoints, port forwarding, TCP carriage, application forwarding, or MOOR composition.
- Endpoint roaming gains a concrete security boundary instead of relying on unauthenticated outer source addresses.
- NAT traversal design is based on candidate pairs and authenticated probes rather than one-shot punching.

### Negative

- Vallum does not promise universal any-to-any connectivity. Hard symmetric-NAT/CGNAT pairs may fail direct validation.
- Applications that need indirection must explicitly design for it; there is no invisible transparent fallback.
- Removing or quarantining relay-shaped surface is a breaking API/wire cleanup and must happen before compatibility expectations harden.
- The path manager is substantial protocol work: candidate provenance, pair state, timers, validation, consent freshness, and testing cannot be reduced to a few UDP punch packets.

### Risks

- Applications may misuse explicit failure as a cue to implement insecure ad-hoc relays. Mitigation: document MOOR/application-overlay boundaries and fail with structured reasons rather than opaque failure.
- Overly conservative migration validation may interrupt mobile connectivity. Mitigation: permit provisional limited traffic within anti-amplification budgets while validation is outstanding, and preserve validated old paths until a new path is selected.
- NAT measurements are old, regionally uneven, and unit-inconsistent. Mitigation: implement measurement hooks and do not hard-code universal success ratios.

## Evidence anchors

- RFC 8445 (ICE): candidate pairs, protected connectivity checks, nomination, false-candidate risks.
- RFC 9000 (QUIC): anti-amplification, path validation, migration, NAT rebinding distinction.
- RFC 7675: per-path consent freshness through request/response traffic.
- RFC 8085 / RFC 9308: UDP application responsibilities and small but real UDP-blocking population.
- WireGuard implementation-security analysis: authenticated packet contents do not authenticate rewritten outer source addresses.
- Tailscale/ZeroTier/NetBird operational evidence: relay-first racing belongs to systems that operate relay infrastructure.
- MOOR: local evidence that real relaying is a specialized anonymity/indirection system with substantial abuse, flow-control, metadata, and operator consequences.

## Validation expectations

Implementation of this ADR is not complete until the protocol has:

- deterministic candidate-pair ordering tests;
- probe round-trip, replay, wrong-tuple, and tamper tests;
- migration validation tests including spoofed-source replay attempts;
- consent-expiry and keepalive-distinction tests;
- explicit no-direct-path failure tests;
- static-endpoint roaming policy tests;
- fuzz coverage for candidate/probe wire decoding;
- documentation that distinguishes direct failure, TCP-carrier fallback, application forwarding, and MOOR composition.
