# Vallum positioning: the post-quantum tunnel landscape

**Date**: 2026-12-12 — a snapshot of a fast-moving landscape; competitor facts
are cited with dates and decay quickly
**Status**: analysis, agent-drafted from public sources — pending operator
review. This document commits the project to nothing; it exists so that
decisions which *do* commit it (ADRs) are made with the landscape in view.
**Audience**: the operator, auditors seeking context, and eventually the
community the protocol will need.

---

## Why this document exists

Vallum was designed before the events of December 2026 as a post-quantum
tunnel protocol with decentralized zero-trust enrolment. The landscape it
must now be positioned against is ten days old and still moving. Positioning
is not marketing: it is the honest inventory of what this protocol wins,
what it loses, and which incumbent protocols it can realistically supersede
— because the answers determine what engineering effort is worth spending,
and the wrong answers are expensive.

## The forcing events of December 2026

Three things happened in the first week of December 2026 that reset the
entire competitive frame:

1. **2026-12-02 — the NSA advisory.** NSA advised immediate transition to
   post-quantum cryptography, citing private disclosures from frontier AI
   labs of "recent discoveries that impact the security of some
   cryptographic systems currently in use." Which systems is undisclosed.
   The prior CNSA 2.0 timeline (new procurements PQ by 2027, exclusive by
   2030–2035) is compressed in practice even where it is unchanged on
   paper.
2. **2026-12-02 — WireGuard v2 announced.** Jason Donenfeld confirmed
   protocol revision work has begun, with no design, no schedule, and a
   candid framing of the difficulty: "ECC was really in an ergonomic sweet
   spot, which we'll have to move on from."
   (<https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html>)
3. **2026-12-03 — Tailscale shipped hybrid PQ.** v1.106 deploys ephemeral
   ML-KEM-768 inside a Noise `IKhfs` fork of the WireGuard handshake
   (`wg-v1-ts-pqh-v1`), reviewed by Deirdre Connolly. It is in production
   now. (<https://tailscale.com/blog/pqc-key-exchange>)

The consequence: "purpose-built PQ tunnel protocol" is no longer an empty
category by default — it is a contested one with a closing entry window.
Whatever is credibly positioned when WireGuard v2 arrives will harden into
the long-term answer.

## The competitive matrix

Every entry is stated with its evidence date. "What they win" is included
deliberately: a positioning document that only records the home team's
strengths is worthless.

### WireGuard (v1, stock)

The incumbent. Curve25519/Noise_IK, ChaCha20-Poly1305, in every kernel,
operationally understood everywhere. No PQ in v1 and none possible without a
protocol revision — hence v2. Donenfeld's interim guidance is the PSK slot:
fill it by offline sharing or by running a PQ exchange inside the tunnel.

- **They win**: kernel integration, ubiquity, a decade of hardening,
  simplicity of the base case, and — do not underestimate — design credibility
  with exactly the audience vallum needs.
- **Vallum wins**: the entire question v2 must now answer, answered already —
  but in userspace, unaudited, and unknown. Enrolment: WireGuard copies
  base64 keys by hand out of band forever. Roaming: stock WireGuard endpoint
  stickiness is operationally miserable. Neither is on the v2 critical path
  as far as anyone knows, because v2 is a crypto revision, not an operations
  revision.

### Tailscale (v1.106+, `wg-v1-ts-pqh-v1`)

The first deployed hybrid-PQ WireGuard-family system. ML-KEM-768 ephemeral
added to the Noise handshake; falls back to classical against older peers;
centralized coordination server for key distribution, ACLs, SSO.

- **They win**: deployment *today*, a hundred-plus engineers, product polish,
  SSO/ACL integration enterprises actually buy, relay infrastructure (DERP)
  that makes connectivity near-universal.
- **Vallum wins**: the coordination server is the architectural concession —
  a single point of surveillance, control, and failure that a meaningful
  population rejects on principle (the headscale community exists for this
  reason). Reach enrolment requires no trusted third party at all: CPace
  phrases, blind rendezvous, capability-scoped enrolment, validated direct
  paths. Tailscale's PQ handshake protects recorded traffic; it does nothing
  for the centralization their model requires. Vallum also revalidates and
  migrates endpoints under consent evidence (ADR-0068/0069); Tailscale
  solves mobility with relay infrastructure instead.

### Mullvad's quantum-resistant tunnels

ML-KEM-1024 + HQC-256 dual-KEM feeding WireGuard's PSK slot, default-on for
app users. Architecturally a consumer-VPN feature, not a protocol.

- **They win**: production PQ at consumer scale, years of operational
  experience with PQ-on-WireGuard.
- **Vallum wins**: nothing they do is a protocol others can adopt — it is a
  bolt-on inside one provider's client. Worth noting what they validate:
  their dual-KEM choice (lattice + code-based, exactly Vallum's ADR-0051/0053
  diversity bet) is the same insurance reasoning. When a privacy-focused
  operator with real cryptographers independently arrives at your
  construction, that is evidence, not coincidence.

### Rosenpass

The reference bolt-on: standalone Rust daemon performing a ProVerif-verified
PQ key exchange (Classic McEliece / Kyber line via liboqs), injecting results
into stock WireGuard's PSK slot every two minutes. NGI-funded, academically
serious, v0.2.x.

- **They win**: the one thing vallum does not yet have — *formal
  verification* (ProVerif symbolic analysis) and three years of public
  scrutiny. They also win on honesty of scope: they do one thing.
- **Vallum wins**: everything operational. Rosenpass is a root daemon, a
  parallel key exchange, a PSK-injection dance, and exactly zero enrolment
  story — key distribution is entirely the operator's problem, which their
  own maintainer acknowledges on the WireGuard list. The bolt-on pattern
  inherits WireGuard's roaming and enrolment weaknesses untouched. It is a
  patch on the thing vallum replaces.

### Nebula (slackhq / DefinedNet)

The closest architectural sibling: mutually authenticated Noise-based mesh,
CA-signed certificates carrying identity *groups* used as firewall
primitives, lighthouses for discovery, hole punching. PQ arrived *last week*:
PR #2086 (merged 2026-12-04) builds a hybrid handshake framework with
`Ed25519_MLKEM768_MLDSA65` credentials; PR #2119 (in review) adds
`P384_MLKEM1024_MLDSA87` targeting CNSA 2.0.

- **They win**: the certificate-group firewall model is a genuinely good
  idea vallum does not have an equivalent of — capability roles
  (`exit`/`mesh`/`service`) are coarser. Slack/DefinedNet credibility,
  production years, and a simple story well told.
- **Vallum wins**: enrolment, by a wide margin. Nebula enrolment is a
  per-node `nebula-cert sign` ceremony — so painful that the company's
  business model (DefinedNet) is selling relief from it. Reach replaces the
  ceremony with a 3-word phrase and a confirmation spark. Roaming: vallum's
  consent/evidence migration machinery is specified as protocol contract
  (ADR-0064/0065/0068/0069) at a depth no published Nebula design matches.
  And diversity: Nebula's PQ line is pure-lattice; vallum is lattice +
  code-based dual-KEM.

### ZeroTier One / ZeroTier Quantum

Two different things. ZT1 classic is frozen-era crypto (Curve25519, Ed25519,
Salsa20/12) — beloved by self-hosters, now effectively abandoned upstream.
ZeroTier Quantum (RC3, announced 2026-10-14) is a ground-up Rust platform:
ML-KEM-1024, ML-DSA-87, PQNoise ratcheting, optional P-384 hybrid, CNSA 2.0
positioning, SaaS/sovereign/air-gapped packaging.
(<https://www.zerotier.com/quantum/>)

- **They win**: ZTQ is the best-resourced pure competitor — shipping,
  compliance-articulate, memory-safe rewrite, enterprise-channel ready.
  Against vallum they are ahead on almost every credibility axis.
- **Vallum wins**: architecture and license of trust. ZTQ still joins
  networks through an orchestrator; Vallum has no controller at all. ZTQ is
  pure-lattice NIST-only; Vallum is dual-KEM with a code-based leg. And
  Vallum is a protocol with a spec, ADRs, and frozen test vectors — an
  artifact others can implement — where ZTQ is a product. The orphaned ZT1
  self-hosted community is philosophically vallum's natural constituency:
  they chose self-hosting to escape controllers, and Quantum offers them a
  bigger one.

### OpenVPN

Legacy TLS VPN. PQ arrives nearly free via OpenSSL 3.5 hybrid TLS groups
(`X25519MLKEM768`) — Access Server already negotiates it where both sides
are new enough. None of which touches the architectural obsolescence:
TCP-over-TCP meltdown, userspace overhead on every packet, certificate
distribution misery, two-decade accretion complexity.

- **They win**: installed base and inertia, genuinely large.
- **Vallum wins**: everything except inertia. Supersession here is
  inheritance, not conquest — the play is migration tooling when the
  installed base rotates, not argument.

### IPsec / IKEv2 (strongSwan and kin)

The enterprise incumbent, and the case against complacency: strongSwan 6.0.0
(2024-12-03) implements RFC 9370 multiple key exchanges with ML-KEM via
Botan/wolfSSL/AWS-LC — IKEv2 has a real, standardized PQ story. But note the
structural fact: because `IKE_SA_INIT` cannot be fragmented, the initial
classical exchange is *mandatory and permanent* — IKEv2 can supplement with
PQ but can never be PQ-first. Hybrid-forever is an architectural property,
not a roadmap item.

- **They win**: kernel and hardware acceleration, router/SD-WAN integration,
  compliance entrenchment, twenty years of interop testing.
- **Vallum wins**: operational sanity — IKEv2's complexity is a standing tax
  everyone paying it hates — and the long-run purity of the crypto story.
  Realistically: vallum contests only software-defined site-to-site (cloud
  peering, branch Linux), not hardware paths, and not this decade without
  an audit, a compliance story, and performance credibility.

### Not targets

- **SSH**: already hybrid-PQ (sntrup761x25519 since 9.0, ML-KEM since 10.0).
  Not a tunnel. The bastion/`ssh -L` usage pattern erodes as a side effect
  of good mesh enrolment; nothing to fight.
- **TLS/QUIC**: browsers and CDNs are the frontier of PQ deployment, ahead
  of everyone. Different layer, no overlap.
- **Enterprise ZTNA brokers** (Zscaler, Twingate, Cloudflare Zero Trust):
  compliance/integration moats, PQ-deployed already at the TLS layer. Not
  contestable this decade.
- **tinc / cjdns / Yggdrasil / peerVPN**: legacy mesh, dying unaided.

## Corrections of our own claims

Honesty about the home team's errors is the cheapest credibility there is.
Two claims made in this project's own positioning conversation do not
survive measurement:

1. **"Vallum's handshake is compact where Nebula's fragments."** False as
   stated. Vallum's signed `RespHello` on the dual-KEM suites is 12,456–
   12,554 bytes post-FN-DSA (ADR-0071 measurements) — *larger* than Nebula's
   PQ `msg1`/`msg2` (8,107 / 9,774 B). Both designs fragment; both handle it
   deliberately rather than by IP fragmentation. The honest residual
   difference is minor (Vallum's `InitConf` is small, ~1.4 KB, so only one
   message direction is large) and is not a positioning point. Drop it.
2. **"Nobody else is attempting enrolment."** Mostly true, but precision
   matters: ZeroTier Quantum's signed-membership objects and Tailscale's
   coordination server are enrolment *systems* — centralized ones. The
   accurate claim: vallum is the only *decentralized, zero-trust,
   no-third-party* enrolment design in the space. That narrower claim is
   strong enough and has the advantage of being true.

## What vallum wins, stated once

1. **Enrolment**: CPace 3-word pairing, blind rendezvous, capability-scoped
   enrolment, confirmation-spark verification — the only decentralized
   zero-trust enrolment design in the tunnel-protocol space. Uncontested
   territory.
2. **Roaming under consent**: endpoint migration validated by cryptographic
   evidence with anti-amplification discipline as protocol contract
   (ADR-0064 through ADR-0070). The networking-literature attack class
   against hole punching is addressed in the spec, not hoped away.
3. **Algorithm diversity**: lattice + code-based dual-KEM with hybrid
   classical/PQ composition. Pure-lattice competitors carry correlated risk
   precisely when nobody knows what the NSA advisory implicates. This is
   insurance value, and it should be stated as such — never as speculation
   about what NSA knows.
4. **Verifiability architecture**: sans-IO core, byte-exact frozen vectors,
   an audit artifact measured in four modular tiers (14,074 / 5,804 / 5,687
   / 1,737 non-test SLOC). Symbolic verification is unusually tractable
   against a core that performs no I/O — a credibility asset waiting to be
   claimed.

## What vallum loses, stated once

1. **Credibility**: no external audit yet (the RFP is scoped), no formal
   verification yet, no years of public scrutiny. Rosenpass has both of the
   first two. This is the binding constraint on everything else.
2. **Performance path**: userspace data plane against kernel WireGuard and
   hardware IPsec. Forgiven when measured honestly; fatal when hidden.
3. **Stability**: the wire format still breaks (v0.5.0 did, justifiedly).
   Supersession requires peers who trust the format to outlive their
   deployment decisions.
4. **Scale of effort**: one maintainer against companies. The only viable
   strategy is refusing breadth and winning depth in exactly the arenas
   above.

## The supersession map

Ranked by structural winnability, not by size of prize:

1. **ZeroTier One classic / tinc-class legacy mesh** — inheritance, not
   conquest. Be the credible artifact when the orphans go looking.
2. **Nebula, self-hosted** — the real fight and the most instructive one.
   Winnable on enrolment and roaming; requires an honest answer to the
   certificate-group firewall question (in scope, or consciously refused).
3. **OpenVPN long tail** — migration tooling when the base rotates.
4. **The headscale/self-hosted Tailscale-adjacent population** — absorb, do
   not attack. They pre-rejected the coordination model; Reach is what they
   were looking for.
5. **IKEv2 software-defined site-to-site** — a 3–5 year play, gated on
   audit, compliance story, and performance credibility. Not now.
6. **ZeroTier Quantum / Tailscale proper** — not fights. Do not play the
   platform game against platforms; be the protocol they cannot be.

## The path

In dependency order. Each phase gates the next; skipping is how protocols
die.

**Phase 0 — credibility infrastructure** (now): external audit per the
scoped RFP; wire-format freeze discipline afterward; formal/symbolic
analysis exploiting the sans-IO architecture; this positioning document
maintained honestly as landscape facts change.

**Phase 1 — the self-hosted mesh niche**: migration translators
(`nebula2vallum`, `zerotier2vallum`, `openvpn2vallum`) — supersession is a
migration story, never a greenfield story; the Nebula firewall-group
decision recorded as an ADR either way; honest published benchmarks;
distribution packaging where the ZT1 orphans live.

**Phase 2 — the enrolment-plane wedge**: Reach as a standalone
protocol-agnostic enrolment layer, potentially feeding foreign data planes.
Analyzed in [ADR-0072](adr/0072-reach-enrolment-oracle.md). Nobody contests
this layer; it may be the highest-leverage move available — or a dilution
trap. That ADR exists because the answer was not obvious.

**Phase 3 — opportunistic institutional play**: IKEv2 displacement in
software-defined networking, HNDL-driven compliance positioning, only if
Phase 1 produced real adoption gravity.

## What this document is not

- Not a commitment. ADRs commit; this informs them.
- Not marketing. Every claim herein should be checkable against the cited
  sources; where the landscape moves, update the document or date it
  honestly rather than letting it rot into flattery.
- Not a promise to compete everywhere. Breadth is the losing strategy. The
  thesis is depth in enrolment, roaming, and verifiable design — and
  credibility before all of it.
