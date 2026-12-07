# ADR-0059: Vallum is the protocol; the VPN is a product built on it

**Date**: 2026-12-09
**Status**: accepted (operator-ratified in-session 2026-12-09)
**Deciders**: operator (Ikaaros) + agent — design dialogue in-session
**Builds on**: the crate layering as built (vallum-crypto/core/tunnel), ADR-0052
(wire versioning), ADR-0044 (boundary by dependencies and process), the round-3
security audit (`docs/security-redteam-round3.md`) and resolution design
(`docs/security-round3-resolution.md`)

## Context

The operator's framing, in-session: *"Vallum in scope is a protocol and a VPN"*
— and the two have been one artifact only because nothing yet forced them
apart. Three forces now do:

1. **Protocol upgrades are coming.** Post-quantum suites rotate with the
   standards era (HQC, ML-KEM finalization, whatever follows suite `0x0006`,
   adopted 2026-12-04). The operator's words: *"if I choose to upgrade the
   protocol, which seems likely, the VPN would get the new upgrades too."*
   Upgrade propagation is a dependency-direction property — but *versioning,
   audit, and interop matrices* are artifact properties, and they need the
   protocol to exist as its own artifact.
2. **The audit artifact should be minimal.** `docs/security-model.md` lists an
   external cryptographic audit as a roadmap item. Today an auditor faces a
   45k-line workspace; the protocol core is ~10k lines engineered for exactly
   this — `vallum-core` depends on nothing but the crypto trait ("no provider,
   no SDK, no RNG crate… byte-exact"), and `vallum-tunnel` "reads no clock,
   opens no socket, generates no randomness and speaks to no interface."
3. **The protocol may outlive any single product.** Consumers that are not
   this VPN — mobile, embedded, third parties — need an artifact that is not
   the inside of one product.

The naming decision is the operator's, made in-session on etymological
grounds. A vallum is the Roman earthwork boundary — at Hadrian's Wall,
archaeologists read it not as a fighting wall but as *the demarcation of a
zone*, channeling movement through controlled crossing points. That is a
protocol's job, not a product's: define what is inside and outside, channel
every byte through authenticated passage. Earthworks outlast every camp they
protected; infrastructure outlives products. **Vallum is therefore the
protocol's name.** The VPN product will receive its own name (open, operator
to decide; the Roman frontier vocabulary — porta, turris, castra — is
available if a coherent family is wanted).

## Decision

**The protocol becomes its own repository; the VPN depends on it. Vallum is
the protocol's name.**

### What moves to the protocol repository

- `vallum-crypto` — the suite trait boundary.
- `vallum-crypto-sdk` — the adapter to OriginSDK (itself already an external
  pinned dependency).
- `vallum-crypto-contract` — the contract tests any suite implementation must
  pass.
- `vallum-core` — the wire: handshake, TLV framing, cookie, replay, session,
  timestamp, shaping machines, keys/identity encoding **including the
  `vallum1:` public line format** (suite-bound key encoding is protocol).
- `vallum-tunnel` — the transport engine.
- `vallum-protocol-tests` — the in-memory interop suite.

The protocol repo is versioned independently from its first day — its own
semver line, not inherited from the product's `1.x`. It keeps the
`unsafe_code = deny` workspace posture and the byte-exact seeded-determinism
discipline; those are the properties an audit is being asked to rely on.

### What stays in the product repository

Everything host-shaped: the daemon runtime (the event loop that drives
`Device` against real sockets and a real TUN device — host integration),
`vallum-config`, enrolment, `vallum-quick`, the CLI, console, GUI, desk,
packaging, `vallum-ops`.

**Enrolment stays product-side, explicitly.** It is a network protocol in its
own right (VEN2/VEN3), but it is the *VPN product's* config distribution:
invites, TTLs, operator policy, desk accounts are product semantics riding on
protocol suites. This is the fuzziest boundary in the split and is recorded
here so it is a decision rather than an accident. A consequence: the enrolment
wire may version with the product while suites version with the protocol —
ADR-0052's negotiation machinery is what keeps that coherent.

### How the product consumes it

A pinned git dependency — exactly the OriginSDK pattern already in the tree
(tag-pinned, never floating), so the consumption mechanics are proven.
Upgrading the protocol in the product is a deliberate, reviewable act: bump
the pin, run the gates.

### What does not change

- **The wire strings.** `vallum1:` public lines and `vallum1-join:`/`vallum2-join:`
  tickets are frozen deployed identifiers and already carry the *correct* name
  under this decision — they are protocol artifacts wearing the protocol's
  name. Nothing renames them, ever; future wire versions mint new strings
  under whatever the protocol is called then.
- **Cross-machine compatibility semantics.** Repo layout does not change what
  interoperates — negotiation does (ADR-0052). The split changes development
  discipline and artifact identity, not the wire.
- **The product crate names, for now.** The binary crate `vallum` keeps its
  working name until the product brand is chosen; renaming product artifacts
  is a later mechanical step that must not block the split.

## Alternatives Considered

### Alternative 1: Independent crate versioning inside the monorepo (no repo split)
- **Pros**: no second release train; one CI; spanning changes stay one commit;
  crates.io publication alone gives consumability.
- **Cons**: no auditable artifact with its own provenance and signing chain;
  the monorepo's checkout is the audit surface whether auditors like it or
  not; the forcing function is social, not structural — product code *can*
  reach into protocol internals the day someone is in a hurry.
- **Why not**: the properties that justify the split (audit artifact, artifact
  identity, structural boundary) are precisely the ones a shared repo cannot
  deliver. The cost it avoids is real but mechanical; the benefit it forfeits
  is the point.

### Alternative 2: Vallum stays the product, the protocol gets a new name
- **Pros**: brand continuity for the user-facing artifact.
- **Cons**: the etymology argues the opposite — a vallum is structure, not
  service; boundary, not actor. The product is pre-launch, so this is the
  cheapest moment the protocol will ever get to claim the correct name, and
  the word fits the protocol so precisely that spending it on the product
  wastes it.
- **Why not**: operator decided in-session — Vallum is the protocol.

### Alternative 3: Shared root with suffixed artifacts (vallum-protocol / vallum-vpn)
- **Pros**: continuity; zero invention.
- **Cons**: the protocol never gains independent identity — it reads as "the
  insides of the product" to exactly the outside consumers the split exists
  for; "which vallum?" ambiguity lands in version-compatibility sentences,
  the worst place for it.
- **Why not**: it weakens the artifact-identity goal while keeping most of
  the cost.

## Consequences

### Positive
- Protocol upgrades become versioned, testable, pinnable acts — the operator's
  stated motivation — with interop matrices expressible as artifact facts.
- The external cryptographic audit gets a ~10k-line artifact engineered for
  byte-exact review instead of a 45k-line workspace.
- Third-party consumers depend on a protocol, not on a VPN's insides — the
  Tailscale-consumes-WireGuard shape, available in both directions.
- The rename decision is made at the cheapest moment it will ever be:
  pre-launch, before the product name accrues brand cost.

### Negative
- Two release trains: spanning changes become two coordinated PRs; the
  protocol needs its own signing chain for releases (the notary machinery
  exists for this).
- The pin-bump discipline is manual: the product does not float on the
  protocol's latest, by design — someone must choose each upgrade, which is
  the cost of making upgrades deliberate.
- `vallum-config`'s small seam (shaping types live in the protocol repo)
  means the product crate keeps a dependency edge that must be respected in
  both directions when shaping evolves.

### Risks
- **Timing**: the protocol is in active evolution (suite `0x0006` is days
  old), and a repo boundary taxes cross-layer iteration. Mitigation: the
  wire format — the only truly frozen contract — is already versioned and
  negotiated; implementation freedom is unaffected. The split is sequenced
  *after* the round-3 R1 security fix so no critical work crosses the move.
- **Enrolment drift**: product-side enrolment reuses protocol suites; a suite
  retirement upstream could strand VEN2 semantics. Mitigation: the contract
  tests pin suite behavior in the protocol repo; the product's gates
  (`accept-pair`, netns) exercise the composition.

### Sequencing note (not part of the decision, recorded for the reader)

Execution order ratified in the same session: R1 (join config extraction —
`docs/security-round3-resolution.md`) lands first because it is small,
critical, and product-side; the physical repository split follows as its own
focused operation; the remaining round-3 resolutions then land in the final
structure. The product's new name is an open branding decision for the
operator and does not block any of it.
