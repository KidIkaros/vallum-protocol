# ADR-0054: Cryptographic suite and enrolment-wire freeze for external audit

**Date**: 2026-12-04
**Status**: accepted — operator ratified in-session
**Deciders**: operator (ratified in-session 2026-12-04, after the registry-role
review that retained `0x0001`/`0x0002` as documented legacy/fast-profile support
and the bench-measured rejection of the single-funnel combiner question); agent
(drafting, freeze mechanics)

> **Amended by [ADR-0071](0071-falcon-fndsa-migration-and-post-v5-hqc-tracking.md)
> (2026-12-12):** through this ADR's own escape hatch — the Falcon-1024
> signature legs of every suite's hybrid signing construction are frozen going
> forward in the FN-DSA fixed-size padded format (falcon-rs 0.4), not the
> round-3 format frozen here. Suite identifiers, KEM leg composition,
> combiners, transcript framing, and message layout are unchanged.

## Context

ADR-0051 removed the power-of-two cyclotomic leg from the preferred data-plane
posture, ADR-0052 versioned enrolment-suite negotiation, and ADR-0053 made
Suite `0x0006` the default for new keys. Those decisions collectively define
the cryptographic product surface, but until now no single record said what is
frozen for external audit and what may still evolve as ordinary product work.

An external cryptographic audit cannot usefully proceed against a moving
target. At the same time, a whole-repository freeze would be false and harmful:
most UI, host-integration, documentation, operational, and control-plane work
does not change the cryptographic wire. This ADR therefore freezes the
cryptographic suite semantics and enrolment wire behavior, not the entire
product.

The declaration is deliberately conservative. It includes legacy supported
suites in the freeze because downgrade and parser interactions do not respect
marketing labels: a suite that remains accepted is part of the audited wire
surface even when it is not the recommended posture.

## Decision

### 1. Frozen suite registry and posture

The suite registry is frozen in these roles:

| Suite | Role | Posture |
|---|---|---|
| `0x0006` | X25519 + sntrup761 + HQC-128, dual HKDF-SHA3-512/HKDF-BLAKE3 XOR combiner | preferred; default for new keys |
| `0x0004` | X25519 + sntrup761 + HQC-128, SHA-3-only combiner | compatibility posture for existing post-lattice deployments |
| `0x0003` | X25519 + sntrup761 + ML-KEM-768 | legacy interoperability floor |
| `0x0002` | X25519 + ML-KEM-768 | fast-profile support for operators who explicitly trade algorithm diversity for capacity |
| `0x0001` | X25519 + sntrup761 | legacy/non-NIST fallback support |
| `0x0005` | retired | invalid; must remain rejected |

No new suite identifier may be added, no existing identifier may be recycled,
and `0x0005` may not be revived without a superseding ADR and an explicit wire
versioning/migration analysis.

### 2. Cryptographic construction freeze

For each accepted suite, the following are frozen for audit:

- KEM leg composition and parameter sets;
- public-key, secret-key, ciphertext, and shared-secret sizes;
- hybrid combiner construction, including the `0x0006` dual-channel SHA3-512/BLAKE3 XOR combiner;
- KDF, hash, MAC, AEAD, transcript domain labels, and suite-id framing;
- handshake message layout and the byte-exact behavior represented by the protocol test vectors;
- strict data-plane suite matching: keys minted under different suite ids do not interoperate implicitly, even when their KEM wire shapes coincide.

Implementation improvements that do not change those semantics — constant-time
work, zeroization, memory layout, performance optimization, proof/test
strengthening, or bug fixes preserving the wire — are not freeze violations.

### 3. Enrolment-wire freeze

The enrolment negotiation surface is frozen as follows:

- VEN3 clients offer ceremony suites in preference order `[0x0006, 0x0004, 0x0003]`.
- VEN3 servers support that same ordered set and select the highest mutually supported offer according to the implementation's intersection rules.
- VEN2 remains the legacy implicit `[0x0003]` offer.
- v2 tickets carry the capability bitmask `0x002c` for the `0x0006`/`0x0004`/`0x0003` server ceremony set.
- A v2 ticket is evidence of a VEN3-capable server for the no-silent-downgrade defense; silent fallback to VEN2 in that case is a downgrade symptom, not compatibility.
- The enrolment ceremony negotiates only the ceremony suite. It does not negotiate or relax the data-plane suite named by static keys.

Changes to offer order, ticket bitmask semantics, VEN2/VEN3 framing, rejection
behavior, or downgrade policy require a superseding ADR. A change that alters
bytes on the wire additionally requires explicit version negotiation; it may
not be shipped as a silent bilateral implementation change.

### 4. Key-custody and migration invariant

A key file's recorded suite remains authoritative. Existing keys are never
rewritten, reinterpreted, expanded under a different suite, or relabelled for
migration convenience. Mixed-suite peers remain configuration errors.

Migration from `0x0003` or `0x0004` to `0x0006` is an explicit operator-driven
rekey/re-enrolment event. The freeze does not prohibit better migration
tooling, but no tooling may hide the underlying suite boundary.

### 5. External-audit scope

The Phase 1 external cryptographic audit scope is:

- `origin-crypto-sdk` at the pinned release `v0.10.1`, including the suite constructions exposed through Vallum;
- Vallum's suite adapter and decomposition of SDK suites into per-leg secrets;
- the `0x0006` dual-combiner hook and its interaction with the pre-existing single-KDF suites;
- data-plane handshake transcript construction, key schedule, confirmation, PSK mixing, committing AEAD use, replay/rekey behavior, and strict suite-id enforcement;
- hybrid identity/signing interactions where they bind static keys into the handshake;
- VEN2/VEN3 enrolment wire codecs, token authentication, suite rejection/retry behavior, ticket capability interpretation, and downgrade defenses;
- key generation, public-line encoding/decoding, key expansion, rotation acceptance windows, and the configuration errors that prevent cross-suite substitution;
- parser/admission behavior for every accepted suite id, including legacy suites `0x0001` and `0x0002` and rejection of retired `0x0005`.

Unless separately contracted, Phase 1 does not include the kernel, TUN/netfilter,
systemd hardening, GUI/TUI, desk/account layer, mesh control plane, traffic
shaping, censorship-resistance experiments, release infrastructure, or general
host security. Those surfaces may still be security-critical, but they are not
the cryptographic freeze this ADR declares.

### 6. Change control while frozen

Permitted without reopening the freeze:

- documentation, tests, proofs, benchmarks, and audit-evidence improvements;
- implementation hardening that preserves wire bytes and cryptographic semantics;
- bug fixes for crashes, correctness, side-channel behavior, or memory hygiene that do not alter the frozen constructions;
- operational/UI/control-plane changes outside the scoped wire surface.

Requiring a superseding ADR before implementation:

- adding, removing, deprecating, or repurposing a suite id;
- changing a KEM leg, combiner, KDF/hash/MAC/AEAD choice, domain label, transcript field, message size, or message order;
- relaxing strict data-plane suite matching;
- changing VEN2/VEN3 wire bytes, negotiation order, ticket semantics, or downgrade policy;
- changing the audit scope itself.

A security emergency may require withdrawing or disabling a suite before a full
design revision. In that case the emergency change must still be recorded as a
superseding ADR promptly after the fact; the freeze is a change-control
discipline, not a requirement to keep a known-broken primitive available.

### 7. Evidence baseline, honestly bounded

Immediately before this declaration, the implementation baseline passed:

- `scripts/verify.sh` at commit `35cbbf432ad157fc48efd83096c9c9089511afa5`;
- `scripts/verify-remote.sh wingman-vps` in namespaced mode at the same commit, with 42 assertions recorded in the operator host's commit-bound remote-verification stamp.

Those gates evidence that baseline only. Because the remote stamp is
commit-bound, later documentation, benchmark, or release-preparation commits do
not inherit it. The final release candidate must be re-gated after the last
pre-release commit.

## Alternatives Considered

### Alternative 1: freeze only 0x0006
- **Pros**: smallest audit surface; easiest narrative.
- **Cons**: cryptographically incomplete. Legacy accepted suites still affect parsers, downgrade behavior, migration safety, and operator confusion; excluding them would audit the preferred path rather than the deployed truth.
- **Why not**: the audit must cover what the wire accepts, not only what new deployments prefer.

### Alternative 2: freeze the entire repository
- **Pros**: simplest boundary to state; maximum stability.
- **Cons**: blocks unrelated UI, host-integration, documentation, operational, and bug-fix work; encourages unreviewed exceptions; not necessary for cryptographic audit validity.
- **Why not**: the meaningful boundary is cryptographic semantics and wire behavior, not repository churn.

### Alternative 3: defer a freeze until the auditor is engaged
- **Pros**: keeps design flexibility open.
- **Cons**: audit scope would remain unstable; every cryptographic refinement would risk invalidating prior review and quotes.
- **Why not**: the suite roles and negotiation design are now settled, so a change-control boundary is already useful.

## Consequences

### Positive
- The external auditor can be given a stable, explicit scope.
- Suite roles are no longer implicit: `0x0006` preferred, `0x0004` compatibility, `0x0003` legacy floor, `0x0001`/`0x0002` legacy support, `0x0005` invalid.
- Product work can continue where it does not alter cryptographic wire semantics.
- Future interoperability claims have a single authority to cite.

### Negative
- Legitimate cryptographic improvements now require explicit ADR-level change control.
- Any change to wire semantics after audit begins may invalidate audit evidence or require re-review.
- Release preparation must account for the commit-bound remote gate: final candidates need a fresh `verify-remote` stamp.

### Risks
- The audit scope may prove narrower than a reviewer expects because host, UI, account, and operational surfaces are excluded. Mitigation: state the exclusion plainly in audit outreach and price later phases separately.
- Legacy suites increase audit cost. Mitigation: prioritize preferred-posture analysis while retaining parser/downgrade coverage for accepted legacy ids.
