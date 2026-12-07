# ADR-0053: Dual-KDF suite 0x0006 becomes the default for new keys

**Date**: 2026-12-04
**Status**: accepted — operator ratified in-session
**Deciders**: operator (ratified in-session); implementation by agent

## Context

ADR-0051 made Suite `0x0004` the default for new keys to remove the
power-of-two cyclotomic leg from new deployments. The operator subsequently
adopted SDK Suite `0x0006` as the preferred posture: the same X25519 +
sntrup761 + HQC-128 KEM legs and wire sizes as `0x0004`, but with a dual
HKDF-SHA3-512/HKDF-BLAKE3 XOR combiner rather than a single-hash funnel.

The enrolment ceremony already prefers `0x0006` through ADR-0052's
negotiation machinery. Until this decision, however, newly minted *tunnel*
keys still defaulted to `0x0004`, so the product's preferred cryptographic
posture and its key-minting behavior diverged.

Suite ids remain strict. A `0x0004` peer and a `0x0006` peer do not
interoperate merely because their KEM legs and ciphertext sizes match: their
combiner semantics differ, and accepting the mismatch would silently produce
independent session keys. The enrolment negotiation does not solve this
data-plane mismatch; it negotiates only the ceremony that delivers the peer
public line.

## Decision

- New keys mint under Suite `0x0006` by default: `vallum keygen`,
  `vallum server init`, and the `setup`/`join` enrolment flows.
- Suite-assuming utility defaults move with the product posture: `vallum bench`
  and the no-issuer `identity verify`/`identity show` paths default to
  `post-lattice-dual` as well. Explicit legacy suite selection remains available.
- The operator-facing name is `post-lattice-dual`.
- `post-lattice` continues to select Suite `0x0004` for compatibility with
  existing post-lattice deployments; `tri-hybrid` continues to select Suite
  `0x0003` for legacy deployments.
- Existing keys are never rewritten or reinterpreted. A key file's suite
  remains authoritative, and mixed-suite peers remain configuration errors.
- Migration of an existing deployment is an explicit rekey/re-enrolment
  event. Even though `0x0004` and `0x0006` share KEM leg shapes, this ADR
  does not authorize implicit suite relabelling or cross-suite acceptance.

## Alternatives Considered

### Alternative 1: keep 0x0006 as the ceremony preference only
- **Pros**: no data-plane migration surprise; existing `0x0004` deployments
  remain the uniform new-key posture.
- **Cons**: the funnel hedge would protect only the enrolment ceremony while
  the long-lived data plane continued to concentrate on one hash
  construction — doctrinally incoherent and difficult to explain.
- **Why not**: the operator chose product-wide preference.

### Alternative 2: treat 0x0004 and 0x0006 as compatible because the KEM wire formats match
- **Pros**: apparently cheap migration; no immediate rekey fleet event.
- **Cons**: cryptographically false. The suites derive different session keys
  by design, and hiding the mismatch would convert a loud configuration error
  into an opaque availability failure or, worse, a downgrade ambiguity.
- **Why not**: suite strictness is a load-bearing safety property.

### Alternative 3: build a fleet migration mechanism first
- **Pros**: cleaner large-scale migration.
- **Cons**: delays the default and expands scope into control-plane
  orchestration; existing small deployments can already rekey explicitly.
- **Why not**: defaulting new keys does not force any existing deployment to
  migrate.

## Consequences

- Fresh deployments are dual-KDF end to end: enrolment ceremony and tunnel
  data plane both prefer `0x0006`.
- A freshly generated client key cannot join a `0x0004` or `0x0003` server
  unless the operator passes `--suite post-lattice` or `--suite tri-hybrid`
  respectively. This is intentional and must be visible in CLI help.
- Existing deployments keep working because their key files name their original
  suite. They migrate only when an operator deliberately rekeys and updates
  peer lines.
- ADR-0051 is superseded as the default-posture record; its compatibility
  rationale for `0x0004` remains operative.
- The freeze surface is now coherent: `0x0006` is the preferred posture,
  `0x0004` the SHA-3-only compatibility posture, and `0x0003` the legacy
  interoperability floor.
