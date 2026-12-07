# ADR-0051: Post-lattice suite 0x0004 becomes the default for new keys

**Date**: 2026-12-03
**Status**: superseded by [ADR-0053](0053-dual-kdf-suite-default.md) as the new-key default; `0x0004` remains the SHA-3-only compatibility posture
**Deciders**: operator (ratified in-session); implementation by agent

## Context

The November 2026 CIRG incident (quasi-polynomial quantum algorithm against
module lattices over power-of-two cyclotomics — asymptotic-only against deployed
parameters, but directionally decisive) indicts the mathematical family ML-KEM
belongs to. Vallum's Suite `0x0004` (X25519 + sntrup761 + HQC-128) carries no
power-of-two cyclotomic leg: its post-quantum security rests on a non-cyclotomic
lattice and a code-based KEM, two independent families. The adapter implemented
`0x0004` end-to-end already; what blocked adoption was that key *minting*
hardcoded `0x0003` in `server init`, `setup`, and `join`, so operators could not
actually obtain a post-lattice deployment.

The daemon's design — the suite is a property of the key, not of a flag — is
unchanged and correct: keys are suite-bound, so a posture change is a rekey,
not a runtime toggle.

## Decision

- New keys mint under Suite `0x0004` by default: `vallum keygen`,
  `vallum server init`, and the `setup`/`join` enrolment flows.
- `--suite` (id or name) selects otherwise; `tri-hybrid` remains supported for
  joining legacy 0x0003 servers.
- Existing keys are always expanded under the suite they name (fixing a latent
  bug in `ensure_key`, which previously forced `from_id(3)` on load).
- The enrolment *ceremony channel* stays at tri-hybrid for now: it protects a
  fifteen-minute invite exchange, not the data plane, and moving it needs a
  versioned wire negotiation (both ends must agree before any key exists).
  Tracked as a follow-up.

## Alternatives Considered

### Alternative 1: keep 0x0003 default, 0x0004 opt-in
- **Pros**: zero migration surprise; ML-KEM hybrid is not weaker for including
  the leg (any unbroken leg suffices)
- **Cons**: the post-lattice posture is the project's explicit bet; opt-in
  security postures are not adopted in practice
- **Why not**: operator chose the alignment

### Alternative 2: enrolment channel switches to 0x0004 in the same patch
- **Pros**: doctrinal purity — no cyclotomic leg anywhere
- **Cons**: breaks the legacy-migration path (new client enroling with an old
  server) with an opaque crypto failure; requires wire-format versioning to do
  honestly
- **Why not**: the channel's exposure is ephemeral ceremony data; the data
  plane is the HNDL target and it migrates regardless. Ceremony migration is
  sequenced as its own protocol-versioned change.

## Consequences

- Mixed-version note: a fresh client joining a **legacy** 0x0003 server must
  pass `--suite tri-hybrid` (documented in the flag help). New deployments are
  uniformly post-lattice.
- wingman-vps (production since 2026-11-11) runs 0x0003 keys; migration is a
  rekey-and-re-enroll event, unchanged in cost by this patch.
- The crypto surface after this patch is what the external audit scope should
  cover: deployed truth == audited surface.
