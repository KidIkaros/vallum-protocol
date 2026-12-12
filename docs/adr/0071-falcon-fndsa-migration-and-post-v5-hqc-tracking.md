# ADR-0071: Falcon FN-DSA migration and post-v5 HQC tracking (origin-crypto-sdk v0.19.0)

**Date**: 2026-12-12
**Status**: accepted — direction operator ratified in-session 2026-12-12; migration analysis and text agent-drafted
**Deciders**: operator (direction: adopt the corrected primitives pre-audit); agent (wire analysis, vector extension, drafting)
**Amends**: [ADR-0054](0054-cryptographic-suite-freeze.md) (construction freeze, as that ADR's own escape hatch provides)
**Builds on**: [ADR-0066](0066-suite-0x0007-preferred-default.md) (the preferred suite whose Falcon leg this migration corrects)

---

## Context

[ADR-0054](0054-cryptographic-suite-freeze.md) froze the suite constructions —
including key and signature-adjacent sizes — for the external audit, with an
explicit escape hatch: changes require "a superseding ADR and an explicit wire
versioning/migration analysis." This is that superseding ADR and analysis.

`origin-crypto-sdk` `v0.19.0` replaces two primitive implementations that
Vallum consumes directly:

1. **falcon-rs 0.2.5 → 0.4.0**, a port of c-fn-dsa (the draft FIPS 206 / FN-DSA
   line) validated against the C reference API, shipping mitigations for three
   generations of published Falcon side-channel attacks. Falcon-1024 is half of
   every hybrid identity signature on every Vallum suite, and identity signing
   keys are exactly the long-term keys side channels eat. The cost: a **format
   break**. Signatures are now fixed-size padded only — 1,280 bytes for
   Falcon-1024 (header `0x30`+logn) — and the pre-0.4 constant-time 1,577-byte
   format is neither produced nor accepted. Falcon private-key blobs also
   resize (2,305 → 2,369 B), which is internal to the SDK: Vallum derives all
   keys from 32-byte seeds and never persists serialized private-key blobs.
2. **hqc-kem 0.1.0-rc.0 → 0.1.0-rc.2**, tracking the official HQC reference at
   the post-v5.0.0 sampling update — the revision line NIST IR 8545 selected.
   The platform audit (2026-12-11) had flagged rc-pinned HQC as a governance
   risk.

The timing question was the freeze itself: audit a frozen target, or update
first? The deciding fact is that the Phase 1 audit's pinned target
(`vallum-protocol v0.1.1` / SDK `v0.14.1`) is already two major versions
obsolete — Reach pairing, path validation, consent freshness, endpoint
validation, byte-axis epochs, and the `0x0007` preference all postdate it.
The audit requires re-scoping regardless, and auditing the Falcon integration
as it exists in falcon-rs 0.2.5 only to replace it immediately after would
waste exactly the audit expenditure the freeze was designed to protect. The
freeze must capture what we intend to ship, and we do not intend to ship known-
vulnerable Falcon. Meanwhile the wire-break cost is at its lifetime minimum:
pre-1.0, pre-audit, pre-deployment — the same class of coordinated upgrade the
project already absorbed for VRC3 in v0.4.0.

## Wire analysis (the migration analysis ADR-0054 requires)

### The KEM surface is byte-identical — machine-verified

The frozen protocol vectors (`docs/vectors/v1.json`), which pin the `vallum1:`
public lines, all three handshake messages, transcript hashes, session keys,
confirmation tags, and first data-plane packets for **every shipped suite**
(seed-deterministic), were regenerated under v0.19.0: **not one byte changed**.
HQC keygen/encapsulation/decapsulation interop is therefore preserved across
rc.0 → rc.2 for the wire shapes Vallum uses, and the X25519/decaf448/sntrup761/
ML-KEM legs are untouched.

### The break is confined to the signature surface

Falcon-1024 signatures appear on Vallum's wire in exactly two places:

- `IDENTITY_SIG` fields of `RespHello` and `InitConf` (present when the
  sending party holds a signing identity);
- `IdentityDocument` signatures (enrollment/certificate artifacts).

Because neither version accepts the other's signature format, **peers that use
signing identities must upgrade together** — a mixed pair fails the handshake
at identity-signature verification, fail-closed. Deployments running unsigned
identities are wire-unaffected. Identity documents signed under the old format
become unverifiable and must be re-issued; pre-deployment, none exist in the
wild.

### Key continuity: the Falcon leg does not survive the upgrade

Measured directly through the frozen-vector seeds: the signing half of the
`vallum1:` public line changes for the *same* 32-byte master seed. The KEM
public key is byte-identical, the Ed25519/Ed448 public key is byte-identical,
and the encoding lengths are unchanged — but the Falcon-1024 public key is a
*mathematically different key*. FN-DSA keygen consumes seed expansion
differently than round-3 Falcon keygen, so deterministic reproduction does not
carry across the migration. Consequences:

- an identity's public line changes on upgrade even though its seed does not —
  this is a **key-continuity break**, not merely a signature-format break;
- peers that pinned one another's public lines (the `vallum-tokio`
  `PinVerifier` static-pinning path, Reach enrollment records) must re-verify
  and re-pin the new lines after upgrade — in practice, re-run the Reach
  pairing/verification ceremony or update pins out-of-band;
- because the KEM and classical signing legs are unchanged, the visible diff
  in a public line is confined to the Falcon segment — operators auditing the
  change can eyeball exactly which segment moved.

Pre-deployment this is costless beyond documentation; it is recorded here
because it is exactly the class of fact an operator must not discover in
production.

Measured effect on the signed handshake wire (one `IDENTITY_SIG` per message;
HybridSig = Ed25519 + Falcon-1024, HybridEd448Sig = Ed448 + Falcon-1024 on
`0x0007`):

| Suite | `RespHello` len, before → after | `InitConf` len, before → after |
|---|---|---|
| `0x0001` | 3,887 → 3,590 | 1,701 → 1,404 |
| `0x0002` | 3,985 → 3,688 | 1,701 → 1,404 |
| `0x0003` | 6,063 → 5,766 | 1,701 → 1,404 |
| `0x0004` | 12,753 → 12,456 | 1,701 → 1,404 |
| `0x0006` | 12,753 → 12,456 | 1,701 → 1,404 |
| `0x0007` | 12,851 → 12,554 | 1,751 → 1,454 |

Every delta is exactly −297 bytes — the Falcon-1024 signature format change
(1,577 → 1,280) and nothing else. The `0x0007` `InitConf` offset (+50) is the
Ed448 leg being 50 bytes wider than Ed25519, unchanged by this migration.

### The measurement blind spot is closed

The reason this migration *could* have arrived silently: the frozen vectors
used unsigned identities and pinned nothing about the signature surface at
all. The vector format is now extended to v2 with per-suite signed coverage:
byte-exact freezing of the deterministic surface (signing-bearing public
lines, the signature-free `InitHello` — with a live assertion that signing
never leaks into it), exact wire lengths of the nonce-randomized signed
messages, and live relational assertions (both signatures verify, transcripts
and keys agree, data roundtrips). Signature bytes themselves cannot be frozen
by design — a reproducible nonce is a Falcon key-recovery vector — but length
is precisely the surface a format migration moves.

### Transparency notes

- falcon-rs 0.4.0 carries the 0.3.1 implementation as its optional `round3`
  feature for legacy-format key conversion; the production signing path is the
  new FN-DSA code. The SDK's dependency on it is visible in the lockfile.
- falcon-rs 0.4.0 is days old at adoption time: vendor-reviewed (three-pass
  internal review), validated against the c-fn-dsa reference API across every
  domain mode plus 200 randomized cases — **not** independently audited. The
  alternative it replaces has *published* side-channel attacks. This is a
  known-vulnerable versus validated-but-young tradeoff, taken deliberately,
  with the external audit now scoped over the corrected boundary.

## Decision

1. **Adopt `origin-crypto-sdk` `v0.19.0` now**, pre-audit. The ADR-0054
   construction freeze is amended: the Falcon-1024 signature legs of every
   suite's hybrid signing construction are frozen going forward in the FN-DSA
   fixed-size padded format, not the round-3 format. Suite identifiers, KEM
   leg composition, combiners, transcript framing, and message layout are
   unchanged — no freeze semantics beyond the signature format move.
2. **Peers using signing identities must upgrade together.** This is the same
   coordinated-upgrade class as the VRC3 re-versioning in v0.4.0, and it is
   fail-closed: a mixed pair cannot complete the handshake. Upgrade also
   changes each signed identity's Falcon public half (key-continuity break,
   above), so pinned peer lines must be re-verified and re-pinned after the
   upgrade — the release notes must say both things.
3. **Nothing experimental is adopted.** The SDK's FAEST, SLH-DSA category-3/5,
   and atomguard additions are feature-gated off upstream and out of scope;
   the suite registry (`0x0001`–`0x0004`, `0x0006`, `0x0007`) is unchanged.
4. **The frozen vectors are extended to the signing surface** (format v2) as
   described above, and regeneration under v0.19.0 is the byte-stability
   evidence cited in this ADR.
5. **The Phase 1 audit RFP re-scopes against the result** — the
   `v0.1.1`/`v0.14.1` pins are superseded; re-scoping the RFP/scope documents
   is follow-up documentation work, not part of this migration.

## Consequences

Positive:

- three generations of published Falcon side-channel attacks are mitigated in
  the signing path *before* the external audit spends money on that boundary;
- HQC now tracks the post-v5.0.0 NIST-selected reference line, closing the
  rc-pin governance finding;
- the signing surface is now inside the byte-exact vector regime (lengths +
  deterministic fields), so the next format migration cannot arrive silently;
- the wire break happens at its cheapest possible point in the project's life.

Negative / costs:

- coordinated upgrade for signed deployments, plus re-verification of pinned
  peer lines because the Falcon public key itself rotates under a fixed seed;
  identity documents need re-issuance (all costless pre-deployment, but must
  be documented for operators);
- falcon-rs 0.4.0's youth is accepted risk, partially mitigated by reference
  validation and the upcoming audit;
- the audit re-scope is now mandatory rather than optional — the RFP's pinned
  snapshot no longer exists anywhere near the tip.

Literature/provenance: draft FIPS 206 (FN-DSA) and the c-fn-dsa reference
implementation; HQC v5.0.0 specification (2026-10-12 revision), selected per
NIST IR 8545; origin-crypto-sdk `v0.19.0` changelog (falcon-rs 0.4 migration,
CMT-1..4 commitment games, hybrid-combiner proof note).
