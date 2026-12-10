# ADR-0066: Suite `0x0007` becomes the preferred default (ECC incident re-weighting)

**Date**: 2026-12-10
**Status**: accepted — operator ratified in-session
**Amends**: [ADR-0061](0061-suite-0x0007-decaf448-ed448.md) (decision point 2), [ADR-0053](0053-dual-kdf-suite-default.md)
**Deciders**: operator (ratified in-session); implementation by agent

---

## Context

[ADR-0061](0061-suite-0x0007-decaf448-ed448.md) added Suite `0x0007`
(`decaf448 + sntrup761 + HQC-128` dual-KDF, `Ed448 + Falcon-1024` identity)
as opt-in and deliberately kept `0x0006` (`X25519` classical leg) as the
preferred default, pending evidence.

On 2026-12-02 the NSA/ONCD/CISA disclosed that frontier SI companies had
responsibly reported mathematical discoveries affecting deployed
cryptography; subsequent confirmed reporting attributes the findings to
classical (non-quantum) attacks on elliptic-curve discrete logarithms, with
the advisory's inventory language sparing only P-384/P-521-class sizes. The
full evidence analysis — what is verified, what is speculation, and the
graduated-exposure arithmetic — is recorded in the architecture vault as
**Note 30 — ECC Cryptanalysis Incident (Frontier-SI Disclosure, 2026-12)**
per the standing incident rule of Note 11. Summary of the decision-relevant
facts:

- **Exposure is graduated by curve size.** Under the speculated attack
  shapes consistent with the government reaction (cube-root-class cost),
  256-bit-class curves (X25519, Ed25519, secp256k1, P-256) degrade to
  ~2^85 — patient-nation-state territory — while 448-bit-class legs
  (decaf448, Ed448) hold ~2^149, decisively outside practicality.
- **No practical break is publicly verified** (rumor level 1/5; the daily
  X25519 canary at ecdlp.live is unsolved; the best public algorithm,
  ePrint 2026/3187, states its crossover lies beyond even P-521). This
  re-weighting is therefore not a verdict that the attack is real — it is
  the agility dividend: the cost of being wrong is ~21 ms per handshake
  (measured in ADR-0061 dogfooding), the cost of being right-but-late is
  the classical leg of every session negotiated in the exposure window.
- **Every suite is AND-composed.** Even in the worst case the classical
  leg is defense-in-depth, not load-bearing — which is exactly why the
  exposure window is tolerable at all, and why this re-weighting is a
  cheap improvement rather than an emergency migration.

## Decision

1. **`Suite::preferred()` now returns `Suite::PostLatticeDecaf448Dual`
   (`0x0007`)** when the `hqc` feature is enabled. Feature-off fallback
   chains (`TriHybrid`, `X25519Sntrup761`) are unchanged.
2. **This is a reversible incident-driven re-weighting.** If the incident
   resolves as noise (CIRG assessment, credible public cost analysis, or
   sustained canary survival), the preference may be re-weighed on
   performance grounds alone. The re-weighting adds no primitives and
   retires none — `0x0006` remains fully supported, per the suite-freeze
   discipline of [ADR-0054](0054-cryptographic-suite-freeze.md).
3. **Suite-id strictness is unchanged** ([ADR-0053](0053-dual-kdf-suite-default.md)):
   peers interoperate only on exact suite matches. Existing `0x0006` keys
   and deployments continue to operate as `0x0006`; the change governs
   preference in new minting and unspecified configurations only.

## Consequences

- **New minted keys** in flows that use `Suite::preferred()` are `0x0007`:
  `Ed448 + Falcon-1024` identity signatures, `decaf448` classical KEM leg,
  +196 B handshake wire and +21 ms handshake CPU against `0x0006`
  (post-optimization numbers from ADR-0061).
- **Mixed fleets:** endpoints negotiate by exact suite id; a `0x0006` peer
  and a `0x0007` peer do not interoperate, as before with any suite pair.
  Fleet migration is enrolment-driven, not automatic.
- **Downstream consequence (explicitly noted, out of scope here):**
  ADR-0061 left the `vallum` VPN enrolment capability bitmask (`0x002c`)
  untouched "until an explicit product release includes `0x0007`." This
  ADR is the protocol-level inclusion decision; propagating it into the
  product capability bitmask is a `vallum`-repo follow-up.
- **Watch items** (Note 30 §6): CIRG's ECC statement, NIST's deprecation
  revision, ecdlp.live canary status, and ePrint 2026/3187 follow-on work
  are the inputs that would trigger re-weighing in either direction.
