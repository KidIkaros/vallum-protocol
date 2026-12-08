# ADR-0062: VRC2 Reach pairing uses CPace-decaf448/SHAKE-256

**Date**: 2026-12-08
**Status**: accepted — operator ratified in-session
**Deciders**: operator (ratified in-session); implementation by agent

---

## Context

The initial Reach pairing exchange (`VRC1`) derived a bootstrap key directly from the human pairing phrase and encrypted the first handshake message under that phrase-derived key. That construction exposed an offline dictionary oracle: anyone who captured one first message could test candidate phrases locally without interacting with either peer. Reach phrases intentionally remain short enough for humans to transcribe, so offline amplification is not an acceptable authentication posture.

Reach also needed a cryptographic boundary in which the password-authenticated key exchange is a provider capability rather than a protocol-layer dependency on one SDK type. The implementation primitive chosen upstream is CPace-decaf448/SHAKE-256 from draft-irtf-cfrg-cpace-21, backed by RFC 9496 decaf448 and validated against the draft's Appendix A/B.4 known-answer vectors in `origin-crypto-sdk`.

## Decision

1. **Replace `VRC1` with incompatible `VRC2` wire magic and layout.** There is no silent migration or compatibility fallback. `VRC1` ciphertexts are rejected rather than reinterpreted.
2. **Authenticate the low-entropy phrase with CPace, not direct key derivation.** `M1` carries the public CPace initiator share and ephemeral hybrid-KEM public key. `M2` carries the public CPace responder share, first KEM ciphertext, joiner KEM public key, and encrypted joiner payload. `M3` carries the second KEM ciphertext and encrypted offerer payload.
3. **Pin the PAKE at the crypto boundary.** `vallum-crypto` exposes fixed-size CPace-decaf448/SHAKE-256 `PakeGroup` and `PakeSession` abstractions; `vallum-crypto-sdk` adapts them to `origin-crypto-sdk::cpace`. Reach does not negotiate PAKE algorithms or name SDK types directly.
4. **Bind Rendezvous context into CPace.** The blinded rotating slot id is the CPace `sid`; the exact canonical lowercase human phrase is the password-related string (`PRS`). Auto-Reach instead derives a high-entropy window-bound PRS from the root secret. Suite/domain-separated channel identifiers distinguish offerer/joiner roles and the Reach application.
5. **Compose CPace with the post-quantum hybrid KEM schedule.** The 64-byte CPace ISK is first reduced with the slot id into a 32-byte `pake_key`; that key salts the first hybrid-KEM combiner output and all subsequent `v2` transcript/root/stage labels. CPace shares, both nonces, both KEM public values, and both ciphertexts are transcript-bound. Nonces are also CPace associated data in role order.
6. **Preserve PAKE non-oracle behavior.** A wrong password does not abort CPace locally or produce a password-specific error. The exchange fails closed later through mismatched keys/AEAD authentication. Invalid and identity CPace peer encodings share one uninformative error shape at the crypto boundary.

## Alternatives considered

### Keep VRC1 with a stronger phrase-derived KDF

- **Pros:** smaller change; no new protocol primitive.
- **Cons:** stretching a 22.6-bit human phrase does not remove the offline oracle; it only changes guessing cost.
- **Why not:** the fundamental defect is offline testability of ciphertexts, not KDF cost.

### Use an interactive zero-knowledge password proof or non-standard PAKE composition

- **Pros:** could in principle avoid the oracle without changing the KEM-centric design as much.
- **Cons:** additional novel proof composition, more transcript edge cases, less external vector coverage, and a larger implementation/audit burden.
- **Why not:** CPace is compact, draft-specified, vector-validated, and naturally matches the one-round share exchange Reach needs.

### Encrypt or hide CPace shares under another secret

- **Pros:** slightly reduces public handshake structure visible to observers.
- **Cons:** reintroduces a password-derived ciphertext oracle if the covering key comes from the phrase, while adding no meaningful confidentiality for public-key material.
- **Why not:** CPace shares are public handshake values by design; payloads remain encrypted only after key establishment.

## Consequences

### Positive

- Passive capture of Reach traffic no longer gives an offline dictionary oracle for the pairing phrase.
- Human phrases can remain operationally short because authentication security is online/interactive rather than dependent on direct password entropy stretching.
- The PAKE is provider-replaceable behind the `CryptoSuite` boundary even though the algorithm itself is deliberately not negotiated.
- Auto-Reach uses a high-entropy PRS while retaining the same wire and key schedule as human pairing.
- Invalid-encoding, identity-share, valid-share substitution, wrong-password, wrong-window, malformed-framing, tamper, and large public-line behavior are covered by explicit tests.

### Negative

- `VRC2` is intentionally wire-incompatible with `VRC1`; peers must upgrade together.
- Every `CryptoSuite` implementation must now implement the pinned PAKE surface, including test wrapper suites.
- Pairing latency includes several decaf448 scalar multiplications in addition to the post-quantum KEM cost. In the current unoptimized test suite the complete Reach test set remains on the order of seconds, so the cost is acceptable for an interactive pairing ceremony.

### Risks

- CPace-decaf448 is a draft CFRG protocol and the SDK composition has not yet received external cryptographic review. This is mitigated by complete draft KAT validation, boundary contract tests, fail-closed transcript binding, and inclusion in the external-audit scope rather than by treating the draft status as proof of security.
- The low-entropy human phrase remains susceptible to online guessing. Deployments must rate-limit rendezvous/pairing attempts; CPace prevents offline amplification but cannot eliminate the online guessing game.

## Validation evidence

At adoption time the implementation passed:

- `origin-crypto-sdk` CPace draft Appendix A/B.4 KATs, wrong-password non-oracle tests, randomized roundtrips, and invalid/identity error-shape tests;
- `vallum-crypto-sdk` PAKE boundary roundtrips, wrong-password behavior, invalid/identity error-shape equality, and zero-scalar rejection tests;
- generic `vallum-crypto-contract` PAKE sizing, deterministic roundtrip, deterministic public-share behavior, wrong-password separation, and identity rejection checks;
- `vallum-reach` correct-password phrase and Auto-Reach `VRC2` roundtrips, wrong-password/wrong-window fail-closed behavior, malformed public framing rejection, identity-share rejection, valid-share substitution rejection, tamper rejection, and large dual-hybrid public-line roundtrips;
- `./scripts/verify.sh` in `vallum-protocol`, including workspace tests, clippy `-D warnings`, documentation builds, feature matrix checks, and runnable examples.
