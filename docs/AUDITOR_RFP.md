# Phase 1 External Cryptographic Audit — Scoping Brief & RFP

This brief defines the bounded Phase 1 audit target across the two frozen upstream repositories: **`vallum-protocol` (`v0.5.0`)** and **`OriginSDK` / `origin-crypto-sdk` (`v0.19.0`)**.

> **Re-scope note (2026-12-12):** this brief supersedes the original `v0.1.1` / `v0.14.1` pins. Three things forced the re-scope, all deliberate and documented: (1) the `vallum-reach` enrolment and path-validation crate — the pairing root of trust — did not exist at the original pin; (2) the consent/anti-amplification and endpoint-evidence machinery (ADR-0064–0070) is new security-critical protocol surface; (3) ADR-0071 migrated the Falcon leg of every hybrid signature to the FN-DSA fixed-size padded format (falcon-rs 0.4, the c-fn-dsa / draft FIPS 206 line, shipping mitigations for three generations of published Falcon side-channel attacks) and hqc-kem to the post-v5.0.0 reference. Continuing to audit the superseded Falcon integration would have wasted exactly the audit budget the suite freeze (ADR-0054) exists to protect.

---

## 1. Executive Summary

`vallum-protocol` implements a memory-safe (`#![forbid(unsafe_code)]`), deterministic-handshake, hybrid post-quantum authenticated key exchange (3-message AKE) and commuting-AEAD transport (`ChaCha20-BLAKE3`) designed so confidentiality holds if **either** classical ECC or post-quantum assumptions survive, without relying on a single structured-lattice family. Enrolment is a CPace-decaf448/SHAKE-256 PAKE composed with ephemeral hybrid PQ-KEM authentication over a rendezvous mailbox (`vallum-reach`, VRC3), and the transport sustains consent-driven validated roaming under anti-amplification bounds. `origin-crypto-sdk` supplies the underlying hybrid KEM/signature combiners, RFC 9496 `decaf448` wrapper, and NIST-KAT-matched `sntrup761` implementation, while delegating standard primitives (`x25519-dalek`, `ed25519-dalek`, `falcon-rs`, `hqc-kem`, `ml-kem`, `slh-dsa`, `chacha20-blake3`, `sha3`, `blake3`) to upstream crates. We are requesting a fixed-scope security audit focused strictly on protocol logic, dual-KDF key combiners, hybrid signature verification, pairing/enrolment composition, consent state machines, and custom/Tier-B-C primitive boundaries.

---

## 2. Pinned Repositories & Snapshots

| Repository | Tag / Ref | Commit SHA | Role |
|---|---|---|---|
| `https://github.com/KidIkaros/vallum-protocol` | `v0.5.0` | `dcffe094d6e8ee8924d5f5e9a43f174311d43d1c` | Protocol AKE, enrolment/pairing, path validation & consent, session lifecycle, sans-IO device, carrier framing, async stream |
| `https://github.com/KidIkaros/OriginSDK` | `v0.19.0` | `c9e5c00355f336de3e3de368430e6a5aaef93082` | Hybrid KEM/sig combiners, `decaf448`, `sntrup761` constant-time arithmetic |

---

## 3. Bounded Phase 1 In-Scope Surface (Measured SLOC)

All counts below were measured with `wc -l` at the pinned tags, separating production lines before `#[cfg(test)]` (or excluding dedicated `tests.rs` modules). The methodology was validated by reproducing the original `v0.1.1`/`v0.14.1` figures exactly before re-measuring:

| Repository | Path | Total Lines | Non-Test SLOC | Priority | Audit Focus |
|---|---|---:|---:|---|---|
| `OriginSDK` | `src/kem/hybrid.rs` | 2,079 | 1,484 | **P0** | `combine_shared_secrets_v2`, transcript/PK/PSK binding, Suites `0x0004`/`0x0006`/`0x0007` dual-KDF (`HKDF-SHA3-512 ⊕ HKDF-BLAKE3`) |
| `OriginSDK` | `src/signing/hybrid/*.rs` (excl. `tests.rs`) | 2,997 | 2,387 | **P0** | `HybridSig` (`Ed25519 + Falcon-1024`), `HybridEd448Sig` (`Ed448 + Falcon-1024`), domain separation & key-bundle derivation — the Falcon leg is now the FN-DSA fixed-size padded format (ADR-0071). *Note: `constructions.rs` additionally carries the feature-gated experimental SLH-DSA/FAEST hybrid families as mirror constructions; they are out of scope and not compiled into Vallum's build, but share the file.* |
| `OriginSDK` | `src/decaf448.rs` | 573 | 393 | **P0** | RFC 9496 canonical 56-byte point decode, identity rejection, cofactor-8 clearing, `hash_to_point` |
| `OriginSDK` | `src/pqc/ntru_prime/*.rs` | 2,355 | 1,737 | **P1** | Custom `sntrup761` constant-time arithmetic (the `6.3×` deferred-accumulator optimization in `rq.rs`/`r3.rs`), implicit CCA rejection. *The `parallel.rs`/`simd_poly.rs`/`tables.rs` debris present at the original pin was removed upstream as dead code — the live surface is correspondingly smaller.* |
| `vallum-protocol` | `crates/vallum-crypto/src` | 768 | 752 | **P0** | Zero-dependency trait boundary, length-prefixed transcript framing (`frame`), key redaction/zeroize |
| `vallum-protocol` | `crates/vallum-core/src` | 8,046 | 6,822 | **P0** | 3-msg AKE (`handshake`), MEX randomness binding, `PRE_TAG`, key schedule, `ReplayFilter`, `Session` epochs, TLV wire & `vallum1:` codec |
| `vallum-protocol` | `crates/vallum-crypto-sdk/src` | 955 | 955 | **P0** | Adapter mapping `Suite` (`0x0001`–`0x0004`, `0x0006`, preferred `0x0007`, rejecting `0x0005`) + AND-verification & cached `decaf448` PK decaps |
| `vallum-protocol` | `crates/vallum-reach/src` | 9,085 | 5,804 | **P0** | **New since the original pin.** VRC3 CPace-decaf448/SHAKE-256 + ephemeral hybrid PQ-KEM pairing state machine, pairing-phrase verification ceremony, rendezvous mailbox client, consent challenge/echo machinery, validation checklist, migration commit & burst budgets, freshness/revalidation, path scoring |
| `vallum-protocol` | `crates/vallum-tunnel/src` | 4,675 | 3,151 | **P1** | Sans-IO multi-peer `Device`, `mac1`/`mac2` cookie gate, cryptokey routing (`AllowedIps`), consent triggers, handshake round-trip endpoint evidence (ADR-0069), passive re-init reflection gate (ADR-0070), config mutation safety |
| `vallum-protocol` | `crates/vallum-carrier/src` | 2,832 | 1,613 | **P1** | Bounded framing codecs (`segment`, `stream`, HTTP/1.1 Upgrade, `lwo`, `ss`), replay/oversize protections |
| `vallum-protocol` | `crates/vallum-protocol/src` | 1,281 | 1,281 | **P0** | Public state machine facade, `SystemClock` / `OsRng` error classification (no abort/sentinel) |
| `vallum-protocol` | `crates/vallum-tokio/src` | 923 | 923 | **P1** | `VallumStream` chunking, `PeerVerifier`/`PinVerifier` trust seam, `AcceptGate` concurrency caps, handshake read deadlines |
| **Total Phase 1** | **Combined (excl. `sntrup761`)** | **34,214** | **25,565** | — | Protocol core + enrolment + combiners + `decaf448` + carriers |
| **Total Phase 1** | **Combined (incl. `sntrup761`)** | **36,569** | **27,302** | — | Full Phase 1 cryptography + transport boundary |

> *Auditors quoting modular fixed-fee phases can price **Core A** (`vallum-crypto`, `vallum-core`, `vallum-crypto-sdk`, `vallum-protocol`, `OriginSDK` combiners + `decaf448` + hybrid signatures = **14,074 non-test SLOC**) separately from **Core D** (`vallum-reach` enrolment, pairing & path validation = **5,804 non-test SLOC**), **Core B** (`vallum-tunnel`, `vallum-carrier`, `vallum-tokio` = **5,687 non-test SLOC**) and **Primitive C** (`sntrup761` = **1,737 non-test SLOC**).*

---

## 4. Explicitly Out of Scope

- **Upstream Tier-A cryptographic primitives:** `x25519-dalek`, `ed25519-dalek`, `falcon-rs`, `hqc-kem`, `ml-kem`, `slh-dsa`, `chacha20-blake3`, `sha2`, `sha3`, `blake3`, `argon2` (integration at `vallum-crypto-contract` IS in scope; upstream crate internals are not).
- **Experimental feature-gated OriginSDK constructions not enabled in Vallum's build:** FAEST-128s/f VOLE-in-the-head signatures, SLH-DSA category-3/5 parameter sets and their hybrid families, the `atomguard` provenance ports. (The legacy-format `round3` falcon-rs feature is equally disabled.)
- **Phase 2 custom SDK primitives (`OriginSDK`):** `Ed41417`, native ChaCha20/Poly1305, `ChaCha20-DRBG`, Reed-Solomon sharding, `ORGB` v2 encrypted vaults, compressed containers.
- **Downstream product applications & web infrastructure:** `KidIkaros/vallum` (Linux TUN daemon, GUI/TUI, systemd, CLI), `KidIkaros/vallum-bastion` (SSH bastion CLI wrapper — beyond thin `vallum-tokio` framing), `KidIkaros/origin-cbom` (read-only scanner and `wingman.gold/cbom` service).
- **`vallum-demo` / `vallum-protocol-tests` workspace crates:** demonstration and test harnesses, no production surface.

---

## 5. Priority Security Questions for Reviewers

1. **Dual-KDF Combiner Soundness (`0x0006` / `0x0007`):** Does `combine_shared_secrets_v2` (transcript + PK + ciphertext bound split-key PRF via `HKDF-SHA3-512 ⊕ HKDF-BLAKE3`) preserve IND-CCA security if any two of the three KEM legs are completely broken or if one KDF collapses, without length-extension or domain-collision ambiguity? (See `OriginSDK` `docs/PROOF-NOTE-hybrid-kem-combiner.md` for the upstream argument and its stated gaps.)
2. **RFC 9496 `decaf448` & `Suite 0x0007` Boundary:** Are canonical encoding checks, identity-point rejection, cofactor clearing, and secret `decaf448` public-key caching in `vallum-crypto-sdk` constant-time and free of malleability or small-subgroup leaks?
3. **`sntrup761` Constant-Time Optimization:** Did the deferred `i32` accumulation / sequential zip / active-prefix reciprocal changes in `src/pqc/ntru_prime/{rq,r3,mod}.rs` introduce secret-dependent branches, signed overflow edge cases, or break implicit CCA rejection?
4. **Hybrid Signature AND-Composition, FN-DSA Format Discipline & Domain Separation:** Can a signature valid for standalone Ed25519/Ed448 or an alternate protocol context be replayed inside `HybridSig` / `HybridEd448Sig` when bound to `PeerIdentity` transcripts? Are wrong-length and legacy-format Falcon signatures refused at decode rather than coerced (the ADR-0071 format migration depends on fail-closed behavior at this boundary), and does the fixed-size padded FN-DSA encoding eliminate the variable-length parsing surface of the round-3 format?
5. **CPace Pairing Composition (`vallum-reach`, new):** Is the VRC3 exchange — CPace-decaf448/SHAKE-256 composed with ephemeral hybrid PQ-KEM authentication over an untrusted rendezvous mailbox — a sound PAKE composition? Specifically: does offline dictionary resistance rest on the CPace mapping rather than phrase entropy, are confirmation sparks bound to the exact transcript, can a mailbox operator mount man-in-the-middle or downgrade attacks, and is the pairing state machine free of cross-session confusion?
6. **Consent, Migration & Anti-Amplification State Machines (`vallum-reach` / `vallum-tunnel`, new):** Can the echo responder's renewal exemption (ADR-0068) be abused into an amplification oracle despite the spacing and byte-budget bindings? Is same-tuple revalidation with fresh unpredictable transactions free of replay and race conditions? Does handshake round-trip endpoint evidence (ADR-0069) close the on-path endpoint-redirection vector without opening a session-splitting or tuple-confusion vector? Is the passive re-init reflection bound (ADR-0070) tight under spoofed-source floods?
7. **Pre-KEM DoS & Epoch State Machine (`vallum-core` / `vallum-tunnel`):** Are `mac1`/`mac2` cookies and `PRE_TAG` guaranteed to run strictly before expensive KEM decapsulations, is `ReplayFilter` mutated strictly after committing AEAD tag verification, and can epoch transitions (`Session::advance` / `expire_previous` / `retire_previous`) leak old traffic keys or create `NonZeroU32` index collisions?
8. **Framing & Carrier Parsers (`vallum-carrier` / `vallum-core::wire`):** Are there any panic paths, integer overflows, amplification vectors, or OOM allocations in TLV decoding, UDP `segment` reassembly, `lwo` v2 masking, or HTTP/1.1 Upgrade handling?

---

## 6. Provided Evidence & Verification Artifacts

- **Specification & ADRs:** [`docs/SPEC.md`](SPEC.md), [`docs/adr/`](adr/) — 71 decision records including the suite freeze (ADR-0054) and its FN-DSA amendment analysis (ADR-0071)
- **Symbolic & Proof Notes:** [`docs/proof/tamarin.md`](proof/tamarin.md), [`docs/proof/tamarin/vallum.spthy`](proof/tamarin/vallum.spthy), [`docs/proof/tamarin/psk_tag.spthy`](proof/tamarin/psk_tag.spthy), [`docs/proof/`](proof/)
- **Frozen Cross-Suite KATs (format v2):** [`docs/vectors/v1.json`](vectors/v1.json) verified across all 6 shipped suites (`0x0001`–`0x0004`, `0x0006`, `0x0007`) — unsigned exchanges byte-exact; the signing surface covered by deterministic-field freezing, exact length pins, and live relational assertions — plus `OriginSDK` 100/100 official NIST `sntrup761` KAT vectors and the upstream HQC post-v5.0.0 KAT verification
- **Property-Based & Provider-Contract Suites:** `vallum-crypto-contract`, `wire_proptest.rs`, `identity_proptest.rs`, `carrier_proptest.rs`
- **Regression Suites for the Hardening ADRs:** tuple-commit evidence tests (ADR-0069), continuous consent renewal and wire-level revalidation (ADR-0068), spoofed-flood amplification bound (ADR-0070)
- **Automated Supply-Chain Hygiene:** Zero `RUSTSEC` advisories (`cargo audit` clean on both repositories) and `#![forbid(unsafe_code)]` across the entire `vallum-protocol` workspace.

---

## 7. Expected Deliverables & Disclosure Terms

- Written report enumerating each finding with severity, preconditions, concrete PoC or failing test vector, affected file/line, and remediation recommendation.
- One follow-up fix-verification (retest) pass covering all Critical/High/Medium findings.
- Full audit report and fix commits will be published openly in both repositories upon remediation completion.

---

## 8. One-Command Verification

```bash
git clone --branch v0.5.0 https://github.com/KidIkaros/vallum-protocol.git
cd vallum-protocol
bash scripts/verify-audit-bundle.sh
```
