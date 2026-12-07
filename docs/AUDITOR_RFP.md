# Phase 1 External Cryptographic Audit — Scoping Brief & RFP

This brief defines the bounded Phase 1 audit target across the two frozen upstream repositories: **`vallum-protocol` (`v0.1.1`)** and **`OriginSDK` / `origin-crypto-sdk` (`v0.14.1`)**.

---

## 1. Executive Summary

`vallum-protocol` implements a memory-safe (`#![forbid(unsafe_code)]`), deterministic-handshake, hybrid post-quantum authenticated key exchange (3-message AKE) and commuting-AEAD transport (`ChaCha20-BLAKE3`) designed so confidentiality holds if **either** classical ECC or post-quantum assumptions survive, without relying on a single structured-lattice family. `origin-crypto-sdk` supplies the underlying hybrid KEM/signature combiners, RFC 9496 `decaf448` wrapper, and NIST-KAT-matched `sntrup761` implementation, while delegating standard primitives (`x25519-dalek`, `ed25519-dalek`, `falcon-rs`, `hqc-kem`, `ml-kem`, `slh-dsa`, `chacha20-blake3`, `sha3`, `blake3`) to upstream crates. We are requesting a fixed-scope security audit focused strictly on protocol logic, dual-KDF key combiners, hybrid signature verification, and custom/Tier-B-C primitive boundaries.

---

## 2. Pinned Repositories & Snapshots

| Repository | Tag / Ref | Commit SHA | Role |
|---|---|---|---|
| `https://github.com/KidIkaros/vallum-protocol` | `v0.1.1` | *(printed by `bash scripts/verify-audit-bundle.sh` and tagged on release)* | Protocol AKE, session lifecycle, sans-IO device, carrier framing, async stream |
| `https://github.com/KidIkaros/OriginSDK` | `v0.14.1` | `efd4e2f1078d8a202adfa075bc7ddc678bb56612` | Hybrid KEM/sig combiners, `decaf448`, `sntrup761` (`6.3×` CT optimization) |

---

## 3. Bounded Phase 1 In-Scope Surface (Measured SLOC)

All counts below were measured with `wc -l`, separating production lines before `#[cfg(test)]` (or excluding dedicated `tests.rs` modules):

| Repository | Path | Total Lines | Non-Test SLOC | Priority | Audit Focus |
|---|---|---:|---:|---|---|
| `OriginSDK` | `src/kem/hybrid.rs` | 1,950 | 1,484 | **P0** | `combine_shared_secrets_v2`, transcript/PK/PSK binding, Suites `0x0004`/`0x0006`/`0x0007` dual-KDF (`HKDF-SHA3-512 ⊕ HKDF-BLAKE3`) |
| `OriginSDK` | `src/signing/hybrid/*.rs` (excl. `tests.rs`) | 1,595 | 1,563 | **P0** | `HybridSig` (`Ed25519 + Falcon-1024`), `HybridEd448Sig` (`Ed448 + Falcon-1024`), domain separation & key-bundle derivation |
| `OriginSDK` | `src/decaf448.rs` | 392 | 392 | **P0** | RFC 9496 canonical 56-byte point decode, identity rejection, cofactor-8 clearing, `hash_to_point` |
| `OriginSDK` | `src/pqc/ntru_prime/*.rs` | 3,933 | 3,089 | **P1** | Custom `sntrup761` constant-time arithmetic (recent `6.3×` deferred-accumulator opt in `rq.rs`/`r3.rs`), implicit CCA rejection |
| `vallum-protocol` | `crates/vallum-crypto/src` | 681 | 665 | **P0** | Zero-dependency trait boundary, length-prefixed transcript framing (`frame`), key redaction/zeroize |
| `vallum-protocol` | `crates/vallum-core/src` | 7,859 | 6,676 | **P0** | 3-msg AKE (`handshake`), MEX randomness binding, `PRE_TAG`, key schedule, `ReplayFilter`, `Session` epochs, TLV wire & `vallum1:` codec |
| `vallum-protocol` | `crates/vallum-crypto-sdk/src` | 896 | 896 | **P0** | Adapter mapping `Suite` (`0x0001`–`0x0004`, `0x0006`, `0x0007`, rejecting `0x0005`) + AND-verification & cached `decaf448` PK decaps |
| `vallum-protocol` | `crates/vallum-tunnel/src` | 3,709 | 2,710 | **P1** | Sans-IO multi-peer `Device`, `mac1`/`mac2` cookie gate, cryptokey routing (`AllowedIps`), config mutation safety |
| `vallum-protocol` | `crates/vallum-carrier/src` | 2,832 | 1,613 | **P1** | Bounded framing codecs (`segment`, `stream`, HTTP/1.1 Upgrade, `lwo`, `ss`), replay/oversize protections |
| `vallum-protocol` | `crates/vallum-protocol/src` | 1,254 | 1,254 | **P0** | Public state machine facade, `SystemClock` / `OsRng` error classification (no abort/sentinel) |
| `vallum-protocol` | `crates/vallum-tokio/src` | 557 | 557 | **P1** | `VallumStream` chunking, framing boundaries, bidirectional split (`tokio` edge only) |
| **Total Phase 1** | **Combined (excl. `sntrup761`)** | **21,725** | **17,810** | — | Protocol core + combiners + `decaf448` + carriers |
| **Total Phase 1** | **Combined (incl. `sntrup761`)** | **25,658** | **20,899** | — | Full Phase 1 cryptography + transport boundary |

> *Auditors quoting modular fixed-fee phases can price **Core A** (`vallum-crypto`, `vallum-core`, `vallum-crypto-sdk`, `vallum-protocol`, `OriginSDK` combiners + `decaf448` = **12,930 non-test SLOC**) separately from **Core B** (`vallum-tunnel`, `vallum-carrier`, `vallum-tokio` = **4,880 non-test SLOC**) and **Primitive C** (`sntrup761` = **3,089 non-test SLOC**).*

---

## 4. Explicitly Out of Scope

- **Upstream Tier-A cryptographic primitives:** `x25519-dalek`, `ed25519-dalek`, `falcon-rs`, `hqc-kem`, `ml-kem`, `slh-dsa`, `chacha20-blake3`, `sha2`, `sha3`, `blake3`, `argon2` (integration at `vallum-crypto-contract` IS in scope; upstream crate internals are not).
- **Phase 2 custom SDK primitives (`OriginSDK`):** `Ed41417`, native ChaCha20/Poly1305, `ChaCha20-DRBG`, Reed-Solomon sharding, `ORGB` v2 encrypted vaults, compressed containers.
- **Downstream product applications & web infrastructure:** `KidIkaros/vallum` (Linux TUN daemon, GUI/TUI, systemd, CLI), `KidIkaros/vallum-bastion` (SSH bastion CLI wrapper — beyond thin `vallum-tokio` framing), `KidIkaros/origin-cbom` (read-only scanner and `wingman.gold/cbom` service).

---

## 5. Priority Security Questions for Reviewers

1. **Dual-KDF Combiner Soundness (`0x0006` / `0x0007`):** Does `combine_shared_secrets_v2` (transcript + PK + ciphertext bound split-key PRF via `HKDF-SHA3-512 ⊕ HKDF-BLAKE3`) preserve IND-CCA security if any two of the three KEM legs are completely broken or if one KDF collapses, without length-extension or domain-collision ambiguity?
2. **RFC 9496 `decaf448` & `Suite 0x0007` Boundary:** Are canonical encoding checks, identity-point rejection, cofactor clearing, and secret `decaf448` public-key caching in `vallum-crypto-sdk` constant-time and free of malleability or small-subgroup leaks?
3. **`sntrup761` Constant-Time Optimization:** Did the deferred `i32` accumulation / sequential zip / active-prefix reciprocal changes in `src/pqc/ntru_prime/{rq,r3,mod}.rs` introduce secret-dependent branches, signed overflow edge cases, or break implicit CCA rejection?
4. **Hybrid Signature AND-Composition & Domain Separation:** Can a signature valid for standalone Ed25519/Ed448 or an alternate protocol context be replayed inside `HybridSig` / `HybridEd448Sig` when bound to `PeerIdentity` transcripts?
5. **Pre-KEM DoS & Epoch State Machine (`vallum-core` / `vallum-tunnel`):** Are `mac1`/`mac2` cookies and `PRE_TAG` guaranteed to run strictly before expensive KEM decapsulations, is `ReplayFilter` mutated strictly after committing AEAD tag verification, and can epoch transitions (`Session::advance` / `expire_previous` / `retire_previous`) leak old traffic keys or create `NonZeroU32` index collisions?
6. **Framing & Carrier Parsers (`vallum-carrier` / `vallum-core::wire`):** Are there any panic paths, integer overflows, amplification vectors, or OOM allocations in TLV decoding, UDP `segment` reassembly, `lwo` v2 masking, or HTTP/1.1 Upgrade handling?

---

## 6. Provided Evidence & Verification Artifacts

- **Specification & ADRs:** [`docs/SPEC.md`](SPEC.md), [`docs/adr/`](adr/)
- **Symbolic & Proof Notes:** [`docs/proof/tamarin.md`](proof/tamarin.md), [`docs/proof/tamarin/vallum.spthy`](proof/tamarin/vallum.spthy), [`docs/proof/tamarin/psk_tag.spthy`](proof/tamarin/psk_tag.spthy), [`docs/proof/`](proof/)
- **Frozen Cross-Suite KATs:** [`docs/vectors/v1.json`](vectors/v1.json) verified across all 6 shipped suites (`0x0001`–`0x0004`, `0x0006`, `0x0007`) + `OriginSDK` 100/100 official NIST `sntrup761` KAT vectors
- **Property-Based & Provider-Contract Suites:** `vallum-crypto-contract`, `wire_proptest.rs`, `identity_proptest.rs`, `carrier_proptest.rs`
- **Automated Supply-Chain Hygiene:** Zero `RUSTSEC` advisories (`cargo audit` clean on both repositories) and `#![forbid(unsafe_code)]` across the entire `vallum-protocol` workspace.

---

## 7. Expected Deliverables & Disclosure Terms

- Written report enumerating each finding with severity, preconditions, concrete PoC or failing test vector, affected file/line, and remediation recommendation.
- One follow-up fix-verification (retest) pass covering all Critical/High/Medium findings.
- Full audit report and fix commits will be published openly in both repositories upon remediation completion.

---

## 8. One-Command Verification

```bash
git clone --branch v0.1.1 https://github.com/KidIkaros/vallum-protocol.git
cd vallum-protocol
bash scripts/verify-audit-bundle.sh
```
