# External Audit Scope (`vallum-protocol` v0.5.0)

This document defines the code, cryptographic assumptions, fail-closed security invariants, formal artifacts, measured SLOC scope, and verification commands for an independent security audit of **`vallum-protocol`** (`v0.5.0` @ `dcffe09`) paired with **`origin-crypto-sdk`** (`v0.19.0` @ `c9e5c00355f336de3e3de368430e6a5aaef93082`).

For the complete two-repository Phase 1 Request for Proposal / scoping brief (including high-priority attack questions and out-of-scope boundaries), see [`docs/AUDITOR_RFP.md`](docs/AUDITOR_RFP.md) and [`OriginSDK/AUDIT_PACKAGE.md`](https://github.com/KidIkaros/OriginSDK/blob/v0.19.0/AUDIT_PACKAGE.md).

> **Re-scope note (2026-12-12):** this target supersedes the original `v0.1.1` / `v0.14.1` pins. The intervening releases added the `vallum-reach` enrolment and path-validation crate (in scope, P0), the consent/anti-amplification machinery in `vallum-tunnel`, and — via ADR-0071 — migrated the Falcon leg of every hybrid signature to the FN-DSA fixed-size padded format (falcon-rs 0.4, the c-fn-dsa / draft FIPS 206 line) with hqc-kem tracking the post-v5.0.0 reference. Auditing the corrected primitives is the point of the re-scope: the originally pinned Falcon integration is superseded upstream.

---

## 1. Workspace Safety & Boundary Posture

- **Workspace-wide `#![forbid(unsafe_code)]`**: enforced across every workspace crate in root `Cargo.toml`.
- **`broken_intra_doc_links = "deny"`**, `missing_debug_implementations = "warn"`, `clippy::unwrap_used = "warn"`, and `clippy::expect_used = "warn"`.
- **Zero-dependency cryptographic boundary**: `vallum-crypto` has zero external dependencies; `vallum-core` depends **only** on `vallum-crypto`.
- **Runtime & async isolation**: `tokio` lives exclusively in the separate edge crate `vallum-tokio`; `vallum-protocol`, `vallum-reach`, `vallum-tunnel`, `vallum-carrier`, `vallum-core`, and `vallum-crypto` contain zero async runtime dependencies (`--no-default-features` compiles only `vallum-crypto`, `vallum-core`, and `std`).
- **No `serde` in protocol crates**: parsing and wire serialization in `vallum-core`, `vallum-reach`, and `vallum-carrier` use explicit big-endian TLV/frame decoders with hard upper bounds (`MAX_HANDSHAKE_MESSAGE`, `MAX_DATA_MESSAGE`, `MAX_FRAME`, `MAX_REACH_MSG`).

---

## 2. In-Scope Crates

| Crate | Path | Non-Test SLOC (Total Lines) | Audit Focus |
|---|---|---|---|
| `vallum-crypto` | `crates/vallum-crypto` | 752 (768) | `CryptoSuite` & `Randomness` traits, opaque redacting key newtypes, transcript/KDF length-prefixed framing (`frame`), KEM/AEAD/KDF/signature error types. |
| `vallum-core` | `crates/vallum-core` | 6,822 (8,046) | Seeded-deterministic 3-message AKE (`handshake`), MEX encapsulation randomness binding, op-A admission/response tags, key schedule & epoch confirmation, committing AEAD data plane (`data`), 2048-bit sliding-window replay filter (`replay`), `Session` epoch lifecycle, hybrid identity verification & `vallum1:` codec (`identity`), TLV wire codec (`wire`), timing state machine (`timer`), `Tai64n` anti-replay guard (`timestamp`), traffic-shaping state machines (`shaping`). |
| `vallum-crypto-sdk` | `crates/vallum-crypto-sdk` | 955 (955) | Single adapter crate mapping `Suite` (`0x0001`–`0x0004`, `0x0006`, preferred `0x0007`, rejecting `0x0005`) to `origin-crypto-sdk` `v0.19.0` primitives; hybrid `Ed25519 + Falcon-1024` (`0x0001`–`0x0006`) and `Ed448 + Falcon-1024` (`0x0007`) AND-verification — the Falcon leg now FN-DSA fixed-size padded 1,280 B per ADR-0071 — dual-KDF combiner (`0x0006`, `0x0007`). |
| `vallum-reach` | `crates/vallum-reach` | 5,804 (9,085) | **Enrolment root of trust and path validation.** VRC3 3-message ephemeral hybrid PQ-KEM + CPace-decaf448/SHAKE-256 pairing state machine (`exchange`), human-verifiable pairing phrases (`phrase`), rendezvous mailbox client (`mailbox`), path-capability model (`capability`, `path`), consent challenge/response and echo machinery (`probe`, `consent_driver`), validation checklist (`checklist`), migration commit and burst budgets (`migration`, `migration_driver`), freshness/revalidation (`freshness`), selected-path scoring (`selected`), sans-IO driver composition (`driver`). |
| `vallum-tunnel` | `crates/vallum-tunnel` | 3,151 (4,675) | Multi-peer sans-IO state machine (`Device`), L3 cryptokey routing (`Prefix`, `AllowedIps`), handshake cookie admission (`cookie`), consent sustainability & revalidation triggers, handshake round-trip endpoint evidence (ADR-0069), passive re-init reflection gate (ADR-0070), `ConfigError` mutation safety. |
| `vallum-carrier` | `crates/vallum-carrier` | 1,613 (2,832) | Pure buffer/stream framing & obfuscation codecs: UDP `segment` reassembly caps, `stream` 2-byte length prefix & HTTP/1.1 Upgrade prelude, `lwo` v2 masking/jitter, `ss` Shadowsocks AEAD envelope. |
| `vallum-protocol` | `crates/vallum-protocol` | 1,281 (1,281) | Public facade (`Channel`, `Initiator`, `Responder`, `HandshakeConfig`, `HostRuntime`, `SystemClock`, `OsRng`, `sans_io`), error classification (`Error::code()`), OS entropy/clock error propagation. |
| `vallum-tokio` | `crates/vallum-tokio` | 923 (923) | Thin async transport adapter (`VallumStream`, `PendingAccept`, `StreamError`), `PeerVerifier`/`PinVerifier` trust seam with `dial`/`accept`, `AcceptGate` inbound concurrency caps, handshake read deadlines (slowloris defense). |
| **Total `vallum-protocol`** | **8 crates (`crates/*/src`)** | **21,301 (28,565)** | Paired with 6,001 non-test SLOC in `OriginSDK v0.19.0` (4,264 SLOC combiners/`decaf448`/hybrid sigs + 1,737 SLOC `sntrup761`). |

---

## 3. Explicitly Out of Scope

- **Upstream cryptographic primitive implementations** inside `origin-crypto-sdk` (X25519, decaf448, sntrup761, ML-KEM-768, HQC-128, Ed25519, Ed448, Falcon-1024/FN-DSA, ChaCha20-BLAKE3, SHA3, HKDF); audited separately at the provider boundary (`vallum-crypto-contract`).
- **Experimental feature-gated upstream constructions** that the `v0.19.0` pin does not enable in Vallum's build: FAEST-128s/f VOLE-in-the-head signatures, SLH-DSA category-3/5 parameter sets and their hybrids, the `atomguard` provenance ports. None of these compile into Vallum's consumed surface.
- **Downstream VPN product daemon** in the separate `vallum` repository (TUN/Wintun device drivers, OS routing tables, CLI, TUI, systemd integration, endpoint NAT traversal policies).
- **`vallum-demo` and `vallum-protocol-tests`** workspace crates: demonstration and test harnesses only, no production surface.

---

## 4. Security Properties & Invariants to Verify

1. **Hybrid AND-Security (KEM & Signatures):**
   - Key combiners mix all configured KEM shared secrets into the salt-bound transcript root (`ROOT`), so breaking one KEM leg does not collapse session confidentiality.
   - `PeerIdentity::signing` is purely local policy (never negotiated on the wire): if configured, both classical (`Ed25519` for `0x0001`–`0x0006`, `Ed448` for `0x0007`) and `Falcon-1024` signatures over `(domain, suite_id, identity_key, TR)` must verify (`vallum-crypto-contract` pins single-half tamper rejection).
   - The Falcon leg is the FN-DSA fixed-size padded format (1,280 B) — wrong-length and legacy-format inputs must be refused at decode, never coerced (ADR-0071).
2. **Enrolment & Pairing (new since the v0.1.1 pin):**
   - The VRC3 reach exchange is a CPace-decaf448/SHAKE-256 PAKE composed with ephemeral hybrid PQ-KEM authentication: a passive or active observer of the rendezvous mailbox must not be able to recover the pairing phrase or impersonate either party, and offline dictionary resistance rests on the CPace mapping, not on the phrase entropy alone.
   - Pairing-completion evidence (confirmation sparks) must bind the exact transcript of the exchange that produced them.
3. **Pre-Decapsulation DoS & Replay Protections:**
   - `mac1` / `mac2` cookie verification runs before any responder KEM decapsulation (`vallum-tunnel`).
   - `PRE_TAG` (keyed by op-A) authenticates `RespHello` on the initiator before decapsulating `EPHEMERAL_CT` / `STATIC_CT`.
   - `ReplayFilter` updates strictly **after** `aead_open` succeeds, preventing off-path window poisoning.
4. **Consent, Migration & Anti-Amplification (new since the v0.1.1 pin):**
   - The echo responder answers consent challenges only on the exact validated tuple, within per-tuple/session count caps (active-path renewal exempted per ADR-0068), 20 ms spacing, and a three-times-received byte budget — no amplification oracle under spoofed-source floods (ADR-0070 regression test pins the device-wide re-init gate bound).
   - A handshake completing on an unchallenged tuple must **not** commit the responder's endpoint; only a round-trip to the challenged tuple is endpoint evidence (ADR-0069).
   - Migration commits reset burst budgets; expiry is recoverable only by same-tuple revalidation with fresh unpredictable transactions (ADR-0068).
5. **Key Hygiene, Epochs, and Indices:**
   - Ephemeral and superseded keys are scrubbed on drop/retirement; `NonZeroU32` session indices prevent zero-index confusion; forward secrecy advances only via fresh 3-message handshakes (`Session::advance`), never symmetric chaining.
   - `vallum-protocol` OS adapters (`OsRng`, `SystemClock`) never call `std::process::abort()` and never silently return `Tai64n::ZERO` on clock failure (`Error::Entropy`, `Error::Clock`).
6. **Obfuscation & Parser Boundedness:**
   - `wire::Message::parse`, `PeerIdentity::from_public_line`, `FrameReader`, and `Segments` enforce bounded allocations and never panic on arbitrary byte inputs (fuzzed via `proptest`).

---

## 5. Formal Proofs, Contracts & Known Answer Tests

- **Specification:** [`docs/SPEC.md`](docs/SPEC.md)
- **Decision Record:** [`docs/adr/`](docs/adr/) — 71 ADRs including the suite freeze (ADR-0054) and its FN-DSA amendment (ADR-0071)
- **Tamarin Symbolic Models:** [`docs/proof/tamarin.md`](docs/proof/tamarin.md), [`docs/proof/tamarin/vallum.spthy`](docs/proof/tamarin/vallum.spthy), [`docs/proof/tamarin/psk_tag.spthy`](docs/proof/tamarin/psk_tag.spthy)
- **Mathematical Proof Notes:** [`docs/proof/`](docs/proof/) (`eck-pfs-psk.md`, `hybrid-identity.md`, `committing-aead-multikey.md`, `ratchet-pcs.md`, `resp-tag.md`, `segment.md`, `traffic-shaping.md`, `transport.md`, `constant-time.md`)
- **Cryptographic Provider Contract:** `crates/vallum-crypto-contract`
- **Frozen JSON Test Vectors (format v2):** [`docs/vectors/v1.json`](docs/vectors/v1.json) verified by `crates/vallum-protocol-tests/tests/vectors.rs` across all 6 shipped suites (`0x0001`, `0x0002`, `0x0003`, `0x0004`, `0x0006`, `0x0007`) — unsigned exchanges byte-exact, signing-bearing surface covered by deterministic-field freezing plus exact length pins and live relational assertions (the nonce-randomized signature bytes are unfreezable by design)
- **Property-Based Tests (`proptest`):**
  - `crates/vallum-core/tests/wire_proptest.rs`
  - `crates/vallum-core/tests/identity_proptest.rs`
  - `crates/vallum-carrier/tests/carrier_proptest.rs`

---

## 6. Verification Reproduction

Run the complete local verification and frozen-snapshot audit bundle check:

```bash
bash scripts/verify-audit-bundle.sh
```

Or run only the workspace compile/test matrix via `bash scripts/verify.sh`. This checks formatting, `-D warnings` Clippy, all workspace unit/integration/proptest/KAT suites, doctests, strict rustdoc (`RUSTDOCFLAGS="-D warnings"`), minimum `--no-default-features` and feature-matrix builds for `vallum-crypto-sdk`, `vallum-protocol`, and `vallum-tokio`, runnable examples, `cargo audit`, and SHA-256 fingerprints for frozen audit artifacts.
