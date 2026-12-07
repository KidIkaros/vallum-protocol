# External Audit Scope (`vallum-protocol` v0.1.1)

This document defines the code, cryptographic assumptions, fail-closed security invariants, formal artifacts, measured SLOC scope, and verification commands for an independent security audit of **`vallum-protocol`** (`v0.1.1`) paired with **`origin-crypto-sdk`** (`v0.14.1` @ `efd4e2f`).

For the complete two-repository Phase 1 Request for Proposal / scoping brief (including high-priority attack questions and out-of-scope boundaries), see [`docs/AUDITOR_RFP.md`](docs/AUDITOR_RFP.md) and [`OriginSDK/AUDIT_PACKAGE.md`](https://github.com/KidIkaros/OriginSDK/blob/v0.14.1/AUDIT_PACKAGE.md).

---

## 1. Workspace Safety & Boundary Posture

- **Workspace-wide `#![forbid(unsafe_code)]`**: enforced across every workspace crate in root `Cargo.toml`.
- **`broken_intra_doc_links = "deny"`**, `missing_debug_implementations = "warn"`, `clippy::unwrap_used = "warn"`, and `clippy::expect_used = "warn"`.
- **Zero-dependency cryptographic boundary**: `vallum-crypto` has zero external dependencies; `vallum-core` depends **only** on `vallum-crypto`.
- **Runtime & async isolation**: `tokio` lives exclusively in the separate edge crate `vallum-tokio`; `vallum-protocol`, `vallum-tunnel`, `vallum-carrier`, `vallum-core`, and `vallum-crypto` contain zero async runtime dependencies (`--no-default-features` compiles only `vallum-crypto`, `vallum-core`, and `std`).
- **No `serde` in protocol crates**: parsing and wire serialization in `vallum-core` and `vallum-carrier` use explicit big-endian TLV/frame decoders with hard upper bounds (`MAX_HANDSHAKE_MESSAGE`, `MAX_DATA_MESSAGE`, `MAX_FRAME`).

---

## 2. In-Scope Crates

| Crate | Path | Non-Test SLOC (Total Lines) | Audit Focus |
|---|---|---|---|
| `vallum-crypto` | `crates/vallum-crypto` | 665 (681) | `CryptoSuite` & `Randomness` traits, opaque redacting key newtypes, transcript/KDF length-prefixed framing (`frame`), KEM/AEAD/KDF/signature error types. |
| `vallum-core` | `crates/vallum-core` | 6,676 (7,859) | Seeded-deterministic 3-message AKE (`handshake`), MEX encapsulation randomness binding, op-A admission/response tags, key schedule & epoch confirmation, committing AEAD data plane (`data`), 2048-bit sliding-window replay filter (`replay`), `Session` epoch lifecycle, hybrid identity verification & `vallum1:` codec (`identity`), TLV wire codec (`wire`), timing state machine (`timer`), `Tai64n` anti-replay guard (`timestamp`), traffic-shaping state machines (`shaping`). |
| `vallum-crypto-sdk` | `crates/vallum-crypto-sdk` | 896 (896) | Single adapter crate mapping `Suite` (`0x0001`–`0x0004`, `0x0006`, opt-in `0x0007`, rejecting `0x0005`) to `origin-crypto-sdk` `v0.14.1` primitives; hybrid `Ed25519 + Falcon-1024` (`0x0001`–`0x0006`) and `Ed448 + Falcon-1024` (`0x0007`) AND-verification, dual-KDF combiner (`0x0006`, `0x0007`). |
| `vallum-tunnel` | `crates/vallum-tunnel` | 2,710 (3,709) | Multi-peer sans-IO state machine (`Device`), L3 cryptokey routing (`Prefix`, `AllowedIps`), handshake cookie admission (`cookie`), `ConfigError` mutation safety. |
| `vallum-carrier` | `crates/vallum-carrier` | 1,613 (2,832) | Pure buffer/stream framing & obfuscation codecs: UDP `segment` reassembly caps, `stream` 2-byte length prefix & HTTP/1.1 Upgrade prelude, `lwo` v2 masking/jitter, `ss` Shadowsocks AEAD envelope. |
| `vallum-protocol` | `crates/vallum-protocol` | 1,254 (1,254) | Public facade (`Channel`, `Initiator`, `Responder`, `HandshakeConfig`, `HostRuntime`, `SystemClock`, `OsRng`, `sans_io`), error classification (`Error::code()`), OS entropy/clock error propagation. |
| `vallum-tokio` | `crates/vallum-tokio` | 557 (557) | Thin async transport adapter (`VallumStream`, `PendingAccept`, `StreamError`) composing `Channel` + `vallum_protocol::carrier::stream` (`AsyncRead`/`AsyncWrite` chunking, EOF boundary checks). |
| **Total `vallum-protocol`** | **7 crates (`crates/*/src`)** | **14,371 (17,788)** | Paired with 6,528 non-test SLOC in `OriginSDK v0.14.1` (3,439 SLOC combiners/`decaf448`/hybrid sigs + 3,089 SLOC `sntrup761`). |

---

## 3. Explicitly Out of Scope

- **Upstream cryptographic primitive implementations** inside `origin-crypto-sdk` (X25519, decaf448, sntrup761, ML-KEM-768, HQC-128, Ed25519, Ed448, Falcon-1024, ChaCha20-BLAKE3, SHA3, HKDF); audited separately at the provider boundary (`vallum-crypto-contract`).
- **Downstream VPN product daemon** in the separate `vallum` repository (TUN/Wintun device drivers, OS routing tables, CLI, TUI, systemd integration, endpoint NAT traversal policies).

---

## 4. Security Properties & Invariants to Verify

1. **Hybrid AND-Security (KEM & Signatures):**
   - Key combiners mix all configured KEM shared secrets into the salt-bound transcript root (`ROOT`), so breaking one KEM leg does not collapse session confidentiality.
   - `PeerIdentity::signing` is purely local policy (never negotiated on the wire): if configured, both classical (`Ed25519` for `0x0001`–`0x0006`, `Ed448` for `0x0007`) and `Falcon-1024` signatures over `(domain, suite_id, identity_key, TR)` must verify (`vallum-crypto-contract` pins single-half tamper rejection).
2. **Pre-Decapsulation DoS & Replay Protections:**
   - `mac1` / `mac2` cookie verification runs before any responder KEM decapsulation (`vallum-tunnel`).
   - `PRE_TAG` (keyed by op-A) authenticates `RespHello` on the initiator before decapsulating `EPHEMERAL_CT` / `STATIC_CT`.
   - `ReplayFilter` updates strictly **after** `aead_open` succeeds, preventing off-path window poisoning.
3. **Key Hygiene, Epochs, and Indices:**
   - Ephemeral and superseded keys are scrubbed on drop/retirement; `NonZeroU32` session indices prevent zero-index confusion; forward secrecy advances only via fresh 3-message handshakes (`Session::advance`), never symmetric chaining.
   - `vallum-protocol` OS adapters (`OsRng`, `SystemClock`) never call `std::process::abort()` and never silently return `Tai64n::ZERO` on clock failure (`Error::Entropy`, `Error::Clock`).
4. **Obfuscation & Parser Boundedness:**
   - `wire::Message::parse`, `PeerIdentity::from_public_line`, `FrameReader`, and `Segments` enforce bounded allocations and never panic on arbitrary byte inputs (fuzzed via `proptest`).

---

## 5. Formal Proofs, Contracts & Known Answer Tests

- **Specification:** [`docs/SPEC.md`](docs/SPEC.md)
- **Tamarin Symbolic Models:** [`docs/proof/tamarin.md`](docs/proof/tamarin.md), [`docs/proof/tamarin/vallum.spthy`](docs/proof/tamarin/vallum.spthy), [`docs/proof/tamarin/psk_tag.spthy`](docs/proof/tamarin/psk_tag.spthy)
- **Mathematical Proof Notes:** [`docs/proof/`](docs/proof/) (`eck-pfs-psk.md`, `hybrid-identity.md`, `committing-aead-multikey.md`, `ratchet-pcs.md`, `resp-tag.md`, `segment.md`, `traffic-shaping.md`, `transport.md`, `constant-time.md`)
- **Cryptographic Provider Contract:** `crates/vallum-crypto-contract`
- **Frozen JSON Test Vectors:** [`docs/vectors/v1.json`](docs/vectors/v1.json) verified by `crates/vallum-protocol-tests/tests/vectors.rs` across all 6 shipped suites (`0x0001`, `0x0002`, `0x0003`, `0x0004`, `0x0006`, `0x0007`)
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
