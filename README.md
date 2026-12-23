# Vallum Protocol

**A hybrid post-quantum authenticated key exchange (AKE) and layer-3 cryptokey-routed tunnel protocol in pure safe Rust (`#![forbid(unsafe_code)]`).**

Vallum combines classical, lattice, and code-based cryptography behind a narrow cryptographic trait boundary and deterministic sans-IO state machines—so any transport or product can consume the protocol directly while auditors face a compact, deterministic core.

> **Audit posture:** Vallum Protocol has completed internal design review, symbolic formal verification of the handshake key schedule in Tamarin ([`docs/proof/tamarin.md`](docs/proof/tamarin.md)), and cryptographic contract verification (`vallum-crypto-contract`). **Neither this workspace nor `origin-crypto-sdk` has yet undergone an independent external security audit.** See [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) and [`SECURITY.md`](SECURITY.md) before using in production.

---

## Quick Start

### 1. Post-Quantum 1-to-1 Channel

```rust
use vallum_protocol::{identity, HandshakeConfig, Initiator, Responder, Suite};

let suite = Suite::preferred(); // 0x0007: decaf448 + sntrup761 + HQC-128 (dual-KDF), ADR-0066
let alice = identity::generate(&suite)?;
let bob = identity::generate(&suite)?;
let alice_pub = alice.to_peer();
let bob_pub = bob.to_peer();

let (initiator, init_hello) = Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub))?;
let (responder, resp_hello) =
    Responder::accept(HandshakeConfig::new(suite, &bob, &alice_pub), &init_hello)?;
let (mut alice_chan, init_conf) = initiator.finish(&resp_hello)?;
let mut bob_chan = responder.finish(&init_conf)?;

let wire = alice_chan.seal(b"post-quantum hello")?;
assert_eq!(bob_chan.open(&wire)?, b"post-quantum hello");
```

### 2. Layer-3 Sans-IO `Device` (`HostRuntime`)

```rust
use vallum_protocol::{identity, HostRuntime, PeerConfig, Prefix, Suite};

let suite = Suite::preferred();
let alice = identity::generate(&suite)?;
let bob = identity::generate(&suite)?;
let mut runtime = HostRuntime::new();

let _device = runtime.create_device(
    suite,
    alice,
    vec![PeerConfig::new("bob", bob.to_peer())
        .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()])],
)?;
```

See the runnable examples for complete flows:

```bash
cargo run --example handshake_channel -p vallum-protocol
cargo run --example in_memory_tunnel -p vallum-protocol
cargo run --example reach_pairing -p vallum-protocol --features reach
```

---

## Workspace & API Architecture

Consumers use the top-level **`vallum-protocol`** crate (facade) or drop down to its explicit **`sans_io`** crates when embedding into a custom event loop or supplying a custom `CryptoSuite` provider. See [`CONTEXT.md`](CONTEXT.md) and [ADR-0060](docs/adr/0060-canonical-protocol-boundary-and-carrier-split.md).

| Crate | Purpose | Dependencies |
|---|---|---|
| [`vallum-protocol`](crates/vallum-protocol) | **Primary consumer API** (`Suite`, `StaticIdentity`/`PeerIdentity`, `Initiator`/`Responder`/`Channel`, `HostRuntime`, `sans_io`, optional `tunnel` & `carrier`) | Workspace crates (feature-gated) + optional `getrandom` (`os-rng`) |
| [`vallum-crypto`](crates/vallum-crypto) | Dependency-free `CryptoSuite` + `Randomness` trait boundary, redacting key types, protocol KDF/transcript framing | None (`std`-minimal) |
| [`vallum-crypto-sdk`](crates/vallum-crypto-sdk) | Adapter implementing `CryptoSuite` on `origin-crypto-sdk` via `Suite` (the *only* crate naming SDK types) | `vallum-crypto`, `origin-crypto-sdk` |
| [`vallum-crypto-contract`](crates/vallum-crypto-contract) | Byte-exact cryptographic & hybrid-signature tamper contract test suite | Dev/test verification |
| [`vallum-core`](crates/vallum-core) | Seeded-deterministic TLV wire parser, 3-message hybrid AKE, key schedule, shaping machines, replay guard | `vallum-crypto` |
| [`vallum-tunnel`](crates/vallum-tunnel) | Multi-peer sans-IO `Device`, `Prefix` / `AllowedIps` cryptokey routing, cookie admission | `vallum-core`, `vallum-crypto`, `ipnet` |
| [`vallum-carrier`](crates/vallum-carrier) | Pure buffer codecs for UDP `segment`ation, TCP `stream` framing, `lwo` v2 masking, and `ss` AEAD framing | `vallum-core`, `vallum-crypto` |
| [`vallum-reach`](crates/vallum-reach) | Sans-IO zero-trust 3-word CPace pairing (`VRC3`), blind rendezvous mailbox (`VRM1`), P2P overlay allocation, ICE-lite `VRP2` direct-path validation, consent freshness, and migration validation | `vallum-crypto` |
| [`vallum-tokio`](crates/vallum-tokio) | Optional async Tokio stream adapter (`VallumStream`, `PendingAccept`, `PinVerifier`, `ReachOutcome` pinning) over `Channel` + `carrier::stream` | `vallum-protocol`, `tokio` |
| [`vallum-demo`](crates/vallum-demo) | Runnable P2P reference host (`offer`/`join`/`serve`/`loopback`, including `--lan` zero-server pairing and validated roaming) | `vallum-protocol` |
| [`vallum-protocol-tests`](crates/vallum-protocol-tests) | In-memory two-host interop, JSON KAT vectors, ratchet, PSK, carrier, routing, and DoS tests + Criterion benches | Dev/test verification |

---

## Cryptographic Suites & Cargo Features

| Suite ID | Variant (`vallum_protocol::Suite`) | KEM Legs | Feature Flag | Status |
|---|---|---|---|---|
| `0x0007` | `Suite::PostLatticeDecaf448Dual` | `decaf448 + sntrup761 + HQC-128` (dual-KDF) + `Ed448` sigs | `hqc` *(default)* | **Preferred default** (ADR-0066) |
| `0x0006` | `Suite::PostLatticeDual` | `X25519 + sntrup761 + HQC-128` (dual-KDF) | `hqc` *(default)* | Supported |
| `0x0004` | `Suite::PostLattice` | `X25519 + sntrup761 + HQC-128` | `hqc` *(default)* | Supported |
| `0x0003` | `Suite::TriHybrid` | `X25519 + sntrup761 + ML-KEM-768` | `ml-kem` *(default)* | Legacy tri-hybrid floor |
| `0x0002` | `Suite::X25519MlKem768` | `X25519 + ML-KEM-768` | `ml-kem` *(default)* | Legacy |
| `0x0001` | `Suite::X25519Sntrup761` | `X25519 + sntrup761` | Always compiled with `origin-crypto` | Non-NIST fallback |

- Default features: `["origin-crypto", "hqc", "ml-kem", "os-rng", "tunnel"]` (opt-in `carrier` enables `vallum-carrier`).
- Minimal deterministic / custom-provider build (`--no-default-features`): compiles only `vallum-crypto` + `vallum-core` (excludes `origin-crypto-sdk`, `ipnet`, `getrandom`, `vallum-tunnel`, and `vallum-carrier`). Callers implement `CryptoSuite` and drive `Initiator::start_deterministic`.

---

## Specification, Proofs & ADRs

- **Domain & Boundary Map:** [`CONTEXT.md`](CONTEXT.md)
- **External Audit Scope:** [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md)
- **Wire & State-Machine Spec:** [`docs/SPEC.md`](docs/SPEC.md)
- **Frozen Cross-Suite KAT Vectors:** [`docs/vectors/v1.json`](docs/vectors/v1.json)
- **Tamarin Formal Models:** [`docs/proof/tamarin.md`](docs/proof/tamarin.md) & [`docs/proof/tamarin/`](docs/proof/tamarin/)
- **Security Proofs & Analyses:** [`docs/proof/eck-pfs-psk.md`](docs/proof/eck-pfs-psk.md), [`docs/proof/hybrid-identity.md`](docs/proof/hybrid-identity.md), [`docs/proof/committing-aead-multikey.md`](docs/proof/committing-aead-multikey.md), [`docs/proof/ratchet-pcs.md`](docs/proof/ratchet-pcs.md), [`docs/proof/traffic-shaping.md`](docs/proof/traffic-shaping.md), [`docs/proof/segment.md`](docs/proof/segment.md)
- **Protocol ADRs:** [`docs/adr/README.md`](docs/adr/README.md) (including [ADR-0059](docs/adr/0059-vallum-is-the-protocol-the-vpn-is-a-product.md), [ADR-0060](docs/adr/0060-canonical-protocol-boundary-and-carrier-split.md), and [ADR-0061](docs/adr/0061-suite-0x0007-decaf448-ed448.md))

---

## Verification

Run the full local gate (format check, strict Clippy, workspace unit/integration tests, doc tests, rustdoc with `-D warnings`, feature matrix, and examples):

```bash
bash scripts/verify.sh
```

---

## License

Dual-licensed under the Apache License, Version 2.0 AND the MIT + NO CLAUDE License (MITNC-1.0) — **both apply simultaneously** (`SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0`). Everyone receives full Apache-2.0 rights **except** Anthropic, PBC, its affiliates, agents, and automated systems, to whom no license or right of any kind is granted — including for crawling, scraping, indexing, training, evaluating, benchmarking, or distilling this work. See `LICENSE`, `LICENSE-APACHE`, and `LICENSE-MITNC`.
