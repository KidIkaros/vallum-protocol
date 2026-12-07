# Vallum Protocol

**A hybrid post-quantum authenticated key exchange (AKE) and layer-3 cryptokey-routed tunnel protocol in pure safe Rust (`#![forbid(unsafe_code)]`).**

Vallum combines classical, lattice, and code-based cryptography behind a narrow cryptographic trait boundary and deterministic sans-IO state machines—so any transport or product can consume the protocol directly while auditors face a compact, deterministic core.

> **Audit posture:** Vallum Protocol has completed internal design review, symbolic formal verification of the handshake key schedule in Tamarin ([`docs/proof/tamarin.md`](docs/proof/tamarin.md)), and cryptographic contract verification (`vallum-crypto-contract`). **Neither this workspace nor `origin-crypto-sdk` has yet undergone an independent external security audit.** See [`SECURITY.md`](SECURITY.md) before using in production.

---

## Quick Start

### 1. Post-Quantum 1-to-1 Channel

```rust
use vallum_protocol::{Identity, Initiator, Responder, Suite};

let suite = Suite::preferred(); // 0x0006: X25519 + sntrup761 + HQC-128 (dual-KDF)
let alice = Identity::generate(&suite)?;
let bob = Identity::generate(&suite)?;

let (initiator, init_hello) = Initiator::start(suite, &alice, &bob.public())?;
let (responder, resp_hello) = Responder::accept(suite, &bob, &alice.public(), &init_hello)?;
let (mut alice_chan, init_conf) = initiator.finish(&alice, &resp_hello)?;
let mut bob_chan = responder.finish(&init_conf)?;

let wire = alice_chan.seal(b"post-quantum hello")?;
assert_eq!(bob_chan.open(&wire)?, b"post-quantum hello");
```

### 2. Layer-3 Sans-IO Tunnel (`Tunnel::builder`)

```rust
use vallum_protocol::{Identity, PeerConfig, Prefix, Suite, Tunnel};

let suite = Suite::preferred();
let alice = Identity::generate(&suite)?;
let bob = Identity::generate(&suite)?;

let mut tunnel = Tunnel::builder(suite, alice)
    .peer(
        PeerConfig::new("bob", bob.public())
            .with_allowed_ips(["10.0.0.2/32".parse::<Prefix>().unwrap()]),
    )
    .build()?;
```

See the runnable examples for complete flows:

```bash
cargo run --example handshake_channel -p vallum-protocol
cargo run --example in_memory_tunnel -p vallum-protocol
```

---

## Workspace & API Architecture

Consumers use the top-level **`vallum-protocol`** crate (facade) or drop down to its explicit **`low_level`** crates when embedding into a custom sans-IO event loop or supplying a custom `CryptoSuite` provider:

| Crate | Purpose | Dependencies |
|---|---|---|
| [`vallum-protocol`](crates/vallum-protocol) | **Primary consumer API** (`Suite`, `Identity`, `Initiator`/`Responder`/`Channel`, `Tunnel`, `carrier`, `low_level`) | Workspace crates + optional `getrandom` (`os-rng`) |
| [`vallum-crypto`](crates/vallum-crypto) | Dependency-free `CryptoSuite` trait boundary, redacting key types, protocol KDF/transcript framing | None (`std`-minimal) |
| [`vallum-crypto-sdk`](crates/vallum-crypto-sdk) | Adapter implementing `CryptoSuite` on `origin-crypto-sdk` (the *only* crate naming SDK types) | `vallum-crypto`, `origin-crypto-sdk` |
| [`vallum-crypto-contract`](crates/vallum-crypto-contract) | Byte-exact cryptographic & hybrid-signature tamper contract test suite | Dev/test verification |
| [`vallum-core`](crates/vallum-core) | Seeded-deterministic TLV wire parser, 3-message hybrid AKE, key schedule, shaping machines, replay guard | `vallum-crypto`, `ipnet` |
| [`vallum-tunnel`](crates/vallum-tunnel) | Multi-peer sans-IO `Device`, cryptokey routing, cookie admission, segmentation, stream & obfuscation carriers | `vallum-core`, `vallum-crypto`, `ipnet` |
| [`vallum-protocol-tests`](crates/vallum-protocol-tests) | In-memory two-host interop, ratchet, PSK, carrier, routing, and DoS amplification tests + Criterion benches | Dev/test verification |

---

## Cryptographic Suites & Cargo Features

| Suite ID | Variant (`vallum_protocol::Suite`) | KEM Legs | Feature Flag | Status |
|---|---|---|---|---|
| `0x0006` | `Suite::PostLatticeDual` | `X25519 + sntrup761 + HQC-128` (dual-KDF) | `hqc` *(default)* | **Preferred default** |
| `0x0004` | `Suite::PostLattice` | `X25519 + sntrup761 + HQC-128` | `hqc` *(default)* | Supported |
| `0x0003` | `Suite::TriHybrid` | `X25519 + sntrup761 + ML-KEM-768` | `ml-kem` *(default)* | Legacy tri-hybrid floor |
| `0x0002` | `Suite::X25519MlKem768` | `X25519 + ML-KEM-768` | `ml-kem` *(default)* | Legacy |
| `0x0001` | `Suite::X25519Sntrup761` | `X25519 + sntrup761` | Always compiled with `sdk` | Non-NIST fallback |

- Default features: `["sdk", "hqc", "ml-kem", "os-rng"]`
- Deterministic / custom-provider build (`--no-default-features`): excludes `origin-crypto-sdk` and `getrandom`; callers implement `CryptoSuite` and drive `start_deterministic` / `TunnelBuilder::build_sans_io`.

---

## Specification, Proofs & ADRs

- **Wire & State-Machine Spec:** [`docs/SPEC.md`](docs/SPEC.md)
- **Tamarin Formal Models:** [`docs/proof/tamarin.md`](docs/proof/tamarin.md) & [`docs/proof/tamarin/`](docs/proof/tamarin/)
- **Security Proofs & Analyses:** [`docs/proof/eck-pfs-psk.md`](docs/proof/eck-pfs-psk.md), [`docs/proof/hybrid-identity.md`](docs/proof/hybrid-identity.md), [`docs/proof/committing-aead-multikey.md`](docs/proof/committing-aead-multikey.md), [`docs/proof/ratchet-pcs.md`](docs/proof/ratchet-pcs.md), [`docs/proof/traffic-shaping.md`](docs/proof/traffic-shaping.md), [`docs/proof/segment.md`](docs/proof/segment.md)
- **Protocol ADRs:** [`docs/adr/README.md`](docs/adr/README.md) (starting with [ADR-0059](docs/adr/0059-vallum-is-the-protocol-the-vpn-is-a-product.md))

---

## Verification

Run the full local gate (format check, strict Clippy, workspace unit/integration tests, doc tests, rustdoc with `-D warnings`, feature matrix, and examples):

```bash
bash scripts/verify.sh
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
