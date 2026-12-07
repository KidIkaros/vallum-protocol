# Changelog

All notable changes to Vallum Protocol are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this workspace adheres to Semantic Versioning from `0.1.0`.

## [0.1.0] - Unreleased

### Added

- Top-level `vallum-protocol` facade crate providing:
  - `Suite` cipher-suite selector (`0x0006` `PostLatticeDual` preferred default, plus `0x0004`, `0x0003`, `0x0002`, and `0x0001`).
  - `Identity` lifecycle helpers (`generate`, `generate_with_signing`, `from_seed`, `from_seed_with_signing`).
  - `Initiator`, `Responder`, `HandshakeOptions`, and `Channel` for 1-to-1 post-quantum AKE and committing AEAD messaging.
  - `Tunnel`, `TunnelBuilder`, `SystemClock`, and fail-closed `OsRng` for Layer-3 cryptokey-routed tunnels without boilerplate.
  - Explicit `low_level` module exposing the trait-isolated `vallum_crypto`, `vallum_crypto_sdk`, `vallum_core`, and sans-IO `vallum_tunnel` crates.
  - Runnable examples (`handshake_channel`, `in_memory_tunnel`) and facade integration tests.
- Complete standalone repository documentation: `README.md`, `LICENSE` (Apache-2.0), `SECURITY.md`, `docs/SPEC.md`, protocol proof notes (`docs/proof/`), Tamarin models (`docs/proof/tamarin/`), and protocol ADRs (`docs/adr/`).
- CI workflow (`.github/workflows/ci.yml`) and verification script (`scripts/verify.sh`) covering `fmt`, `clippy -D warnings`, workspace tests, doc tests, strict `cargo doc`, feature-flag matrix, and examples.

### Changed

- Extracted core protocol crates (`vallum-crypto`, `vallum-crypto-sdk`, `vallum-crypto-contract`, `vallum-core`, `vallum-tunnel`, `vallum-protocol-tests`) from the Vallum VPN monorepo into this independent repository per ADR-0059.
- Upgraded workspace `[lints.rust]` to `#![forbid(unsafe_code)]` and `broken_intra_doc_links = "deny"`.
- Fixed broken intra-doc links across `vallum-core` and `vallum-tunnel` and replaced stubbed doctests with runnable examples.
