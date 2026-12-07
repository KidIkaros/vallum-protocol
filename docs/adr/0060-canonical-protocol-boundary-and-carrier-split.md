# ADR-0060: Canonical Protocol Boundary and Carrier Split

**Date**: 2026-12-07
**Status**: accepted
**Deciders**: operator (Ikaaros) + agent
**Builds on**: [ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md)

## Context

The initial `vallum-protocol` facade pass wrapped existing internal crate seams instead of resolving them, introducing twin vocabularies (`Suite`/`SdkSuite`, `Identity`/`StaticIdentity`, `Tunnel`/`Device`), keeping `ipnet` inside `vallum-core`, bundling DPI/stream carriers (`segment`, `stream`, `lwo`, `ss`) inside `vallum-tunnel`, hard-coding `SystemClock`/`OsRng` inside a stateful `Tunnel` object, and aborting the process from a library RNG helper.

## Decision

1. **Clean crate DAG (`Randomness`, `Prefix`, `vallum-carrier`):**
   - Move `Randomness` into `vallum-crypto` (keeping `vallum-crypto` dependency-free) so `vallum-tunnel` and `vallum-carrier` share the same trait without coupling to each other.
   - Move `Prefix` and `ipnet` out of `vallum-core` into `vallum-tunnel` so `vallum-core` depends strictly on `vallum-crypto`.
   - Extract `segment`, `stream`, `lwo`, and `ss` from `vallum-tunnel` into `vallum-carrier`, depending only on `vallum-crypto` and `vallum-core`.
2. **One canonical vocabulary (zero twin types):**
   - Replace `SdkSuite` in `vallum-crypto-sdk` with `pub enum Suite` implementing `CryptoSuite`, and re-export it directly from `vallum-protocol`.
   - Delete the `Identity` wrapper; use `StaticIdentity` and `PeerIdentity` directly, with `identity::generate` / `identity::generate_with_signing` free functions under `os-rng`.
   - Delete the stateful `Tunnel` and `TunnelBuilder` wrappers; expose pure sans-IO `Device` (with `Device::local_identity()`) alongside a thin edge `HostRuntime` adapter.
3. **Lean feature-gated facade (`vallum-protocol`):**
   - Rename `sdk` to `origin-crypto` so its purpose (opting in/out of `origin-crypto-sdk`) is explicit.
   - Feature-gate `origin-crypto` (`hqc`, `ml-kem`), `os-rng`, `tunnel`, and `carrier`. Default features are `["origin-crypto", "hqc", "ml-kem", "os-rng", "tunnel"]`.
   - `--no-default-features` compiles only `vallum-crypto` and `vallum-core` (no `origin-crypto-sdk`, `ipnet`, `getrandom`, `vallum-tunnel`, or `vallum-carrier`).
   - Move underlying crate re-exports under `vallum_protocol::sans_io` and keep root/`prelude` focused on the high-level API.
4. **Fallible OS edge helpers & pure sans-IO core:**
   - High-level OS entropy and clock helpers return `Result<_, Error>` (`EntropyError`, `ClockError`) with no `std::process::abort()` and no silent `Tai64n::ZERO` fallback.
   - `vallum_crypto::Randomness::fill` remains infallible so `Device::handle` and `Segments::outbound` remain pure deterministic state transitions.
5. **Ergonomic `Channel` handshake API & downstream `vallum` integration:**
   - Collapse 5–6 argument handshake entry points into `HandshakeConfig<'a>`, `DeterministicInit`, and `DeterministicAccept` structs; borrow `&'a StaticIdentity` inside `Initiator<'a>` so `Initiator::finish(&resp_hello)` is symmetric with `Responder::finish(&init_conf)`.
   - Migrate the downstream `vallum` VPN workspace to consume `vallum-protocol` as its single protocol dependency.

## Consequences

- `vallum-core` becomes strictly an AKE + AEAD + shaping crate depending only on `vallum-crypto`.
- Carrier obfuscation and framing evolve independently in `vallum-carrier` without forcing changes to Layer-3 `Device` routing.
- 1-to-1 `Channel` consumers can opt out of `tunnel`, `carrier`, `origin-crypto`, and `os-rng` cleanly.
- Downstream `vallum` consumes one versioned protocol facade with per-crate feature scoping.
