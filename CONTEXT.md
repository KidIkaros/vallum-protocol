# Vallum Protocol — Domain & Boundary Context

This document is the canonical map of ubiquitous language, crate boundaries, feature footprints, and error contracts for `vallum-protocol`.

## Ubiquitous Language

| Concept | Canonical Type / Entry Point | Owning Crate | Notes |
|---|---|---|---|
| Cryptographic provider boundary | `CryptoSuite` | `vallum-crypto` | Dependency-free trait; zero provider types leak across it. |
| Entropy source trait (sans-IO) | `Randomness` | `vallum-crypto` | Infallible fill interface for deterministic sans-IO state machines. |
| Built-in Origin SDK suites | `Suite` | `vallum-crypto-sdk` | Single canonical enum (`0x0001`–`0x0004`, `0x0006` default, opt-in `0x0007` decaf448+Ed448); no `SdkSuite` twin. |
| Local static secret identity | `StaticIdentity` | `vallum-core` | Seeded constructors (`generate`, `generate_with_signing`); OS constructors in `vallum_protocol::identity`. |
| Remote peer public identity | `PeerIdentity` | `vallum-core` | Static KEM public key + optional hybrid signing public key. |
| Pasteable public-key line | `vallum1:` codec (`to_public_line` / `from_public_line`), `PublicLineError` | `vallum-core` | Whitespace-tolerant `vallum1:<suite>:<kem>:<signing\|->` encoding/decoding (`PUBLIC_LINE_TAG`). |
| 1-to-1 authenticated channel | `Initiator`, `Responder`, `Channel` | `vallum-protocol` | Linear 3-message handshake (`HandshakeConfig`, `NonZeroU32` indices), `Responder::accept_identified`, and `Session`-backed epoch rekeying. |
| Async stream transport | `VallumStream`, `PendingAccept`, `StreamError` | `vallum-tokio` | Tokio `AsyncRead`/`AsyncWrite` & framed message transport isolating `tokio` outside the core protocol crates. |
| Sans-IO Layer-3 tunnel engine | `Device`, `Event`, `Action` | `vallum-tunnel` | Pure state transition `(Device, Clock, Event, Randomness) -> Vec<Action>`; peer mutations return `Result<_, ConfigError>`. |
| Host OS adapter | `HostRuntime`, `SystemClock`, `OsRng` | `vallum-protocol` | Edge wiring supplying wall/monotonic clocks and fallible OS entropy. |
| IP CIDR prefix & routing table | `Prefix`, `AllowedIps` | `vallum-tunnel` | Cryptokey routing belongs strictly with Layer-3 tunnel policy. |
| Datagram & stream carriers | `Segments`, `FrameReader`, `lwo`, `ss` | `vallum-carrier` | Pure buffer/framing/obfuscation codecs independent of `Device`. |

## Crate Topology (DAG)

```text
          vallum-crypto (zero deps: CryptoSuite, Randomness, KDF/transcript framing)
            ▲        ▲
            │        └──────────────────────┐
     vallum-core (vallum-crypto ONLY)   vallum-crypto-sdk (Suite enum + origin-crypto-sdk)
       ▲        ▲
       │        └──────────────┐
 vallum-tunnel             vallum-carrier
 (+ ipnet, Prefix)         (segment, stream, lwo, ss)
       ▲                       ▲
       └──────────┬────────────┘
            vallum-protocol (facade + OS edge adapters; optional features)
                  ▲
            vallum-tokio (optional async Tokio edge adapter over Channel + carrier::stream)
```

Invariants:
- `vallum-crypto` has zero external dependencies.
- `vallum-core` depends ONLY on `vallum-crypto` (no `ipnet`, no `origin-crypto-sdk`, no RNG crate).
- `vallum-tunnel` holds Layer-3 cryptokey routing (`Prefix`, `AllowedIps`), peer table, and `Device`, with zero dependency on carrier codecs.
- `vallum-carrier` holds `segment`, `stream`, `lwo`, and `ss`, depending only on `vallum-crypto` and `vallum-core`.
- `vallum-tokio` holds the `tokio` dependency exclusively; `vallum-protocol` and lower crates remain async-runtime-free.

## Feature Flags & Dependency Footprint (`vallum-protocol`)

| Feature | Enables | Default? |
|---|---|---|
| `origin-crypto` | `vallum-crypto-sdk` (`Suite` backed by `origin-crypto-sdk`) | Yes |
| `hqc` | `origin-crypto` + `HQC-128` suites (`0x0004`, `0x0006`, `0x0007`) | Yes |
| `ml-kem` | `origin-crypto` + `ML-KEM-768` suites (`0x0002`, `0x0003`) | Yes |
| `os-rng` | `getrandom` + `OsRng` + `identity::generate*` + `Initiator::start` / `Responder::accept` | Yes |
| `tunnel` | `vallum-tunnel` (`Device`, `Prefix`, `AllowedIps`, `PeerConfig`, and `HostRuntime` with `os-rng`) | Yes |
| `carrier` | `vallum-carrier` (`segment`, `stream`, `lwo`, `ss`, `Error::Frame`) | No |

`--no-default-features` invariant:
- Compiles **only** `vallum-crypto` + `vallum-core` (plus `std`).
- Zero `origin-crypto-sdk`, zero `ipnet`, zero `getrandom`, zero `vallum-tunnel`, zero `vallum-carrier`.

## Entropy, Clock & Error Contract

- **Structured Error Taxonomy & Stability:** `Error::code(&self)` emits stable dot-delimited identifiers (`"data.replay"`, `"handshake.psk_tag"`, `"config.unknown_peer"`, `"entropy.unavailable"`, etc.), paired with semantic predicates (`is_replay()`, `is_rekey_required()`, `is_auth_failure()`, `is_retryable()`, `is_config_error()`). Public enums/configs (`Error`, `HandshakeError`, `DataError`, `ConfigError`, `Action`, `Event`, `Refusal`, `HandshakeConfig`, `DeterministicInit`, `DeterministicAccept`) carry `#[non_exhaustive]`.
- **High-level OS helpers are fallible:** `OsRng::try_fill`, `OsRng::seed`, `OsRng::session_index`, `identity::generate`, `identity::generate_with_signing`, `Initiator::start`, `Responder::accept`, `SystemClock::try_wall_now`, `SystemClock::try_now`, and `HostRuntime` return `Result<_, Error>` (`Error::Entropy(EntropyError)` / `Error::Clock(ClockError)`).
- **No silent fallbacks or `process::abort()` in library code:** pre-epoch system clocks return `ClockError` rather than silently emitting `Tai64n::ZERO`, and `OsRng` never calls `std::process::abort()`.
- **Sans-IO `Randomness` stays pure and infallible:** `vallum_crypto::Randomness::fill(&mut self, out: &mut [u8])` keeps `Device::handle` and `Segments::outbound` clean and deterministic. `OsRng`'s `Randomness` impl panics if `getrandom` fails (caller/daemon policy may wrap or install its own `Randomness`).

## Downstream Consumer Boundary (`vallum`)

The downstream `vallum` VPN workspace consumes `vallum-protocol` as its single protocol dependency, enabling only the features each crate needs:
- `vallum-config`: `default-features = false` (shaping machines & wire types only).
- `vallum-quick`: `default-features = false, features = ["tunnel"]` (`Prefix` / routing).
- `vallum` daemon: `default-features = false, features = ["origin-crypto", "hqc", "ml-kem", "tunnel", "carrier"]` (supplies its own daemon `OsRng` fail-closed policy and accesses low-level crates via `vallum_protocol::sans_io`).
