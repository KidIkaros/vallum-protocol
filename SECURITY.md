# Security Policy

## Supported Versions

Vallum Protocol follows semantic versioning starting on the `0.x` line (`0.1.0`). Security fixes land on `main` and are published as signed/tagged releases.

> **Audit posture:** Vallum Protocol has undergone internal design review, Tamarin symbolic verification over the handshake key schedule (`docs/proof/tamarin.md`), and byte-exact cryptographic contract tests (`vallum-crypto-contract`). **Neither this crate nor `origin-crypto-sdk` has completed an independent third-party cryptographic audit.** Do not deploy unreviewed `0.x` releases against high-value secrets without performing your own review.

## Reporting a Vulnerability

Use GitHub's **private vulnerability reporting** on this repository (*Security → Advisories → Report a vulnerability*). If private advisories are unavailable on the active visibility setting, open a minimal issue requesting a private channel without including keys, exploit payloads, or packet captures.

Please include:

- The affected commit SHA or crate version.
- The active suite ID (`0x0001`–`0x0006`) and Cargo feature flags.
- A minimal reproduction test (deterministic seed + handshake/channel sequence) or protocol state trace.

## Scope

In scope for fixes here:

- Wire TLV parsing, size limits, and state-machine invariants (`vallum-core`).
- Key schedule, MEX randomness binding, identity verification, epoch negotiation, and committing AEAD framing (`vallum-core`, `vallum-crypto`).
- Replay window, cookie anti-flood admission, sans-IO peer table / cryptokey routing (`vallum-tunnel`), segmentation and carrier obfuscation (`vallum-carrier`), and facade adapters (`vallum-protocol`).

Out of scope for a fix in this repository (though still report to us so we can document advisories and bump pins):

- Implementation bugs inside upstream cryptographic primitives (`origin-crypto-sdk`) — coordinate reports both here and upstream.
- Vulnerabilities requiring the endpoint's static secret key or host OS RNG compromise (high-level OS helpers surface `Error::Entropy`; the infallible `Randomness` trait adapter `OsRng::fill` panics rather than exposing predictable zeroed keys).
- Documented protocol non-claims in [`docs/proof/adversary.md`](docs/proof/adversary.md) (such as Noise-IK identity hiding and single-packet 1-RTT handshakes).
