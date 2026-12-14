# Protocol Architecture Decision Records

These ADRs govern the **Vallum Protocol** crates and wire contracts preserved when separating the protocol from the downstream VPN product ([ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md)). Product-specific ADRs remain in the downstream VPN repository.

| ADR | Title |
|---|---|
| [ADR-0019](0019-passive-side-reinitiates.md) | Passive side reinitiates stale sessions and epoch negotiation |
| [ADR-0026](0026-censorship-resistance.md) | Censorship resistance: LWO masking, stream framing, and HTTP upgrade |
| [ADR-0031](0031-stale-timestamp-scope.md) | Stale TAI64N timestamp rejection scope |
| [ADR-0036](0036-rekey-spread.md) | Bounded jitter spread for rekey timing |
| [ADR-0051](0051-post-lattice-suite-default.md) | Post-lattice KEM diversity (`sntrup761 + HQC-128`) |
| [ADR-0053](0053-dual-kdf-suite-default.md) | Dual-KDF combiner as default suite (`0x0006`) |
| [ADR-0054](0054-cryptographic-suite-freeze.md) | Cryptographic suite freeze surface |
| [ADR-0057](0057-carrier-wire-overhead-and-the-auto-fanout-contract.md) | Carrier wire overhead and MTU budgets |
| [ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md) | Vallum is the protocol; the VPN is a product built on it |
| [ADR-0060](0060-canonical-protocol-boundary-and-carrier-split.md) | Canonical protocol boundary and carrier split |
| [ADR-0061](0061-suite-0x0007-decaf448-ed448.md) | Opt-in Curve448 / decaf448 Suite `0x0007` with Ed448 + Falcon-1024 |
| [ADR-0062](0062-vrc2-cpace-reach-pairing.md) | VRC2 Reach pairing uses CPace-decaf448/SHAKE-256 |
| [ADR-0063](0063-reach-direct-path-manager.md) | Reach direct-path manager and the external indirection boundary |
| [ADR-0064](0064-reach-path-validation-state-machine.md) | Reach path validation, nomination, and migration state machine |
| [ADR-0065](0065-tunnel-endpoint-validation-composition.md) | Tunnel endpoint validation composition boundary |
| [ADR-0066](0066-suite-0x0007-preferred-default.md) | Suite `0x0007` becomes the preferred default (ECC incident re-weighting) |
| [ADR-0067](0067-byte-axis-usage-limits-epoch-sizing.md) | Byte-axis usage limits and epoch sizing |
| [ADR-0068](0068-consent-sustainability-and-revalidation.md) | Consent sustainability and same-tuple revalidation |
| [ADR-0069](0069-handshake-round-trip-endpoint-evidence.md) | Handshake round-trip as endpoint evidence |
| [ADR-0070](0070-reinit-reflection-bound-and-candidate-egress-policy.md) | Passive re-init reflection bound and candidate egress policy |
| [ADR-0071](0071-falcon-fndsa-migration-and-post-v5-hqc-tracking.md) | Falcon FN-DSA migration and post-v5 HQC tracking (origin-crypto-sdk v0.19.0) |
| [ADR-0072](0072-reach-enrolment-oracle.md) | Reach as a protocol-agnostic enrolment oracle — design constraint adopted, implementation deferred |
| [ADR-0073](0073-deliberate-rebind-reestablishment.md) | Deliberate-rebind re-establishment — host-reported socket swaps drive handshake re-evidence |
| [ADR-0074](0074-strict-containment-overlaps-permitted.md) | Strict-containment overlaps permitted in cryptokey routing — the mesh exception-route mechanism |
