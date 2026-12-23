<!-- SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0 -->
# Wire-Format Delta Ledger — v0.1.1 → v1.0.0

Consolidated ledger of every change with **wire-visible effect** since `v0.1.1`.
Per-version narrative detail lives in [`CHANGELOG.md`](../CHANGELOG.md); design
rationale lives in [`docs/adr/`](adr/). This document answers exactly one
question: *what changed on the wire, and what must peers do about it?*

Wire surfaces tracked: the `v1` tunnel handshake (M1/M2/M3) and transport
framing (`vallum-core`, `vallum-tunnel`), the carrier layer (`vallum-carrier`),
the Reach rendezvous/presence family (`VRC3`/`VRM1`/`VRR1`/`VRP2`/`VRL1`/`VPR1`,
`vallum-reach`), the `VALLUM-ATTEST` connection prelude (`vallum-tokio`), and
the bastion admission surface (`vallum-bastion`).

## Breaking changes (peers must upgrade together)

| Since | Surface | Change | Mitigation |
|---|---|---|---|
| `v0.5.0` (ADR-0071) | Signed identity signatures, all suites | falcon-rs 0.2.5 → 0.4.0 (c-fn-dsa / draft FIPS 206 line): Falcon-1024 signatures are fixed-size padded **1,280 B**, replacing the round-3 **1,577 B** format, which is neither produced nor accepted. `RespHello`/`InitConf` shrink exactly 297 B on every suite. | Peers using signing identities **must upgrade together** — a mixed pair fails closed at identity-signature verification. Unsigned deployments wire-unaffected. KEM surface untouched; frozen vectors regenerate byte-identically. |
| `v0.5.0` (ADR-0071) | Key continuity | FN-DSA keygen consumes seed expansion differently: the same 32-byte master seed yields a *mathematically different* Falcon-1024 public key. | Re-run pairing/verification ceremony or update pins out-of-band; re-issue identity documents signed under the old format. Ed25519/Ed448 legs and all encoding lengths unchanged. |
| `v0.2.0` | Reach message size limits | `MAX_REACH_MSG` 32,768; `MAX_PUBLIC_LINE` 16,384; `MAX_MAILBOX_PAYLOAD` 32,768; `MAX_MAILBOX_PACKET` 33,000 — accommodates dual-hybrid signed `vallum1:` public lines (~10.7 KB) on suites `0x0006`/`0x0007`. | Pre-v0.2.0 receivers truncate oversized lines. In practice all v1-era deployments track HEAD. |

## New wire surfaces (additive — older peers simply never speak them)

| Since | Surface | Notes |
|---|---|---|
| `v0.8.0`/`v0.9.0` (ADR-0075) | `VRL1` LAN presence beacons | UDP multicast (default `239.255.73.17:51822`, TTL=1), directional presence keys — reflection dies cryptographically. Strict-framed codec, sans-IO machine in `vallum_reach::presence`. |
| `v0.9.0` (ADR-0075) | `VPR1` provisioning frames | Exactly 37 bytes, magic `VPR1`, type `0x01` root-key. Strict fail-closed decode. **Provisioning is deployment-order breaking** (ADR-0075 §deployment-order constraint): provision before pairing. |
| `v0.9.0` (ADR-0076) | `VALLUM-ATTEST` connection prelude | Application-level prelude *before* any vallum bytes: `VALLUM-ATTEST <64-hex-fp> <64-hex-token>\r\n` (TCP) or fp-only (Unix socket + `SO_PEERCRED`). Strict byte-by-byte read with zero over-read into client traffic; rejects 8-byte hints, uppercase hex, trailing fields. Carries zero scope vocabulary. Not part of the tunnel handshake — lives entirely in `vallum-tokio` consumers. |
| `v0.8.0` | Bastion pre-KEM `MAC1` flood admission + Frame-0 hook | Bastion deployment surface. Frame-0 exchanges bind to `AuthenticatedSession::transcript` post-handshake; zero dependency on external identity crates. Tunnel wire format untouched. |

## Non-breaking hardening (wire format untouched, mixed-version peers interoperate)

| Since | Change |
|---|---|
| `v0.5.0` (ADR-0067) | Byte-axis usage limits: `REKEY_AFTER_BYTES = 4 GiB`, `REJECT_AFTER_BYTES = 8 GiB` epoch sizing. Sender-local accounting. |
| `v0.5.0` | Replay window 256 → 2048 (matches WireGuard `COUNTER_BITS_TOTAL`, RFC 6479/4303 reorder tolerance). Receiver-local policy. |
| `v0.5.0` (ADR-0068/69/70) | Consent sustainability/revalidation; handshake round-trip endpoint evidence; device-wide 15 s reinit gate (RFC 8085 §3.1.5 circuit breaker). |
| `v0.5.1` (ADR-0070 N7) | `CandidateEgressPolicy` — ingestion-boundary filtering, never on the wire. |
| `v0.5.2` (ADR-0073) | `Event::LocalTransportRebound` — host-local event; older peers never send it, nothing on the wire changes shape. Straggler-confirmation intake keyed to in-flight response index. |
| `v0.7.0` (ADR-0074) | Strict-containment overlaps permitted in cryptokey routing — control-plane validation only; inbound source validation unchanged. |
| `v0.6.0` | LAN zero-server pairing: M1 multicast beacon + in-process mailbox serving. Uses existing VRC3/VRM1 frames — no new wire format. |

## Frozen invariant since v0.1.1

The core `v1` tunnel handshake structure (three messages, transcript-root key
derivation, suite binding), transport framing, and carrier codecs have **zero
breaking changes**. Suite `0x0005` remains retired/invalid. Suite `0x0006` is
the default; `0x0007` (decaf448, non-lattice ECC) is preferred where the ECC
incident re-weighting applies (ADR-0066). The frozen KAT vectors
(`docs/vectors/v1.json`) regenerate byte-identically across the entire ledger
range except where ADR-0071 is explicitly named above.

*Ledger current as of v1.0.0 — 2026-12-22. Update on every release with
wire-visible effect; entries are append-only.*
