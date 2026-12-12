# Changelog

All notable changes to Vallum Protocol are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this workspace adheres to Semantic Versioning from `0.1.0`.

## [Unreleased]

### Security — networking-literature hardening tranche (ADR-0068/0069/0070)

- **Handshake round-trip as endpoint evidence (ADR-0069)**: the tunnel no longer commits `endpoint = source` on every handshake completion. The responder commits only when the authenticated `InitConf` arrives from the tuple it challenged with `RespHello`; the initiator commits only when the answer comes from the endpoint it dialled or is the peer's first establishment. A handshake completing on any other tuple installs the session but retains the validated endpoint, emitting a rate-limited `EndpointValidationRequired` trigger sharing the data plane's per-peer 500 ms cadence. Previously an on-path attacker rewriting the outer source of rekey messages could redirect an unpinned peer's endpoint at every rekey (~120 s) — encryption proves *who* sent a message, not *which tuple* is willing to receive traffic, the same distinction ADR-0064/0065 draw for data packets. Resolves the ADR-0065 §3 deferral; pinned peers unchanged. Regression coverage: `a_confirmation_from_an_unchallenged_tuple_does_not_commit_the_endpoint` and `a_rekey_answered_from_a_changed_tuple_does_not_commit_the_endpoint`.
- **Consent sustainability and same-tuple revalidation (ADR-0068)**: fixed three compounding defects that silently killed healthy paths. (1) Inbound consent challenges arriving on the active exact tuple are now exempt from the echo responder's per-tuple/session count caps — they are continuous RFC 7675 renewal on an already-validated path, not unvalidated tuples consuming echo credit; previously a healthy path expired after ~8 answered refreshes (40–60 s of session). The 20 ms spacing and three-times-received byte budget still bind every echo, so the exemption cannot become an amplification oracle. (2) Expired consent can now be revalidated on the same exact tuple: challenges resume immediately with fresh unpredictable transactions, and a valid response restores consent — a briefly unreachable peer or re-created NAT mapping recovers without re-pairing. (3) Validation-attempt and echo-session budgets are now burst bounds reset by every successful migration commit, not lifetime caps that silently stopped roaming after eight migrations in a long session.
- **Passive re-init reflection bound documented (ADR-0070)**: a per-packet byte-ratio amplification gate on passive re-initiation was implemented and **rejected** — it breaks legitimate restart recovery, whose common shape is small interactive packets (SSH/RPC) that could never credit a full PQ `InitHello`. The existing device-wide 15-second reinit gate (~233 B/s aggregate regardless of how many spoofed sources spray) is the RFC 8085 §3.1.5 circuit breaker, pinned by `a_spoofed_source_flood_cannot_amplify_beyond_the_device_wide_reinit_gate` (ten spoofed sources in one interval yield exactly one offer). Candidate egress filtering of non-global addresses is deferred as an operator policy decision for internet-facing deployments: default-deny would break the LAN/mesh primary use case, and candidates already come from authenticated peers under anti-amplification and consent bounds (RFC 8445 §19).
- **Handshake slowloris deadline**: `HandshakeConfig::handshake_read_timeout` (default `DEFAULT_HANDSHAKE_READ_TIMEOUT` = 30 s) bounds any single handshake frame read; a peer dribbling handshake bytes to hold connection state open is disconnected. Applies to handshake reads only — established streams may idle indefinitely. Enforced across `vallum-tokio` `connect`/`accept`/`identify` flows, configurable or disableable via `with_handshake_read_timeout`.
- **Accept concurrency gate**: `vallum_tokio::AcceptGate`/`AcceptPermit` make bounding in-flight connection state one line in a caller-owned accept loop — acquire a permit before spawning the per-connection task; `try_acquire` fails fast at the cap, `acquire` waits, and the permit releases on drop. Together with the handshake read deadline it bounds both half-open stalls and total in-flight connections.

### Added

- **Consent revalidation API surface**: `ConsentFreshness::begin_revalidation` and `ConsentAction::ConsentRestored`, surfaced through `ConsentProbeDriver::begin_revalidation` / `ConsentDriverAction::ConsentRestored` and `SelectedPathDriver::begin_consent_revalidation` / `SelectedPathAction::ConsentRestored`. Expiry remains terminal for ordinary traffic until restoration — status stays `Expired` while revalidating, so a host that pauses on expiry stays paused until proof arrives. The reference host (`vallum-demo`) now implements the fail-closed-then-recover contract: it pauses ordinary outbound data on `ConsentExpired`, begins revalidation, and resumes only on `ConsentRestored`; migration success and socket rotation clear the pause. Regression coverage: `consent_renews_continuously_on_the_active_path` (120 s simulated, both exchange roles) and `consent_expiry_revalidates_over_the_wire_and_restores` (wire-level same-tuple recovery).

### Changed

- **Replay window widened 256 → 2048** (`vallum-core`): matches WireGuard's `COUNTER_BITS_TOTAL` (§5.4.6) and the RFC 6479 / RFC 4303 §3.4.3 reorder tolerance for high-speed paths. The 256-packet window dropped authentic packets under deep reorder (multipath, NIC queue steering, aggregation bursts); the bitmap costs 256 bytes per receiving key. Receiver-local policy, no wire-format change; the tunnel inbound-loss estimator's horizon arithmetic is updated to match.
- ADR-0057 shipped-surface reconciliation note (gap-audit A8): `vallum-carrier` shipped as pure buffer codecs; the runtime surfaces the ADR describes are product-side or unshipped per ADR-0059 — documented as such rather than a security defect.
- `docs/proof/eck-pfs-psk.md` now scopes the two-lattice-legs honest limit explicitly to legacy suite `0x0003` (`sntrup761 + ML-KEM-768` both lattice). The preferred `0x0007` (code-based HQC-128, non-lattice decaf448) is unaffected — a stated limitation of `0x0003`, not of the construction or the current default.
- Design documents `reach-path-validation` and `tunnel-reach-composition` updated for consent revalidation, the renewal echo exemption, and handshake endpoint evidence.

### Dependencies

- Pinned `origin-crypto-sdk` to exact git tag `v0.17.0` (from `v0.15.1`). Upstream additions since `v0.15.1` are experimental feature-gated suites (the atomguard provenance ports, FAEST-128s/f VOLE-in-the-head signatures) that are off by default; the default build Vallum consumes is behaviorally unchanged.
- `vallum-tokio` now enables the tokio `sync` and `time` features for the accept gate and read deadlines.

## [0.4.0] - 2026-12-10

### Added — A3: usage-limit epoch sizing and the stream trust seam

- **Byte-axis usage limits as the epoch-sizing rule (ADR-0067)**: `vallum-core` senders now account plaintext bytes sealed per epoch key, with `REKEY_AFTER_BYTES = 4 GiB` and `REJECT_AFTER_BYTES = 8 GiB` joining the WireGuard-lineage message-count and time disciplines. Within an epoch the directional key is fixed, so everything sealed in an epoch is one key's exposure unit — time-only sizing let exposure per key compromise scale with throughput. The byte axis is an exposure-granularity bound, not a wear bound: inert at interactive rates, binding at service rates. Design adopted from origin-channel's `AeadUsageTracker` and reshaped for the epoch architecture, where rekeying is continuous rather than an emergency path.
- **Data-path rekey drive in the tunnel**: after a successful seal, `needs_rekey` now triggers handshake initiation (deduplicated against in-flight handshakes). Previously usage axes were consulted nowhere in the data path — a latent gap while the unreachable message-count axis was the only one, fatal to the byte axis that reaches its bound in seconds at service rates.
- **`vallum-tokio` peer-verification seam**: `PeerVerifier` trait answering `expect(target)` for outbound resolution and `admit(hint)` for inbound admission, `PinVerifier` static-pinning implementation carrying per-pin suites, `parse_pin_file` flat-file configuration, and `dial`/`accept` one-call verified TCP session establishment. Verification remains structural — a responder not holding the pinned secret cannot complete the handshake; the verifier answers only the policy question of which pins exist. Registry-backed implementations are deliberately deferred to the A5 control plane and slot in without transport changes.

### Added

- Reach consent-probe telemetry: challenges sent, responses received, retired unanswered probes, and RFC 6298-style probe RTT estimates, exposed separately from control-plane path status and surfaced in the reference demo.
- Tunnel validated-endpoint commits now carry the exact local socket, and delivery-window measurements reset on non-port-only validated migration while cumulative peer counters are preserved. `PeerStats` now exposes current-window and last-completed-window counts separately rather than one conflated settled pair.
- Receiver-side inbound counter-gap loss estimation in tunnel `PeerStats`, explicitly labeled as a local estimate rather than exact or sender-visible loss. The estimator separates unresolved reordering evidence from aged-out counter gaps, tracks rekey epochs and retained previous epochs independently, excludes pre-baseline counters after mid-epoch migration resets, and follows the same port-only-retain/IP-or-local-change-reset migration semantics as path-scoped delivery windows.

### Changed — Reach hardening

- **Breaking `vallum-reach` API hardening**: successful `ReachOfferer::accept_join` and `ReachJoiner::finish` now return `UnconfirmedReachOutcome` rather than releasing `ReachOutcome` directly. The wrapper exposes only the confirmation spark; callers must explicitly consume it with `confirm_match()` before session keys, path keys, peer metadata, or enrollment material become available. This makes accidental enrollment before human verification impossible through the normal API. Auto-Reach may confirm immediately because its PRS is already high-entropy vault-root material.
- **Unbiased phrase generation**: the numeric channel now uses rejection sampling instead of reducing a byte modulo 99, eliminating the previous bias toward channels `1..=58`.
- **First-write-wins rendezvous semantics**: added sans-IO `MailboxStore` enforcing one payload per `(slot_id, stage)`, byte-identical retry tolerance, conflicting-write rejection, and stage-3 burn-after-read. Added additive `MailboxResponse::Conflict` wire signaling (`0x86`) for takeover/overwrite attempts.
- **Removed relay-shaped Reach surface**: deleted the experimental `VRR1` opaque UDP relay codecs, `relay_token`, and `relay_hint` from the Reach core. Vallum is the direct authenticated-connectivity protocol; relaying and indirection belong outside the protocol in explicitly designed external systems or application overlays, not an accidental half-specified relay inside Reach. The exchange is now explicitly versioned as `VRC3`; `VRC2` frames are rejected at the public frame boundary rather than compatibility-parsed, Reach transcript/key-schedule labels are re-domained as `v3`, and peers must upgrade together.
- **Typed direct-path candidates**: Reach payloads now carry `ReachCandidate` values with explicit provenance (`Host`, `ServerObserved`, `Configured`, or `PortMapped`) rather than bare socket addresses. Candidate wire decoding rejects unknown provenance tags, duplicate socket addresses, invalid ports/addresses, loopback endpoints, and unrepresentable IPv6 scope/flow state. Added deterministic same-family candidate-pair ordering (`ordered_candidate_pairs`) as the first ICE-lite direct-path manager primitive; ordering is a probing heuristic, not evidence of path validity.
- **Role- and pair-bound path probes**: replaced the one-way `VRP1` hole-punch codec with fixed-size `VRP2` challenge/nomination/response probe codecs. `ReachOutcome` now carries the peer's exchange `role` and a `path_key`; probes bind the sender role, probe kind, single-use transaction id, and a role-oriented candidate-pair identifier using the suite KDF rather than a secret-prefix hash. The codec deliberately does not claim replay protection, transaction lifecycle management, consent freshness, or outer-tuple validation; those are checklist state-machine responsibilities.
- **Sans-IO direct-path checklist**: added `PathChecklist` with exact initial tuple validation, caller-supplied single-use transactions, ICE-style redundant pair pruning, bounded outstanding checks, retransmission backoff, probe pacing for timer-driven retransmissions, triggered reciprocal checks, bounded nomination retry, selected/no-direct-path outcomes, and deterministic lifecycle tests. Candidate-pair ordering is capped at 100 pairs. The checklist remains pure protocol state: hosts still own sockets, randomness, clocks, and UDP I/O.
- **Wire-facing sans-IO probe driver**: added `PathProbeDriver` coupling the checklist to real `VRP2` encode/decode operations while preserving the sans-IO boundary. The driver draws transaction identifiers from caller-supplied randomness, validates canonical candidate-pair identifiers at construction, emits fully encoded fixed-size datagrams and exact send tuples, ignores unauthenticated input indistinguishably, schedules deferred triggered checks ahead of nomination, drives conservative nomination and ordinary checks, and reports `Selected { local, remote }` or `NoDirectPath` exactly once.
- **Exact-path probe wire foundation**: added `encode_path_probe_with_id` so post-selection freshness/migration probes can use domain-separated exact-path identifiers rather than abusing advertised candidate-pair identifiers.
- **Composed selected-path driver**: added `SelectedPathDriver`, which couples consent freshness and migration validation for one post-selection path. It demultiplexes exact-path probes, uses the rate-limited echo responder for challenges the local freshness machine cannot recognize, rotates freshness after successful migration, reports path/probe purpose, and keeps sockets, clocks, randomness, and path-key ownership with the host.
- **Selected-path status inspection**: added `SelectedPathDriver::status(now_ms)` returning a by-value `SelectedPathStatus` snapshot. The snapshot keeps consent freshness and migration validation as orthogonal axes; reports committed endpoints/epoch, consent expiry/outstanding-refresh state, migration phase/attempt/deadline state, validation-budget consumption, typed retained migration-timeout history, and the next wake deadline. It is read-only caller-time inspection, does not expose outstanding transaction identifiers or key material, and deliberately excludes probe-only traffic counters so they cannot be mistaken for data-plane path-quality measurements. Layer-local `ConsentFreshness::inspection(now_ms)` and `MigrationValidator::inspection(now_ms)` snapshots are also public.
- **Tunnel endpoint validation boundary**: authenticated tunnel data on a new outer tuple no longer commits endpoint roaming directly. The tunnel emits `EndpointValidationRequired` with peer, exact remote tuple, and datagram byte count; outbound traffic remains on the prior committed endpoint until the host injects `EndpointValidated` after external path validation. Pinned endpoints remain unable to roam. This fails closed when the host does not compose Reach migration validation. Endpoint-validation triggers are rate-limited to one per peer per 500 ms.
- **Sans-IO migration validation**: added `MigrationValidator` for post-selection NAT rebinding/migration triggers. Authenticated traffic from a new remote tuple only starts validation; it never commits the endpoint directly. Validation retains the prior path, uses fresh unpredictable exact-path challenges, enforces the post-selection three-times-received byte ceiling, retransmits bounded challenges, accepts correct responses on either the challenged tuple or the prior validated tuple, distinguishes port-only rebinding for path-policy purposes, and fails back to the old path on expiry. Inbound exact-path challenges are echo-answered under bounded per-tuple/session rate limits because a NAT-rebound receiver cannot necessarily recompute its new public exact-path identifier. Added `MigrationProbeDriver` to encode/decode those probes while echo-answering direction-specific exact-path challenges the receiver cannot recompute.
- **Sans-IO consent freshness**: added `ConsentFreshness` for selected exact paths. Consent state uses direction-specific domain-separated exact-path identifiers, fresh unpredictable single-use challenge transactions, randomized 4–6 second scheduling with bounded memory, no retransmission of individual challenges, 30 second expiry after the latest valid response, exact outer-tuple enforcement, terminal expiry reporting, and explicit separation from NAT keepalive/payload traffic. Inbound challenges do not renew consent and are not answered by the unbounded freshness machine; exact-path echo responses belong to the rate-limited migration responder. Added `ConsentProbeDriver` to encode/decode those probes on exact tuples while preserving the sans-IO boundary.
- **Initial probe anti-amplification controls**: added `ProbeSecurityPolicy` enforcing ADR-0064's initial validation budgets: 552 seed bytes per unvalidated remote tuple, 16,384 seed bytes per validation session, at most eight answered challenge/nomination requests per pair, at most 128 answered requests per session, and 20-ms spacing between answered requests on one pair. Seed-exhausted probes are suppressed and the affected pair fails closed rather than stalling. Migration validation and consent freshness are now implemented as described in their own entries.
- **Authenticated payload validation**: Reach now validates the semantic shape of decrypted enrollment fields before exposing or retransmitting them. `vallum1:` lines must have canonical tag/suite/even-hex structure; device names are bounded and control-free; tunnel CIDRs, peer IPs, capability subnets, candidate addresses must be usable unicast IP/port values; service ports must be nonzero and unique. `compile_allowed_ips` is now fallible so invalid locally constructed capabilities cannot silently compile into route policy. This closes config-injection and malformed-route paths even when the authenticated peer is hostile.

## [0.3.1] - 2026-12-08

### Dependencies

- Repinned `origin-crypto-sdk` to exact git tag `v0.15.1`, a documentation-only patch over `v0.15.0` that keeps the SDK's strict rustdoc CI green. No Vallum or CPace behavior changed.

## [0.3.0] - 2026-12-08

### Changed — VRC2 CPace Reach pairing

- **Breaking Reach wire change (`VRC1` → `VRC2`)**: Reach pairing no longer encrypts the first handshake message under a directly phrase-derived bootstrap key. `M1` now carries the public CPace initiator share and ephemeral hybrid-KEM public key; `M2` carries the public CPace responder share plus hybrid-KEM material; only the payloads are encrypted after CPace and KEM secrets are combined. This removes the offline dictionary oracle exposed by VRC1's password-derived ciphertext.
- **`vallum-crypto` boundary**: added the pinned CPace-decaf448/SHAKE-256 `PakeGroup`/`PakeSession` abstraction, `PakeSessionKey`, and `PakeError`. `CryptoSuite` now requires `PakeGroup` because PAKE authentication is part of Vallum's complete Reach cryptographic surface.
- **`vallum-crypto-sdk`**: implemented the boundary over `origin-crypto-sdk::cpace`, including deterministic 56-byte scalar randomness for reproducible tests, identical invalid/identity failure shape, and zero-scalar rejection.
- **`vallum-reach`**: `SlotCredentials` now carries a zeroized password-related string (`PRS`) instead of a direct bootstrap key. Human phrases use the exact canonical lowercase `NN-word1-word2`; Auto-Reach derives a window-bound high-entropy PRS from the root secret. CPace uses the blinded slot id as `sid`, nonces as transcript associated data, and a suite/domain-bound channel identifier.
- **Validation**: added CPace boundary contract checks, draft invalid-encoding/identity error-shape tests, VRC2 correct-password roundtrips for phrase and Auto-Reach modes, wrong-password and wrong-window non-oracle/fail-closed tests, identity-share rejection, malformed public framing tests, large public-line roundtrips, and tamper rejection.

### Dependencies

- Pinned `origin-crypto-sdk` to the exact `v0.15.0` git tag for CPace-decaf448/SHAKE-256.

## [0.2.1] - 2026-12-07

### Changed
- **`vallum-reach`**: Increased `MAX_REACH_MSG` (`32_768`), `MAX_PUBLIC_LINE` (`16_384`), `MAX_MAILBOX_PAYLOAD` (`32_768`), and `MAX_MAILBOX_PACKET` (`33_000`) to accommodate Suite `0x0006` / `0x0007` dual-hybrid signed `vallum1:` public lines (~10.7 KB) and handshake frames without truncation.

## [0.2.0] - 2026-12-07

### Added

- Isolated sans-IO **`vallum-reach`** crate (re-exported via `vallum_protocol::reach` behind `--features reach`, zero changes to `vallum-crypto`, `vallum-core`, or `vallum-tunnel`):
  - `phrase`: 256-word pairing phrase generator/parser (`<1..=99>-<word1>-<word2>`) and rotating 10-minute blinded slot derivation for both 3-word pairing and ADR-0055 Own-Device Auto-Reach (`derive_auto_slot`).
  - `exchange`: 3-message ephemeral hybrid PQ-KEM pairing state machine (`ReachOfferer` / `ReachJoiner`), visual `ConfirmationSpark`, and constant-time `VRP1` UDP hole-punch probe codecs.
  - `capability`: ZTNA capability role offers (`Exit`, `MeshOnly`, `ServicePort`) and `compile_allowed_ips`.
  - `dns`: Tier 3 PQConnect `_vallum.<domain>` TXT fingerprint formatting, parsing, and verification.
  - `mailbox`: `VRM1` blind rendezvous and `VRR1` opaque UDP relay wire codecs.

## [0.1.1] - 2026-12-07

### Changed & Hardened (Phase 5 Audit Freeze)

- Bumped workspace version to `0.1.1` and pinned `origin-crypto-sdk` dependency to `v0.14.1` (`efd4e2f`).
- Updated `Cargo.lock` (`serde_json >= 1.0.157`), clearing `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650` (`cargo audit` clean).
- Fixed Rust 1.100 Clippy `chunks_exact_to_as_chunks` lints in `crates/vallum-core/src/identity.rs` and `crates/vallum-tokio/examples/bastion.rs`.
- Added automated `cargo audit` supply-chain job to `.github/workflows/ci.yml`.
- Added bounded two-repo Phase 1 auditor RFP (`docs/AUDITOR_RFP.md`), reconciled `AUDIT_SCOPE.md` with measured per-crate non-test SLOC counts, and added one-command reproducer `scripts/verify-audit-bundle.sh`.

## [0.1.0] - 2026-12-07

### Added

- Top-level **`vallum-protocol`** facade crate providing:
  - Canonical `Suite` cipher-suite selector (`0x0006` `PostLatticeDual` preferred default, opt-in `0x0007` `PostLatticeDecaf448Dual` with `decaf448 + Ed448 + Falcon-1024`, plus `0x0004`, `0x0003`, `0x0002`, and `0x0001`).
  - `StaticIdentity`, `PeerIdentity`, `SigningIdentity`, `IdentityDocument`, `Validity`, OS identity constructors (`identity::generate`, `identity::generate_with_signing`), and canonical `vallum1:` public-line codecs (`to_public_line`, `PeerIdentity::from_public_line`, `PublicLineError`, `PUBLIC_LINE_TAG`).
  - `HandshakeConfig`, `DeterministicInit`, `DeterministicAccept`, `Initiator`, `Responder` (`identify` + single-pass `accept_identified` / `accept_identified_deterministic`), and `Session`-backed `Channel` with epoch rekeying (`rekey_config`, `finish_rekey`, `expire_previous`, `retire_previous`) and `NonZeroU32` indices.
  - `HostRuntime`, `SystemClock` (`try_wall_now`, `try_now`), and fallible `OsRng` returning structured `Error::Clock` / `Error::Entropy` rather than aborting or emitting sentinel timestamps.
  - Machine-readable `Error::code()`, semantic predicates (`is_replay`, `is_rekey_required`, `is_auth_failure`, `is_retryable`, `is_config_error`), and `#[non_exhaustive]` hardening across public enums and config structs.
  - Explicit `sans_io` module exposing the trait-isolated `crypto`, `core`, optional `sdk`, optional `tunnel`, and optional `carrier` crates.
  - Runnable examples (`handshake_channel`, `in_memory_tunnel`) and comprehensive facade tests (`tests/facade.rs`).
- Separate **`vallum-carrier`** crate (`segment`, `stream`, `lwo`, `ss`) decoupled from Layer-3 cryptokey routing (`vallum-tunnel`).
- Separate **`vallum-tokio`** workspace crate (`VallumStream`, `PendingAccept`, `StreamError`, `MAX_STREAM_CHUNK`) wrapping `Channel` and `vallum_protocol::carrier::stream` for async framed messages and `AsyncRead`/`AsyncWrite` without leaking `tokio` into `vallum-protocol`, plus a runnable Post-RSA SSH bastion & suite benchmark example (`examples/bastion.rs`).
- Frozen cross-suite JSON Known Answer Tests ([`docs/vectors/v1.json`](docs/vectors/v1.json) verified by `vallum-protocol-tests/tests/vectors.rs`) and `proptest` suites for TLV wire parsing, `vallum1:` public lines, and carrier codecs.
- Complete standalone repository documentation: `README.md`, `LICENSE` (Apache-2.0), `SECURITY.md`, `AUDIT_SCOPE.md`, `CONTEXT.md`, `docs/SPEC.md`, protocol proof notes (`docs/proof/`), Tamarin models (`docs/proof/tamarin/`), and protocol ADRs (`docs/adr/`).
- CI workflow (`.github/workflows/ci.yml`) and verification script (`scripts/verify.sh`) covering `fmt`, `clippy -D warnings`, workspace tests, doc tests, strict `cargo doc`, feature-flag matrix (including `--no-default-features` for `vallum-crypto-sdk`, `vallum-protocol`, and `vallum-tokio`), and examples.

### Changed

- Extracted core protocol crates (`vallum-crypto`, `vallum-crypto-sdk`, `vallum-crypto-contract`, `vallum-core`, `vallum-tunnel`, `vallum-carrier`, `vallum-protocol-tests`) from the Vallum VPN monorepo into this independent repository per [ADR-0059](docs/adr/0059-vallum-is-the-protocol-the-vpn-is-a-product.md) and [ADR-0060](docs/adr/0060-canonical-protocol-boundary-and-carrier-split.md).
- Moved `Randomness` into `vallum-crypto` and `Prefix` + `ipnet` out of `vallum-core` into `vallum-tunnel`, leaving `vallum-core` dependent solely on `vallum-crypto`.
- Upgraded workspace `[lints.rust]` to `#![forbid(unsafe_code)]`, `missing_debug_implementations = "warn"`, and `broken_intra_doc_links = "deny"`.
- Cached `decaf448` public key inside `vallum-crypto-sdk`'s opaque `KemSecretKey` to eliminate redundant `scalar * G` basepoint multiplications in `kem_decaps` while keeping wire bytes unchanged.
