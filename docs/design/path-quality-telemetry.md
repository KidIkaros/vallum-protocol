# Path-quality telemetry ownership and migration reset semantics

**Date**: 2026-12-09
**Status**: tunnel migration reset, consent-probe RTT, and receiver-side inbound counter-gap estimation implemented
**Scope**: post-selection data-plane and control-plane measurements for tunnel/Reach composition

## Question

Vallum now has a read-only selected-path status API, but that API deliberately excludes byte, loss, and RTT measurements. The open design question is where path-quality telemetry should live, which measurements are meaningful, and what must reset when a validated migration changes the active exact path.

This memo uses the local WireGuard/session-recovery corpus, the committed Vallum ADRs, and primary protocol sources. It does not propose adding telemetry probes to the wire format.

## Current Vallum baseline

`vallum-tunnel` already measures the data plane because it is the layer that seals, opens, accepts, and rejects ordinary traffic. `Device::stats(peer)` returns `PeerStats` containing cumulative sent/delivered/drop/rejection counters, wire bytes, 60-second delivery-window counts, last send/receive times, per-cause drop counters, the latest rejected inner source, and last handshake time. The delivery window is explicitly a response to the live failure in ADR-0019: silence-based liveness cannot detect a mostly dead path, while a send/receive ratio can expose it.

`vallum-reach` owns only path validation and consent probes. It does not see ordinary payload traffic. Therefore it cannot measure data-plane loss, byte volume, or forwarding correctness without being fed additional evidence by the host.

This split is already correct. The design problem is to preserve it while adding reset semantics and carefully separated RTT/loss measurements.

## Evidence

### Local corpus and Vallum operational evidence

The local `research/vallum-dataplane` corpus reaches three conclusions that are directly relevant here:

1. **Path liveness, session liveness, and data-path correctness are different properties.** A keepalive can prove packets traverse the network, a handshake can prove possession of session keys, but neither proves that the peer accepts and forwards inner packets. ADR-0019 records the same operational failure: handshakes completed every 120 seconds while real traffic mostly failed.
2. **A receive-silence trigger is defeated by a trickle.** A path delivering 1.3% of traffic is not silent, so timers keyed on “nothing arrived” never fire.
3. **The delivery ratio is diagnostic, not authoritative.** A one-way bulk flow can look like loss while healthy, so ratio-based health must not withdraw routes or mutate protocol state by itself.

The corpus also recommends a size-dependent loss probe as the discriminator for MTU/PMTUD black holes, while warning that WireGuard-style protocol silence should not be replaced by an always-on in-band health protocol. The consistent reading is: size probes belong in explicit diagnostic/tooling policy, not in the default wire protocol.

### WireGuard implementations

The WireGuard whitepaper's roaming model learns endpoints from authenticated traffic and intentionally keeps the transport simple; it does not define a rich path-quality telemetry plane. wireguard-go's UAPI exposes endpoint, last handshake time, transmit/receive bytes, persistent keepalive interval, and allowed IPs. [wireguard-go `device/uapi.go`](https://github.com/WireGuard/wireguard-go/blob/b3bc704ef0ee/device/uapi.go#L100-L125), [Linux WireGuard netlink specification](https://docs.kernel.org/netlink/specs/wireguard.html)

`boringtun` exposes more — time since handshake, tx/rx bytes, an estimated loss ratio, and RTT — but the implementation details are cautionary. Its RTT is `handshake.last_rtt`, measured when a handshake response is processed, so it is not a continuous data-plane RTT estimator. Its loss estimate is receiver-side inference from session packet-counter gaps, weighted across recent sessions. [`boringtun::noise::Tunn::stats` and `estimate_loss`](https://github.com/cloudflare/boringtun/blob/6dcc889a95ad/boringtun/src/noise/mod.rs#L543-L590), [`Handshake::last_rtt`](https://github.com/cloudflare/boringtun/blob/6dcc889a95ad/boringtun/src/noise/handshake.rs#L306-L310), [handshake RTT assignment](https://github.com/cloudflare/boringtun/blob/6dcc889a95ad/boringtun/src/noise/handshake.rs#L633-L638)

Lesson: byte counters are stable operational facts; handshake RTT and receiver-side loss estimates must be labeled narrowly or they become misleading health verdicts.

### QUIC migration and recovery

RFC 9000 is the clearest primary source for migration reset semantics. Packets sent on the old path must not contribute to congestion control or RTT estimation for the new path. Once peer ownership of a new address is confirmed, the endpoint must reset the congestion controller and RTT estimator unless only the peer port changed. For port-only changes, commonly NAT rebinding, the endpoint may retain congestion and RTT state, but the RFC cautions that retained values can be wrong on a materially different path. [RFC 9000 §9.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.4)

RFC 9002 then defines path-scoped RTT estimation. Samples are recorded as `latest_rtt`; after initialization or migration reset, the first sample replaces the estimator rather than mixing with prior-path history. Subsequent samples use the familiar smoothed RTT and variance update: `smoothed_rtt = 7/8 * smoothed_rtt + 1/8 * adjusted_rtt` and `rttvar = 3/4 * rttvar + 1/4 * |smoothed_rtt - adjusted_rtt|`. [RFC 9002 §5.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.3)

QUIC can measure RTT continuously because ACK frames acknowledge packets. Vallum's tunnel data plane has no ACK plane, so Vallum cannot honestly claim QUIC-equivalent data-plane RTT or loss measurement without new feedback. That constraint should drive the design rather than be papered over.

`quinn-proto` exposes the resulting measurements in a separate `PathStats` snapshot: RTT, minimum RTT, congestion window, congestion events, lost packets/bytes, sent packets, PLPMTUD probes, black-hole detection, and current MTU. [quinn-proto 0.11.19 `PathStats`](https://docs.rs/quinn-proto/0.11.19/src/quinn_proto/connection/stats.rs.html#133-160). This reinforces the status/stats split but does not mean Vallum can copy the measurement semantics without ACKs.

### TCP RTT sampling and Karn's rule

RFC 6298 uses the same EWMA family: first sample initializes `SRTT` and `RTTVAR`; subsequent samples update with alpha `1/8` and beta `1/4`. [RFC 6298 §2](https://www.rfc-editor.org/rfc/rfc6298.html#section-2)

More important for Vallum is Karn's rule: RTT samples must not be taken from retransmitted segments when it is ambiguous which transmission caused the reply. Only distinguishing information such as timestamps removes that ambiguity. [RFC 6298 §3](https://www.rfc-editor.org/rfc/rfc6298.html#section-3). The local networking corpus (Kurose/Ross and Peterson/Davie) teaches the same constraint.

This has direct consequences for Reach:

- consent-freshness probes use fresh single-use transactions and are not retransmitted, so a response can yield an unambiguous RTT sample if the send time is retained;
- migration validation retransmissions reuse the same transaction, so once a retransmission has occurred it is ambiguous which transmission elicited a response. A response to a still-unretransmitted initial challenge can be measured; a response after retransmission must not be used unless the wire design later makes transmissions distinguishable.

### RTP/RTCP feedback

RTP is the clearest contrast: it deliberately carries a feedback control protocol. RTCP sender/receiver reports include sender packet/octet counts, fraction lost, cumulative packets lost, extended highest sequence number, and interarrival jitter. [RFC 3550 §6.4](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4), [§6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1). This is real loss telemetry because receivers report reception quality back to senders.

Vallum has no RTCP-like feedback channel. A receiver can locally infer some inbound counter gaps from authenticated packet counters, as boringtun does, but the sender cannot know them unless a feedback mechanism is added. Adding one is a wire/protocol design decision and should not be smuggled in as telemetry bookkeeping.

### ICE/WebRTC probe statistics

The ICE/WebRTC evidence is summarized with citations in [protocol-status-inspection-apis.md](protocol-status-inspection-apis.md): candidate-pair stats count connectivity-check requests/responses and derive current/total RTT from STUN transactions, including consent checks. This supports reusing existing authenticated request/response probes as *probe RTT* measurements. It does not support presenting those measurements as ordinary data-plane RTT or path-quality proof.

## Design rules

1. **Do not collapse measurement planes.** Keep cumulative operational counters, data-path health windows, control-probe measurements, and diagnostic verdicts distinct.
2. **Ownership follows observation.** `vallum-tunnel` measures ordinary data because it opens/seals it. `vallum-reach` measures probe transactions because it owns their state. The host composes them; neither crate reads hidden cross-layer state.
3. **No new always-on telemetry wire protocol.** Consent and migration probes already exist for correctness. Reuse them opportunistically where measurement is unambiguous. Do not add RTCP-like feedback or MTU probes to the default wire protocol as part of routine telemetry.
4. **RTT must follow Karn's rule.** Measure consent responses because they are single-use. Measure migration responses only when no retransmission occurred. Never mix retransmission-ambiguous samples into an estimator.
5. **Loss needs a trust boundary label.** Receiver-side counter-gap inference is inbound-loss evidence only and can be confused by reordering, epoch transitions, and drops after authentication. Delivery ratio is a health heuristic, not a loss measurement. Neither should be presented as exact path loss.
6. **Handshake RTT is not path RTT.** A handshake RTT is a setup measurement and becomes stale. If retained, expose it as `last_handshake_rtt` or equivalent, never as current RTT.
7. **Migration reset follows RFC 9000 and ADR-0064.** Per-path RTT/loss/quality state resets on IP/interface/local-tuple change. Port-only remote rebinding may retain it. Cumulative operational counters do not reset.
8. **Measurements must not control endpoint commitment.** Telemetry is diagnostic. Validated migration remains the only endpoint-commit path; delivery ratio or RTT must never synthesize `EndpointValidated`.

## Recommended measurement model

### A. Peer-lifetime operational counters — tunnel

These remain cumulative across endpoint migration and rekeys:

- sealed data packets and wire bytes handed to the host for sending;
- opened/authenticated datagrams and wire bytes received;
- delivered plaintext packets;
- queue/drop/rejection counters, split by cause;
- last send/receive/open times;
- last handshake time and reactive reinit counters.

They answer “what has this peer done?” not “is the current path good?”

### B. Path-scoped data-plane measurements — tunnel

Introduce or formalize a separate path-scoped measurement object keyed by the committed remote endpoint and, where the host composition knows it, the exact local endpoint. It owns measurements whose meaning is path-dependent:

- current and last-completed delivery-window sent/opened counts, rather than one conflated pair;
- delivery ratio helper or explicitly documented helper semantics;
- receiver-side inbound counter-gap loss estimation, explicitly labeled as a local estimate;
- future data-plane RTT only if a real feedback mechanism is ever designed.

Reset rules after `EndpointValidated`:

| migration shape | path-scoped measurements | peer-lifetime counters |
|---|---|---|
| local endpoint unchanged; same remote IP, only remote port changed | may retain | never reset |
| remote IP changed | reset | never reset |
| exact local destination/interface changed | reset | never reset |
| endpoint revalidated unchanged | no reset | never reset |

The original `PeerStats.window_sent/window_received` fields were peer-scoped in practice and did not implement this reset contract. They have been replaced by raw current-window and last-completed-window counts that do follow the table above; cumulative peer counters remain separate.

#### Implemented inbound counter-gap estimate

`PeerStats.inbound_counter_gap_loss_estimate` now implements the fourth measurement class in this object. The public type and field names carry the `inbound`, `counter-gap`, and `estimate` labels deliberately. It reports:

- `authenticated_received`: distinct authenticated data datagrams counted inside the measurement baseline;
- `unresolved_reordering_gaps`: skipped counter positions that may still open, so they are not loss evidence yet;
- `aged_out_gaps`: skipped positions that can no longer open because the replay window advanced past them or their epoch stopped being accepted;
- `estimated_loss_ppm`: `aged_out / (aged_out + authenticated_received)` in parts per million. Unresolved positions are excluded until they either arrive or age out.

The estimator observes only packets that authenticated and passed the replay filter in the current measurement domain. That domain is the committed exact path plus a same-IP port-only candidate on the same exact local socket: the migration table already defines that shape as retaining path-quality state, and ignoring its authenticated counters would manufacture false gaps because their replay bits are consumed. Authenticated packets arriving on an unvalidated IP-change or exact-local-change candidate are ignored for the estimate: they must neither contaminate the retained path if validation fails nor be backdated into the new path if validation succeeds. The estimator is updated before the inner-source `allowed_ips` decision, so a datagram rejected as a policy violation still counts as network-delivered for this purpose when it belongs to the measurement domain. That is intentional: the estimate concerns inbound counter continuity, not whether the receiver accepted the inner packet.

Reordering is handled by time-in-counter-space rather than by assuming the next counter. A gap remains unresolved while the missing counter can still be accepted by the same replay-window rule the data plane enforces. Once the highest accepted counter has advanced far enough that the missing counter would be rejected as too old, the unresolved position becomes aged-out evidence. This is still an estimate: a very late packet, local dropping policy, or sender-side queueing behavior can make path use differ from what the receiver can infer.

Rekeys are separate counter streams. The estimator rotates with the session's epoch transition, starts the new epoch at counter zero, and keeps exactly the same retained previous epoch that the session keeps receive-only. A straggler opens under its authenticated epoch/index and fills that epoch's gap rather than being confused with the new epoch's restarted counters. When previous-epoch retention expires or is superseded, unresolved positions in that epoch become aged out because they can no longer open. Counter positions after the last observed counter in an epoch remain unknowable and are never invented as loss.

Migration reset follows the same table above. A non-port-only reset discards all estimator state. Because a reset often happens in the middle of a counter epoch, the first post-reset observation becomes a measurement baseline; earlier counter positions are excluded rather than falsely counted as new-path loss. A subsequent rekey begins after the reset, so its epoch is measured from counter zero. Port-only rebinding and unchanged-endpoint revalidation retain the estimate. Cumulative peer-lifetime counters never reset.

### C. Probe measurements — Reach

Reach may expose **explicitly probe-scoped** measurements in a future additive status extension:

- last consent-response RTT;
- smoothed consent-probe RTT and variance using RFC 6298/RFC 9002-style EWMA;
- consent probes sent, responses received, and retired/unanswered transactions (an approximate probe-loss signal, since late responses are indistinguishable from loss once retired);
- migration validation RTT only for responses received before the first retransmission;
- migration probe suppression/failure counters, if useful.

Every field name or enclosing type must say `probe` so hosts do not confuse fixed-size control traffic with data-plane path quality. Freshness probes are small, fixed-size, authenticated datagrams carrying unpredictable transactions on a randomized schedule; they are useful liveness/RTT evidence but not MTU, throughput, or data-loss measurements. Because the sans-I/O core observes probe-action emission rather than the host's socket transmission, the measured interval can include host dispatch delay. That is acceptable operational probe RTT, but it must not be represented as a strict network-only RTT.

### D. Diagnostic probes — host/tooling, not default protocol

A size-dependent probe remains the only clean discriminator for MTU/PMTUD black holes. It should be an explicit diagnostic mode or host-controlled experiment with strict rate limits, not an always-on addition to Vallum's normal wire protocol. Designing it requires separate anti-amplification, consent, and privacy analysis.

## Implementation recommendation

Proceed in phases rather than as one telemetry blob:

1. **Specify current stats semantics.** Document `PeerStats` fields as peer-lifetime operational counters, separate from migration-reset path-scoped measurement counts.
2. **Introduce path-scoped data-plane measurement state in the tunnel.** Reset it on non-port-only validated migration while preserving cumulative counters. Add focused tests for port-only retention, IP-change reset, unchanged-endpoint revalidation, and cumulative-counter preservation.
3. **Add consent-probe RTT measurement in Reach.** Store first-send time with each outstanding single-use transaction, update a small EWMA estimator on valid response, and expose it as probe-scoped state. Do not sample migration responses after retransmission.
4. **Implement receiver-side counter-gap loss only as a labeled inbound estimate.** Reordering, rekey epoch boundaries, migration, and replay-window interaction make this easy to misread; the implementation must carry an explicit `inbound_counter_gap_loss_estimate` label and separate unresolved reordering evidence from aged-out gaps.
5. **Defer RTCP-like feedback and MTU probing.** Both are separate protocol/policy designs, not telemetry bookkeeping.

## Open questions for implementation review

- Should delivery-window rollover remain fixed at 60 seconds, or become configuration with a deterministic default?

## Implemented decision

The implementation follows the recommended decision: **telemetry remains split by observation ownership; tunnel delivery-window measurements are path-scoped and follow RFC 9000 migration reset rules; current and last-completed windows are exposed as raw counts rather than an over-trusted ratio; consent-probe RTT is exposed separately from control-plane status; receiver-side counter-gap loss is exposed only as `inbound_counter_gap_loss_estimate`; no telemetry wire traffic was added and neither exact data-plane loss nor true data-plane RTT is claimed.** `EndpointValidated` now carries the exact validated local socket as well as the remote endpoint so migration reset can distinguish exact-path changes.
