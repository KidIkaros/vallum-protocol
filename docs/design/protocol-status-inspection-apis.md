# Protocol-library status, failure, and inspection APIs

**Date**: 2026-12-09
**Status**: design evidence for the selected-path status API
**Scope**: post-selection `vallum-reach` status/inspection surface; not a traffic-metrics architecture

## Question

How do comparable protocol libraries expose connection/path state, failure, and operational inspection to hosts? The immediate design decision is the API shape for `SelectedPathDriver`: coarse state, detailed state, failure retention, time representation, and what must remain internal.

## Primary-source evidence

### ICE / RFC 8445 and WebRTC-flavored implementations

RFC 8445 uses deliberately small finite-state vocabularies. A checklist is `Running`, `Completed`, or `Failed`; candidate pairs are `Frozen`, `Waiting`, `In-Progress`, `Succeeded`, or `Failed`; the aggregate ICE state is derived as `Completed` only when all checklists complete, `Failed` only when all fail, and `Running` otherwise. These are control-plane states, not diagnostics or quality metrics. [RFC 8445 §6.1.2.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-6.1.2.1), [§6.1.2.6](https://www.rfc-editor.org/rfc/rfc8445.html#section-6.1.2.6), [§6.1.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-6.1.3)

The modern sans-IO `webrtc-rs/rtc` implementation mirrors that separation. Its `RTCPeerConnection` performs no I/O and reads no clock; application-visible state changes are emitted through `poll_event`, while `get_stats(now, selector)` returns a separately structured report stamped with caller-supplied time. [`RTCPeerConnection` driving documentation](https://github.com/webrtc-rs/rtc/blob/faec19353510/src/peer_connection/mod.rs#L658-L688), [`get_stats`](https://github.com/webrtc-rs/rtc/blob/faec19353510/src/peer_connection/mod.rs#L2468-L2499), [`RTCPeerConnectionEvent`](https://github.com/webrtc-rs/rtc/blob/faec19353510/src/peer_connection/event/mod.rs#L229-L390)

Its ICE connection state is the small W3C-shaped enum `New`, `Checking`, `Connected`, `Completed`, `Disconnected`, `Failed`, `Closed`. `Disconnected` means connectivity was lost but recovery may be possible; `Failed` means candidate pairs failed and the connection cannot currently be established. The enum is `#[non_exhaustive]`. [`RTCIceConnectionState`](https://github.com/webrtc-rs/rtc/blob/faec19353510/src/peer_connection/state/ice_connection_state.rs#L109-L181), [ICE `ConnectionState`](https://github.com/webrtc-rs/rtc/blob/faec19353510/rtc-ice/src/state/mod.rs#L9-L42)

WebRTC does not stop at the coarse enum. ICE candidate-pair statistics expose packet/byte counters, connectivity-check request/response counts, consent request counts, current and total RTT, nomination, timestamps, and the same candidate-pair state. These statistics are a report/snapshot, not a replacement for the state enum. [`RTCIceCandidatePairStats`](https://github.com/webrtc-rs/rtc/blob/faec19353510/src/statistics/stats/ice_candidate_pair.rs#L68-L166), [`Agent::get_candidate_pairs_stats(now)`](https://github.com/webrtc-rs/rtc/blob/faec19353510/rtc-ice/src/agent/agent_stats.rs#L224-L248)

Two details are especially relevant to Vallum:

- the sans-IO ICE stats constructors reject hidden-clock `Default` behavior because a report taken under a virtual clock must read in virtual time throughout [`CandidatePairStats::new(now)`](https://github.com/webrtc-rs/rtc/blob/faec19353510/rtc-ice/src/agent/agent_stats.rs#L116-L130);
- the ICE agent distinguishes authenticated reachability from ordinary traffic: non-STUN traffic may be accepted after authentication, but accepting it does **not** refresh consent [`Agent::is_valid_non_stun_traffic` / `is_authenticated_remote`](https://github.com/webrtc-rs/rtc/blob/faec19353510/rtc-ice/src/agent/mod.rs#L626-L650).

RFC 7675 supplies the consent-specific state semantics: consent is obtained when a pair enters the ICE `Succeeded` state, expires after 30 seconds without a valid authenticated response, uses randomized 4–6 second default refreshes, single-use transaction identifiers, no retransmission of an individual consent request, and cannot be re-established by a late response after expiry. [RFC 7675 §5 and §5.1](https://www.rfc-editor.org/rfc/rfc7675.html#section-5.1)

### QUIC / RFC 9000 and quinn-proto

RFC 9000 treats validation success and failure as path-local facts. A correct `PATH_RESPONSE` validates the path on which the corresponding `PATH_CHALLENGE` was sent even if the response arrives on another path. Validation failure means the new path is unusable; it does not end the connection unless no valid alternative path remains. [RFC 9000 §8.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.3), [§8.2.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.4), [§9.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.1)

`quinn-proto` is the clearest sans-IO Rust API analogue. Its `Connection` documentation divides methods into simple `&self` getters, input handlers, mutators, and polling functions. It exposes `is_handshaking`, `is_closed`, `is_drained`, `remote_address`, `local_ip`, `rtt`, `min_rtt`, `current_mtu`, and `stats()` as inspection methods. [`quinn_proto::Connection`](https://docs.rs/quinn-proto/0.11.19/quinn_proto/struct.Connection.html)

Terminal failure is both an event and structured data: `Event::ConnectionLost { reason: ConnectionError }` carries a typed reason rather than a string or a bare state transition. [`quinn_proto::Event`](https://docs.rs/quinn-proto/0.11.19/quinn_proto/enum.Event.html)

Detailed operational measurements live in `ConnectionStats` / `PathStats`: RTT, minimum RTT, congestion window, congestion events, lost packets/bytes, sent packets, PLPMTUD probes, black-hole detection, and current MTU. The public stats structs are `#[non_exhaustive]`. This is evidence for exposing measured path-quality data separately from correctness-critical state. [`quinn_proto::PathStats`](https://docs.rs/quinn-proto/0.11.19/quinn_proto/struct.PathStats.html), [`stats.rs` source](https://docs.rs/quinn-proto/0.11.19/src/quinn_proto/connection/stats.rs.html#133-160)

### rustls

rustls exposes a small set of semantic state probes and negotiated facts rather than a large public state machine. `CommonState` offers `wants_read`, `wants_write`, `is_handshaking`, `peer_certificates`, `alpn_protocol`, `negotiated_cipher_suite`, `negotiated_key_exchange_group`, `protocol_version`, and `handshake_kind`. Values that are not yet meaningful return `Option`; the API does not pretend that negotiation results exist before they are known. [`rustls::CommonState`](https://docs.rs/rustls/0.23.48/rustls/struct.CommonState.html)

`process_new_packets` returns `IoState` with bytes-to-write/read and peer-close information. Errors from the TLS protocol are fatal to the connection and subsequent calls repeat the error, making the failure boundary explicit. [`rustls::ClientConnection::process_new_packets`](https://docs.rs/rustls/0.23.48/rustls/client/struct.ClientConnection.html), [`rustls::IoState`](https://docs.rs/rustls/0.23.48/rustls/struct.IoState.html)

The relevant lesson is restraint: expose stable semantic facts that callers can act on, not internal machine positions that would freeze implementation details into the public API.

### snow / Noise

snow exposes handshake-phase state through simple booleans (`is_initiator`, `is_handshake_finished`, `is_my_turn`) and explicit phase transition by consumption (`into_transport_mode`). It exposes selected handshake artifacts such as remote static key and handshake hash when those artifacts are meaningful. [`snow::HandshakeState`](https://docs.rs/snow/0.10.3/snow/struct.HandshakeState.html)

Its `TransportState` has no comparable rich status surface: after the handshake, the Noise transport object is primarily a cipher state machine. The lesson is negative as well as positive: a post-selection API should not pretend transport cryptographic state is path health. Path liveness belongs to the path-management layer.

### WireGuard implementations

`boringtun` exposes a compact operational stats tuple from each tunnel: time since last handshake, bytes sent/received, estimated loss, and estimated RTT. [`boringtun::noise::Tunn::stats`](https://github.com/cloudflare/boringtun/blob/6dcc889a95ad/boringtun/src/noise/mod.rs#L577-L590)

wireguard-go's UAPI separates runtime inspection/configuration from the protocol machine. Its `get` operation serializes peer endpoint, last handshake time, transmit/receive byte counters, persistent keepalive interval, and allowed IPs. [`wireguard-go device/uapi.go`](https://github.com/WireGuard/wireguard-go/blob/b3bc704ef0ee/device/uapi.go#L100-L125). The kernel interface exposes the same operational facts through netlink attributes. [Linux WireGuard netlink specification](https://docs.kernel.org/netlink/specs/wireguard.html)

The WireGuard lesson is that operators need a small set of stable, meaningful facts — endpoint, last successful handshake, bytes — while the protocol implementation remains free to keep handshake/session internals private.

## Cross-cutting API rules evidenced by the implementations

1. **Use a small control-plane vocabulary; do not encode diagnostics in one giant enum.** ICE separates checklist, pair, aggregate connection, gathering, and peer-connection states. Vallum's selected path likewise has orthogonal consent and migration axes and should not collapse them into one misleading scalar.
2. **Events and snapshots answer different questions.** Events say “this transition just happened”; snapshots say “what is true now?” Requiring hosts to reconstruct current state by replaying every action is fragile.
3. **Failure severity must be explicit.** QUIC path-validation failure is path failure, not automatically connection failure. WebRTC distinguishes recoverable `Disconnected` from terminal `Failed`. Vallum migration failure therefore belongs in migration state, while consent expiry belongs in consent state.
4. **Terminal or retryable failure needs a typed reason when one exists.** quinn's `ConnectionLost { reason }` is the clearest model. Vallum currently has one migration failure cause — validation timeout — and can model that honestly without inventing speculative causes.
5. **Inspection snapshots use the caller's time base.** Sans-IO types must not read a hidden clock. The fact that `rtc` stamps stats with caller-supplied `Instant` is direct evidence for `status(now_ms)` in Vallum's `u64` millisecond time base.
6. **Operational measurements are additive and separate from control state.** quinn/WebRTC/WireGuard all separate byte/RTT/loss counters from correctness-critical state. `SelectedPathDriver` currently sees only probe traffic, not ordinary tunnel payloads, so byte counters inside it would measure the control channel and could be misread as path quality. Data-plane metrics belong in the tunnel/host composition unless explicitly fed into Reach later.
7. **Do not expose unpredictable protocol material.** Transaction identifiers are authentication-critical while outstanding. Public inspection may expose attempts, deadlines, endpoints, and epochs, but not outstanding transaction bytes or exact-path identifiers as operational conveniences.
8. **Reserve evolution with `#[non_exhaustive]`.** The modern WebRTC and quinn public enums/structs use it for exactly this reason; Vallum already uses the same public-API convention.

## Selected-path API decision

`SelectedPathDriver` should expose one coherent by-value snapshot:

```text
SelectedPathDriver::status(now_ms) -> SelectedPathStatus
```

The snapshot contains:

- active exact local/remote endpoints and committed epoch;
- consent inspection: active/expired state, expiry deadline, outstanding challenge count, next scheduled refresh challenge, and whether data-driven freshness is active;
- migration inspection: idle/validating phase, candidate endpoints and epoch when validating, transmission attempts, optional retransmission deadline, validation-attempt budget consumption, and the most recent retained migration failure;
- next wake deadline for host event-loop integration.

This is a **snapshot**, not a mutable reference and not a replacement for `SelectedPathAction` transition notifications. It is safe to call at any time with `&self`; it must not drive state, read a clock, perform I/O, or expose transaction/authentication secrets.

Migration failure is retained as diagnostic history because migration failure is nonterminal and asynchronous: the last validated path remains active, so there is no terminal connection object on which to hang the reason. The retained failure records the failed exact candidate endpoints and epoch, typed reason (`ValidationTimeout` initially), transmission count, and effective failure time in the caller's millisecond time base. For a timeout the effective time is the validation deadline rather than the later instant at which a host happens to poll. It is historical evidence, not current path state; a later successful migration does not erase that history.

Traffic/RTT/loss statistics are deliberately out of scope for this first status API. RFC 9000-style path quality cannot be inferred from consent/migration probes alone, and `SelectedPathDriver` does not see ordinary encrypted payloads. Adding byte counters here anyway would create a plausible-looking but wrong operational metric. A future path-quality design must first decide which layer observes ordinary traffic and how port-only versus IP-changing migration resets measurements.

## Consequences for implementation

- add `SelectedPathStatus`, `ConsentInspection`, `MigrationInspection`, `MigrationPhase`, `MigrationFailure`, and `MigrationFailureReason` as public `Copy`-able value types where representation permits;
- keep existing `consent_status`, endpoint, epoch, and transition-action APIs intact;
- implement `MigrationValidator::inspection(now_ms)` and `ConsentFreshness::inspection(now_ms)` as layer-local snapshots, then compose them in `SelectedPathDriver::status(now_ms)`;
- retain the most recent migration timeout in the validator when expiry occurs, while read-only inspection evaluates already-effective deadline expiry even if the host has not yet polled the transition action;
- do not add outstanding transaction identifiers, outstanding candidate exact-path identifiers, path keys, or mutable internal state to the new snapshot surface;
- document that `last_failure` is diagnostic history and that probe-only counters are not path-quality measurements.
