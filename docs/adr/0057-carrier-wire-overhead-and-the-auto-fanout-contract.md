# ADR-0057: Carrier wire overhead in the outer budget, and the auto fanout contract

**Date**: 2026-12-05
**Status**: agent default — pending operator ratification
**Deciders**: agent (no operator decision in-session)

> **Shipped-surface note (2026-12-11, gap-audit A8):** `vallum-carrier` shipped as
> *pure buffer codecs* — `lwo`, `segment`, `ss`, `stream` (`carrier/src/lib.rs`).
> The runtime surfaces this ADR describes (`config.rs` carrier-aware budget,
> `TcpTransport`/`AutoTransport`, a `Carrier::wire_overhead()` method,
> `tests/gate.rs`, `carrier_overhead.rs`) are **not** present in the protocol
> crates; per ADR-0059 they are product-side or unshipped. The wire-overhead
> constants that do exist live in the codec modules (`ss` nonce+tag,
> `stream::FRAME_LEN_SIZE`/`MAX_FRAME`). Full reconciliation of this ADR's text
> with the shipped surface is deferred as a documentation task (not a security
> defect); the outer-budget/MTU behavior itself is covered by the tunnel
> segmentation tests.

## Context

Issue #52 closes the carriers audit. Two independent gaps motivated it:

1. **The outer-budget derivation was carrier-blind.** `config.rs` computed
   `budget = outer_mtu - OUTER_HEADER_LEN` (48 bytes, the worst-case outer
   IPv6+UDP header) regardless of carrier. But the carriers are not free:
   `ss` wraps every datagram in a 24-byte nonce plus a 32-byte committing
   AEAD tag (56 bytes per datagram), `tcp`/`tls` prefix every packet with a
   2-byte frame length, and QUIC adds its short header, AEAD tag and
   DATAGRAM frame varints. The kernel's path MTU applies to the *whole wire
   datagram*, so a tunnel payload sized by the flat arithmetic produced
   wire datagrams 2–56 bytes too large — dropped, not slowed, on a path
   exactly at its MTU.
2. **`carrier = "auto"` raced only LWO-UDP against raw TCP**, and the
   question of what fanout means once `tls` and `quic` exist had never been
   answered. The race's one structural guarantee — a peer locks only onto a
   path that delivered a *validated* vallum handshake packet — constrains
   every possible answer.

A third constraint shapes the fanout half: an `auto` peer has **one endpoint
address**. Whatever the race fans out across must be terminable on that one
port, or the endpoint story — one address, configured once, roaming
permitted — breaks.

## Decision

### 1. The per-carrier overhead model (implemented in #52)

`Carrier::wire_overhead()` in `vallum-config` returns the bytes the carrier
adds to every packet beyond the tunnel packet itself:

| carrier | overhead | derivation |
|---|---|---|
| `udp`, `lwo` | 0 | LWO masks header bytes in place |
| `tcp`, `tls` | 2 | the stream frame prefix |
| `ss` | 56 | 24-byte nonce + 32-byte committing AEAD tag |
| `quic` | 32 | short header (1+≤8+≤4) + 16-byte AEAD tag + DATAGRAM varints (≈3), rounded up |
| `auto` | 2 | the worst of its raced set |

The budget derivation, the startup path-MTU clamping, the runtime
`EMSGSIZE`/proactive narrowing arithmetic, the `doctor` MTU check, and the
GUI's wire-size estimate all subtract the same number. The model is
**tested against real wire sizes** (`crates/vallum/tests/carrier_overhead.rs`):
ss and the stream framing exactly, quic empirically — a recording UDP relay
on a loopback wire measures what quinn actually emits, and the test asserts
the model is conservative against the measurement.

Two deliberate modelling choices:

- **Stream carriers account the frame prefix only.** TCP and TLS segment
  rather than drop, so the TLS record envelope is an efficiency concern,
  never a fit concern. The frame prefix is the honest quantum: it is what
  makes a one-packet message one frame.
- **`wire_overhead` does not touch `MAX_OUTER_DATAGRAM`.** The parse cap is
  protocol-internal — it bounds what the tunnel state machine accepts, not
  what the wire carries. Carrier bytes are added and stripped outside the
  protocol, so the cap arithmetic is unchanged.

### 1a. The QUIC bootstrap ceiling (found by the acceptance gate, not by audit)

The netns gate caught what the audit's arithmetic could not: over QUIC, the
tunnel handshook on loopback yet never carried a byte across a real veth.
Wire capture showed the QUIC handshake completing and then only small
control packets — and a loopback size sweep isolated the boundary exactly:
payloads through 1150 bytes arrive, 1180 and above are silently dropped,
forever.

The mechanism is RFC 9000's bootstrap floor. quinn holds datagrams to a
1200-byte wire ceiling until path-MTU discovery proves more; a DATAGRAM
frame larger than the current ceiling is *refused*, not fragmented, and the
refusal is invisible to the layer above. Discovery is driven by traffic
volume — and a tunnel whose large packets are all refused never generates
the volume that would raise the ceiling. The floor is therefore not a
transient: it is the steady state for a tunnel-shaped workload.

So `Carrier::budget_cap()` joins the model: QUIC caps the outer budget at
**1152**, whatever the path arithmetic would allow. The number is measured,
not derived: quinn's acceptance ceiling is `current_mtu − predicted
overhead − frame bound`, a loopback sweep puts the real boundary at
1160–1163 bytes of payload, and the cap keeps margin below it for the parts
of the envelope that vary per connection — connection-id length and
packet-number width both grow over a connection's life, and a cap exact to
the best case would silently drop datagrams late in long-lived sessions.
(An earlier draft of this correction used the naive 1200 − 32 = 1168; the
acceptance gate proved it too large, which is exactly what the gate is
for.) The cost is up to 300 bytes of inner MTU on a
clean 1500 path. Lifting it means feeding measured path MTU into the QUIC
transport configuration — the measurement infrastructure (`probe_path_mtu`)
already exists, but plumbing it into quinn's `initial_mtu` is a
transport-layer change with its own bootstrap-safety analysis (a higher
initial MTU blackholes the handshake on paths narrower than it), so it is
deliberately not part of this correction. QUIC's value — no head-of-line
blocking, TLS-camouflaged datagrams — does not depend on the last 300 bytes
of MTU.

### 1b. The GSO segmentation defect (the root cause the ceiling hid behind)

The ceiling investigation obscured — and then revealed — a deeper transport
bug. Even with fragments correctly sized, nothing crossed a real path: the
wire capture showed the QUIC handshake completing and then either nothing
large at all, or a single **4096-byte datagram** on loopback. The mechanism:

quinn batches several QUIC packets into one transmit buffer when
segmentation offload is enabled — `poll_transmit(now, 8, buf)` may return a
`Transmit` whose `segment_size` is `Some`, meaning the contents are multiple
independent datagrams the kernel is expected to split apart (GSO). The
worker sent the buffer with a plain `send_to` as **one** datagram. On a real
path the batch is far above the MTU and dies on `EMSGSIZE` — swallowed by a
dropped-result `let _ =`; on loopback it arrives as a blob the peer cannot
parse. QUIC DATAGRAM is unreliable either way: nothing is ever retried.

Small datagrams always worked because a single packet is never batched —
which is exactly why the loopback unit round-trips passed while real tunnels
never came up, and why the burst-shaped traffic of a fragmented handshake
was the worst case. The worker now splits batched transmits into one
datagram per segment (and honors `transmit.size`). The loopback size sweep,
the wire-capture relay, and the daemon-level gate test are the regression
net; the lesson — a transport test that never sends a burst never sees the
batching path — is the same shape of lesson as the tenancy shadowing: the
unit seam could not see it, the netns gate could.

### 2. The auto fanout contract (specified; implementation follows the spec)

`auto` remains a happy-eyeballs racer with one invariant above all others:
**validation-before-lock**. A path wins a peer's race only by delivering a
cryptographically validated vallum handshake packet; a stray or spoofed
datagram must never lock a peer onto a path. Every extension of the race is
measured against that invariant.

The fanout is specified as a **two-family race on one port**:

- **UDP family.** LWO-UDP is and remains the always-on start. `quic` does
  **not** join the default race: a UDP port cannot carry both LWO and QUIC
  sockets, and there is no pre-handshake capability negotiation that would
  let a dialer know which the far end speaks. Racing QUIC blindly would mean
  sending traffic the far end cannot parse — noise that violates the spirit
  of validation-before-lock. QUIC stays an explicit carrier choice.
  `ss` likewise stays out: its PSK is per-interface operator configuration,
  and racing it blind means emitting unauthenticated ciphertext at a peer
  that never asked for it.
- **TCP family.** The staggered fallback — today raw TCP at 500 ms — gains
  TLS as the **deeper** fallback, in this order:
  1. LWO-UDP from t=0 (unchanged).
  2. TLS at the stagger (500 ms) **when the interface is TLS-configured**
     (`tls_sni` set), else raw TCP at the stagger as today.
  3. Raw TCP as the final fallback behind TLS, because a network that resets
     even TLS-looking streams is exactly the network raw TCP's simplicity
     serves.

  TLS precedes raw TCP because the deployment that configures `tls_sni` has
  told us its hostile-network expectation: DPI that resets non-TLS streams.
  On such a network raw TCP is dead weight; on a merely UDP-dropping network
  either works, and the extra TLS handshake cost is one RTT paid once per
  peer, not per packet.

- **Port sharing.** TLS and raw TCP terminate on the same TCP port by
  discrimination on the first bytes of the stream. A TLS ClientHello opens
  with a handshake record: `0x16` then a legacy version byte `0x03`. A vallum
  frame opens with a big-endian two-byte length prefix bounded by `MAX_FRAME`
  (32 KiB), so its first byte is the length's high byte. In practice that
  byte is small — the segmenter cuts every outbound message to the outer
  budget before the socket ever sees it, so framed packets stay in the low
  thousands of bytes and the high byte never approaches `0x16` — but
  "in practice" is not a contract. The demux therefore keys on **both**
  bytes (`0x16, 0x03`): a collision needs a frame claiming exactly length
  `0x1603` (5635), which the budget-bound packet stream cannot produce.
  The listener peeks without consuming, hands the connection to the TLS
  acceptor or the raw framer, and the implementation pins the assumption
  with the same style of test the overhead constants have — a frame at the
  largest producible length must never demux as TLS.

- **Lock semantics unchanged.** `LockedUdp` still expires
  (`AUTO_UDP_LOCK`, 15 s) so a peer can fall back when UDP starts silently
  dropping mid-session; `LockedTcp`/`LockedTls` persist while the connection
  lives. A validated UDP answer at any time re-locks UDP — UDP remains the
  preferred path whenever it works, because it is the only family with
  roaming and no head-of-line blocking.

### 3. What ships in #52 vs. what the spec defers

Ships now: the overhead model end-to-end (derivation, runtime narrowing,
doctor, GUI), the QUIC bootstrap cap, the segmenter ceiling that makes the
cap hold for IPv4 destinations, the GSO segmentation fix without which QUIC
carried nothing real, the wire-size test suite, and the ss/tls/quic netns
acceptance gate — which is what caught all of it.

Specified but not yet implemented: the TLS branch of the TCP-family race
and the first-byte demux listener. Today's `auto` remains {lwo, tcp}, which
the model already prices correctly (worst-of-set 2 bytes). The spec is
written so the implementation is additive: no config grammar changes, no
endpoint changes, no lock-semantics changes.

## Alternatives considered

### TLS-first or TLS-only TCP family
- **Pros**: simpler; one stream implementation.
- **Cons**: a deployment without `tls_sni` (or behind a reverse proxy that
  owns TLS termination) needs raw TCP; a TLS-only race would strand it.
- **Why not**: the ordering must serve both hostile-DPI and merely
  UDP-dropping networks; the stagger does that, a single choice cannot.

### QUIC in the default race
- **Pros**: QUIC is the only TLS-carried option without head-of-line
  blocking; on lossy links it strictly dominates TCP-family fallbacks.
- **Cons**: cannot share the UDP socket with LWO without deep packet
  inspection of datagrams that are deliberately indistinguishable; no
  pre-handshake capability signal exists.
- **Why not**: the one-endpoint story is worth more than the lossy-link
  win, and an operator who knows the path wants QUIC can say so — it is an
  explicit carrier. Revisit if a capability negotiation ever lands in the
  wire protocol.

### Configurable fanout (`auto_carriers = [...]`)
- **Pros**: operator control; no hardcoded ordering debates.
- **Cons**: a config grammar change with compatibility implications; moves a
  correctness-critical invariant (validation-before-lock, worst-of-set MTU
  accounting) into operator-visible surface where it can be mis-ordered.
- **Why not**: the race is a resilience mechanism, not a policy surface. The
  overhead model already prices `auto` as worst-of-set; a configurable set
  would need the model to parse and price the operator's list, for no
  demonstrated need.

### First-byte demux vs. distinct ports for TLS and raw TCP
- **Pros of distinct ports**: no demux code.
- **Cons**: two endpoint ports means the peer config carries two addresses
  or the race cannot reach both — the one-endpoint story breaks.
- **Why not**: the demux is ~20 lines against one bit of state and no round
  trips; distinct ports cost every `auto` deployment a second firewall hole
  forever.

## Consequences

### Positive
- The budget derivation is honest on every carrier: a derived inner MTU
  means what it says on ss and quic, not just on udp/lwo.
- The wire-size test suite makes the model falsifiable: if quinn ever
  changes what it emits, the empirical test fails rather than the tunnel
  blackholing in the field.
- The fanout contract is written down: future implementation work has a
  fixed target, and the ordering/lock debates do not need re-litigating.

### Negative
- `auto` still does not use TLS in the race until the demux listener ships;
  a hostile-DPI deployment must still choose `tls` explicitly rather than
  relying on the race to discover it.
- The quic constant is conservative (32 against a measured ≤32), and the
  bootstrap ceiling costs up to 300 bytes of inner MTU on wide paths until
  measured-path feedback lands. Both are deliberate: the alternative is
  datagrams refused in silence, which is how this was found — the tunnel
  simply never came up.

### Risks
- **Demux discrimination assumption**: vallum frames are big-endian
  length-prefixed, and the budget-bound packet stream keeps lengths far
  below the `0x1603` collision point. If the frame format ever grows a
  version prefix, changes endianness, or the segmenter's budget discipline
  weakens so that larger frames reach the stream, the demux breaks silently.
  The stream codec owns `MAX_FRAME` and the segmenter owns the budget; the
  implementation must pin the collision-free invariant with a test, the
  same discipline the overhead constants now have.
- **TLS-record overhead unpriced**: stream carriers account only the frame
  prefix, so a TLS record carrying many small frames is slightly less
  efficient than the model implies. Accepted deliberately: streams segment
  rather than drop, so the error costs efficiency, never correctness.
