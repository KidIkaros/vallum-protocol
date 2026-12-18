# ADR-0076: Pin-bound application authorization — vallum identity as a scope-bearing credential

**Date**: 2026-12-18 (amended same day after cryptographer consultation; amended again same day — the prelude channel replaces header injection after implementation contact with the byte-pipe reality)
**Status**: ratified with amendments — operator decision in-session, 2026-12-18
**Deciders**: operator; agent draft; cryptographer consultation (qwen38, adversarial review, two rounds) produced seven amendments, all incorporated verbatim into this text — the consultation's verdict was RATIFY WITH AMENDMENTS
**Builds on**: [ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md) (protocol vs product), the pin-forward enrolment line, the live radcore mesh deployment (2026-12-17)
**Context note**: the motivating application is the operator's radiance inference fleet, but the decision is stated for any application sitting behind a vallum tunnel bridge.

---

## Context

The first production mesh revealed a structural gap in how applications consume vallum authentication. The deployment: a loopback-only inference fleet on machine A; a `radcore` tunnel bridge on A accepts pinned peers and forwards their traffic to `127.0.0.1:8098`; machine B's clients reach the fleet through their own local proxy. Verified working, post-quantum end to end.

Three observations drive this ADR:

1. **The tunnel authenticates, then the application forgets.** The hybrid PQ handshake establishes *which machine* is calling — transcript-bound, strict AND-semantics, the strongest operational identity position in the stack. The bridge then forwards the peer's traffic as ordinary loopback TCP. The application sees a loopback connection and learns nothing of the identity the tunnel just proved.

2. **Bearer tokens inside the tunnel are redundant authority.** The fleet's API-key model exists to answer "who may call." Inside a mutually authenticated tunnel the answer is already cryptographic. Asking mesh clients to additionally present bearer tokens re-introduces exactly what key-continuity architecture exists to eliminate: copyable, leakable, loggable shared secrets — a strictly weaker credential riding inside a stronger one.

3. **The loopback-keyless fallback collapses the layers.** The fleet's operator convenience (`loopback-keyless: true` — loopback socket + loopback Host + no foreign Origin answers every route) cannot distinguish a genuinely local operator from a tunnel-forwarded remote peer: both arrive as loopback sockets. Every pinned mesh peer is therefore currently a *keyless full operator* — one authorization layer where the deployment intended two. This is not a vulnerability today (pinning is deliberate cryptographic consent between two machines one human owns) but it is not the posture the architecture means.

The corpus's own roadmap already names the destination: **A3 — the mTLS/TLS replacement for service-to-service — is the strongest unexploited wedge**. This ADR is the authorization half of that wedge: the tunnel proves who; the application must be able to declare what.

## Decision

### 1. The pin is a first-class application credential

Applications MAY bind vallum peer identities to authorization scopes directly. A pinned identity registered with an application carries a scope (the radiance keyring's `operator`/`service` is the first instance) exactly as a bearer key does — but the pin is **public key material**: it is stored plaintext, copied freely, embedded in configuration, and displayed openly. Nothing about a pin requires secrecy; the handshake is the proof. This eliminates the entire class of at-rest secret management for mesh clients — no hashing, no 0600, no rotation of shared secrets.

Pin registration is always deliberate operator action. Nothing in this ADR or anywhere else may create a pin-scope binding automatically.

### 2. The provenance channel — how the application learns what the tunnel proved

The tunnel bridge (the `radcore serve` side) knows exactly which pinned peer each accepted session belongs to. It attests this to the application through **the prelude channel** — amended after implementation contact, replacing this section's original header-injection design. That design assumed an HTTP-aware forwarder: the bridge would strip client-supplied `X-Vallum-*` headers and inject its own, per request. The tunnel bridge that actually exists (radcore) is a byte-level TCP splice — it never parses HTTP, and making it one (websockets, SSE streams, chunked bodies, every forwarding path a fresh place to miss a scrub) would implement the cryptographer's hardest failure mode as a permanent vigilance burden. The scrubbing rule was load-bearing only because attestation traveled inside the client's own byte stream. **Remove that assumption and the entire risk class evaporates.**

The bridge, on accepting a tunneled connection and before splicing a single client byte, writes exactly one attestation line into the fresh connection to the mesh ingress:

```
VALLUM-ATTEST <64-hex-pin-fingerprint> <provenance-token>\r\n
```

— a line deliberately invalid as HTTP, so it can never be confused with client traffic, followed immediately by the client's untouched byte stream. The mesh ingress consumes exactly one prelude line per connection before parsing any HTTP, and treats the connection as attested to that pin for its whole lifetime. There is nothing to scrub because the client's bytes never occupy the attestation position: the bridge writes first, the ingress reads first, and anything the client crafts arrives *after* — as data, where a forged prelude line is just malformed HTTP the server refuses anyway. What was a vigilance rule becomes a construction property. (This is the HAProxy PROXY-protocol pattern, fifteen years battle-tested for precisely this constraint: TCP-level proxies cannot edit HTTP.)

Attestation is therefore **connection-scoped**, and the semantics are the more honest for it: one tunneled connection *is* one pinned peer's session, proven by one handshake. Within a connection every request carries the connection's attested scope; the max-of-proofs composition with any bearer keys presented per-request is unchanged.

The provenance token is unchanged in kind: a 256-bit random shared secret, generated once by the bridge into a 0600 file beside the application's keyring (`mesh-provenance` in the same state directory), read by the application. Possession distinguishes the bridge's attestation from any other local process connecting to the ingress. The ingress MUST treat as unattested any connection with no prelude at all — a missing prelude is how ordinary local clients look, and they get no attested authority — and MUST refuse any connection whose prelude token does not match. The token is never logged, never embedded in error messages, never echoed in diagnostics — implementations may log its presence or absence, never its value. A connection whose prelude is malformed — wrong shape, wrong length, trailing garbage — is closed without response: the prelude position is the one place strictness costs nothing, because only the bridge ever writes there.

**Channel preference, corrected per consultation: on Linux the unix-domain socket is the preferred implementation and the token is the portability fallback.** When the mesh ingress is a unix socket in a 0600-permissioned directory, other-user processes cannot connect at all — the filesystem does the token's work — and `SO_PEERCRED` additionally yields kernel-verified process identity of the bridge, so even a same-UID impostor process is distinguishable from the real bridge by executable identity. In this composition the provenance token is unnecessary and the prelude's pin alone carries attestation, trusted because the kernel vouches for who sent it. The token-based TCP composition remains the portable form and the required form wherever unix sockets or peer credentials are unavailable; deployments should prefer the socket where they can.

The resulting trust chain: the peer's control of its pin's private keys is proven by the handshake; the bridge's knowledge of that fact is inherent (it terminated the handshake); the application's trust in the bridge's attestation rests on the token or on kernel-verified process identity, whose compromise requires reading a 0600 file or owning the user account — capabilities the corpus already places outside this layer's threat model (see the radiance prefix-cache posture analysis, 2026-12-15). The channel defends exactly what it must: other-user local processes and ordinary misconfiguration. It does not pretend to defend against an attacker who already owns the user account — nothing at this layer can, and claiming otherwise would be security theater of exactly the kind the corpus rejects.

### 3. Authorization semantics

- Authentication produces a *set* of valid proofs: a bearer key (operator or service scope), a valid pin attestation (the pin's registered scope), or the local-operator socket identity. The request's effective scope is the **maximum** among the proofs it carries — presenting additional proof never reduces authority.
- A pin attestation never *widens* authority beyond the pin's registered scope, and absence of attestation is never itself a denial — the request falls back to whatever other proofs it carries, including none.
- Unknown pins (attested but unregistered) authenticate as nothing. The recommended application behavior is visibility without authority: log and optionally surface "unknown mesh peer" — never silent acceptance, never silent denial either: the operator chose to pin the machine for tunnel access, but application scope is a separate, deliberate grant.

### 4. Scope binding is per-application; the tunnel carries no opinion

Vallum the protocol authenticates machines. Authorization is application policy (ADR-0059 layering: product concern). The protocol layer therefore carries no scope vocabulary, no role bits, no entitlement claims — and must never grow them. This ADR defines a *consumption pattern* for vallum identity, not a change to vallum itself: no wire format, handshake, or state machine in the protocol repository is affected. One clarification of the semantic boundary, per consultation: a pin's registered scope contributes to the maximum but never caps what other proofs grant — an operator who issues an operator-scope bearer key to a mesh peer has granted operator authority regardless of that peer's pin scope, because credential issuance is the operator's act and the protocol does not distinguish issuance context.

### 5. The mesh ingress — pin-binding requires a non-keyless arrival path

**This section replaces the draft's original retirement-path framing, which the consultation
impeached: with `loopback-keyless` on, mesh traffic arrives as loopback, passes the
three-legged socket test, and holds operator scope before any pin is consulted — pin
attestation under max-of-proofs would be decorative. Pin-binding is therefore defined over a
dedicated ingress, not over the operator's keyless port.**

The application opens a **mesh ingress**: a distinct loopback listener (TCP port or unix socket — see §2's channel preference) that is *never* keyless. On this listener, socket identity grants nothing; a request's scope comes only from the proofs it carries — a bearer key the ring holds, or a valid pin attestation. The tunnel bridge forwards mesh traffic to the mesh ingress exclusively, never to the operator's keyless port. The local operator continues to use the keyless loopback port exactly as before — genuinely local, unchanged, frictionless by adjudicated posture.

The authorization boundary is explicit in the topology rather than encoded in a conditional: the keyless port never sees mesh traffic because the bridge never forwards there, and the mesh ingress never passes socket identity because it is configured not to. A deployment mixing these — a bridge forwarding to the keyless port — reintroduces the single-layer gap and is a misconfiguration the machinery cannot prevent; the composition is the security.

**The provenance channel is security-relevant only in this composition.** The token (or `SO_PEERCRED` verification) is the trust anchor for attestation precisely because the mesh ingress does not grant scope from socket identity; its defended attacker is the other-user local process that can connect to loopback TCP but cannot read the operator's 0600 token file (or connect a 0600-permissioned unix socket). Against the same-user malware the corpus already places outside this layer, no construction at this layer defends — the channel does not pretend otherwise.

### 6. Pin registration is keyring registration

The application's credential registry — the radiance keyring is the first instance — owns pin bindings. Registering a pin is an operator-scope administrative act exactly as minting a bearer key is: `POST /admin/pins` with the pin fingerprint, an operator-chosen name, and a scope. Revocation is the same surface's delete. The keyring's invariants apply to pins and keys as one population: the ring never empties of operator-scope authority through revocation, whether that authority is bearer or pin. Pin entries store public material in plaintext — no digests, no shown-once semantics, no secrecy machinery of any kind: the pin is the public half of an identity, and treating it as a secret would be theater.

Rotation of a peer's identity keys produces a *new* pin; bindings die with the old one (per "What must never happen" #4). Re-registration after rotation is a deliberate operator act — the admin surface must make rotation events visible: at minimum a WARN-level structured log entry in the application's log naming the peer's former binding, and where a dashboard or operator surface exists, a surfaced notice. Silent failure of a previously-working mesh peer is the rotation signal the operator actually observes, and the log line is what explains it.

## What must never happen

1. **No automatic pinning** — pin-scope bindings are created by deliberate operator action only. Presence, discovery, or pairing success never create one (ADR-0075's trust boundary, extended into application scope).
2. **No unscrubbed forwarding** — a bridge that forwards client-supplied `X-Vallum-*` headers has not implemented this ADR.
3. **No authority from the hint** — the 8-byte peer hint is the first 8 bytes of the pin fingerprint, used in vallum internals as a lookup key (routing tables, peer logs). It never appears in the attestation channel and never carries authority: attestation is the full 256-bit SHA3-256 hex fingerprint in the prelude line only. Collisions in 64 bits are birthday-feasible; collisions in 256 bits are not a thing.
4. **No silent scope reduction on rotation** — when a peer rotates its identity keys (new pin), its application bindings die with the old pin. This is correct and deliberate: continuity of authorization across rotation is a re-registration decision for the operator, never an inference the system may make. Rotation events must be loud in application logs.
5. **No scope vocabulary in the protocol** — see §4.

## Open questions

1. **Header-vs-fingerprint granularity**: attesting the pin fingerprint means the application never sees the pin itself — fine for lookup, but means the application cannot independently verify the fingerprint-to-pin correspondence. Acceptable (the bridge is the trusted attestor by construction), recorded here because a stricter deployment may prefer the full pin in the header at a 10KB-per-connection cost.
2. **Unix-domain provenance**: DECIDED by consultation — the unix socket is the preferred Linux implementation (see §2); the token is the portability fallback.
3. **Multi-hop attestation**: nothing here composes across chained bridges. Out of scope until a deployment needs it.

## Consequences

- The radiance keyring gains a second entry type — `pin` entries holding public identity, scope-bound, plaintext-stored — alongside hashed bearer keys. Bearer keys remain the universal layer for clients that cannot speak vallum (browsers, curl, LAN integrations).
- `radcore` gains provenance injection and header scrubbing in the serve path — small, local, testable.
- Mesh operators stop carrying bearer tokens for mesh-capable applications. The tokens that remain in the world shrink to exactly the non-mesh clients, which is the smallest attack surface the architecture can honestly offer.
- The loopback-keyless gap gets an honest retirement path rather than a silent permanent exception.
