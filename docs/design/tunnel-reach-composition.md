# Tunnel/Reach endpoint-validation composition

This memo defines the host-side composition required by ADR-0065. Neither
`vallum-tunnel` nor `vallum-reach` owns sockets or cross-crate runtime state;
the host connects them explicitly.

## Required host state per peer

```text
peer identity/handle
Reach exchange role
Reach path key (owned and zeroized by the host)
active exact path epoch
active exact local/remote endpoints
ConsentProbeDriver
MigrationProbeDriver
latest tunnel committed endpoint
```

The exact local endpoint means the UDP destination tuple on which traffic was
received, not merely the socket's wildcard bind. Host socket integration must
supply destination metadata (`IP_PKTINFO`/`IPV6_PKTINFO` or equivalent) where
required.

## Event composition

```text
1. tunnel emits EndpointValidationRequired { peer, source, bytes_received }
2. host locates that peer's MigrationProbeDriver
3. host calls observe_authenticated_remote(source, bytes_received, rng, now)
4. emitted SendProbe actions are transmitted from their exact local tuple
   over the same UDP socket/port namespace as tunnel traffic
5. inbound VRP2 datagrams are decoded by the composed post-selection driver;
   exact-path challenges the local freshness machine cannot recognize are still
   answered through the migration driver's rate-limited echo responder
6. MigrationSucceeded { epoch, local, remote, .. } causes the host to:
   - rotate/rebuild ConsentProbeDriver for the new exact path and epoch
   - inject Event::EndpointValidated { peer, source: remote } into tunnel
   - store the new active endpoint/epoch
7. MigrationFailed leaves tunnel state unchanged
```

`EndpointValidated` must never be synthesized merely because a tunnel packet
authenticated. It is only a consequence of migration validation success or an
equivalent explicit operator/management decision.

## Freshness composition

While a path is active, application-data activity is reported to
`ConsentFreshness::set_data_active`. Freshness `SendProbe` actions use the same
UDP socket/tuple namespace as tunnel traffic. `ConsentExpired` must stop
ordinary outbound traffic on that exact path pending fresh validation; NAT
keepalive policy is separate and does not renew consent.

## Security invariants

- ordinary encrypted tunnel traffic does not refresh consent;
- authenticated tunnel traffic does not commit endpoints directly;
- migration probes are the only traffic sent to unvalidated migration tuples;
- pre-validation migration bytes obey the three-times-received ceiling;
- validation transactions are unpredictable, single-use, and expired;
- responses must match the challenged exact-path identifier;
- pinned tunnel endpoints must not be overridden by validation composition;
- probe sends must use exact tuple metadata, not merely a wildcard socket.

## Deliberately unresolved implementation work

This memo is not yet a runtime implementation. The composition layer still
needs a concrete home: examples/tests can provide an in-memory reference host
first, then downstream product integration can implement the real socket host.
Trigger-rate limiting at the tunnel/composition boundary also needs a concrete
budget so a hostile peer cannot force excess validation work.
