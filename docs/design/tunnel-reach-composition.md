# Tunnel/Reach endpoint-validation composition

This memo defines the host-side composition required by ADR-0065. Neither
`vallum-tunnel` nor `vallum-reach` owns sockets or cross-crate runtime state;
the host connects them explicitly.

## Required host state per peer

```text
peer identity/handle
Reach exchange role
Reach path key (shared ownership with the drivers, zeroized on last drop)
active exact path epoch
active exact local/remote endpoints
SelectedPathDriver (composed consent freshness + migration validation)
latest tunnel committed endpoint
```

The exact local endpoint means the UDP destination tuple on which traffic was
received, not merely the socket's wildcard bind. A host that binds sockets to
specific interface addresses knows this by construction. A wildcard-bound host
must either supply destination metadata (`IP_PKTINFO`/`IPV6_PKTINFO` or
equivalent) or honestly report the socket's bound address, in which case
exact-path validation degrades to that less precise tuple rather than
guessing.

## Event composition

```text
1. tunnel emits EndpointValidationRequired { peer, source, local, bytes_received }
2. host locates that peer's SelectedPathDriver
3. host calls observe_authenticated_remote(local, source, bytes_received, rng, now)
4. emitted SendProbe actions are transmitted from their exact local tuple
   over the same UDP socket/port namespace as tunnel traffic
5. inbound VRP2 datagrams are decoded by the composed post-selection driver;
   exact-path challenges the local freshness machine cannot recognize are still
   answered through the migration driver's rate-limited echo responder
6. MigrationSucceeded { epoch, local, remote, .. } causes the host to:
   - rotate/rebuild ConsentProbeDriver for the new exact path and epoch
   - inject Event::EndpointValidated { peer, local, source: remote } into tunnel
   - store the new active endpoint/epoch
7. MigrationFailed leaves tunnel state unchanged
```

`EndpointValidated` must never be synthesized merely because a tunnel packet
authenticated. It is only a consequence of migration validation success or an
equivalent explicit operator/management decision. A rekey handshake that
completes on a changed tuple is likewise a trigger, not a commit: the tunnel
commits an endpoint from a handshake only on the tuple the round trip proved
(ADR-0069).

## Freshness composition

While a path is active, application-data activity is reported to
`ConsentFreshness::set_data_active`. Freshness `SendProbe` actions use the same
UDP socket/tuple namespace as tunnel traffic. `ConsentExpired` must stop
ordinary outbound traffic on that exact path pending fresh validation; NAT
keepalive policy is separate and does not renew consent.

Expiry is terminal for ordinary traffic but not necessarily for the path
(ADR-0068). A host may call `begin_consent_revalidation(now)` to re-probe the
*same* exact tuple: challenges resume immediately, independent of
`data_active`, and a valid response restores consent and emits
`ConsentRestored`. The host resumes ordinary traffic only on `ConsentRestored`;
until then it stays paused (fail closed). Stale pre-expiry responses never
restore consent. The reference host (`vallum-demo`) implements exactly this
pause-then-recover loop.

Continuous renewal is sustainable: a peer's consent challenges arrive on the
active exact tuple and are answered by the migration echo responder *exempt*
from the unvalidated-tuple lifetime caps (ADR-0068 §1), so a healthy path does
not expire after a handful of refreshes. Rate spacing and the 3× byte budget
still bind every echo.

## Status inspection

`SelectedPathDriver::status(now_ms)` is the pull-based inspection surface for
this composition. It reports committed endpoints/epoch, consent freshness and
refresh scheduling, migration phase and deadlines, validation-budget
consumption, retained migration failure history, and the next internal wake
deadline. It is read-only diagnostic state: hosts must not treat a status read
as validation evidence, must not use it to synthesize `EndpointValidated`, and
must not expect it to advance timers. Transition handling still belongs to
`SelectedPathAction` processing.

The status object deliberately has no byte/RTT/loss counters. The Reach driver
observes only its probe control channel, whereas ordinary tunnel payloads are
observed by the tunnel/host data plane. Probe-only counters would therefore be
misleading path-quality metrics. If path-quality telemetry is added later, its
measurement ownership and reset semantics across migration epochs need a
separate design.

## Security invariants

- ordinary encrypted tunnel traffic does not refresh consent;
- authenticated tunnel traffic does not commit endpoints directly;
- a rekey commits an endpoint only on the round-trip-proven tuple (ADR-0069);
- active-path consent renewal echoes are exempt from unvalidated-tuple caps but
  still obey rate spacing and the 3× byte budget (ADR-0068);
- migration probes are the only traffic sent to unvalidated migration tuples;
- pre-validation migration bytes obey the three-times-received ceiling;
- validation transactions are unpredictable, single-use, and expired;
- responses must match the challenged exact-path identifier;
- pinned tunnel endpoints must not be overridden by validation composition;
- probe sends must use exact tuple metadata, not merely a wildcard socket;
- migration validation uses the exact local tuple on which trigger traffic
  arrived, never an assumed interface;
- status inspection must never expose outstanding transaction identifiers or
  become an endpoint-commit path.

## Implementation status

Trigger-rate limiting at the tunnel boundary is implemented: at most one
`EndpointValidationRequired` per peer per 500 ms. The in-memory reference
composition is proven in the tunnel integration tests. The concrete real-socket
host is the `vallum-demo` binary: it composes the exact event flow above over
real UDP sockets and serves as the reference implementation for downstream
integrators. Hosts with unusual requirements may still hand-compose; the
invariants below are the contract either way.
