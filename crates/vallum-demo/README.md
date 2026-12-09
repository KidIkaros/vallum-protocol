# vallum-demo — reference host and protocol showcase

`vallum-demo` is a complete Vallum host built only from the public sans-IO
APIs. It exists for two reasons:

1. **Reference host.** Everything a downstream integrator must compose —
   pairing, candidate exchange, direct-path validation, tunnel establishment,
   consent freshness, validated roaming — is wired here exactly once, in the
   way the protocol expects. When in doubt, copy this composition.
2. **Living showcase.** It runs the entire novel surface of the protocol
   over real UDP sockets: VRC3 pairing with a human-verified confirmation
   spark, VRP2 direct-path validation, the encrypted tunnel, and validated
   roaming across a deliberate socket rebinding.

Nothing here is faked or short-circuited: the peers use real sockets, a real
clock, OS randomness, and the production state machines. Loopback mode is
part of the repository verification gate for that reason — if composition
breaks, the demo breaks.

## Subcommands

```text
vallum-demo serve     run a rendezvous mailbox server
vallum-demo offer     create a pairing offer
vallum-demo join      answer a pairing offer
vallum-demo loopback  both peers in one process (showcase + regression test)
```

## Quick start: loopback

```sh
cargo run -p vallum-demo -- loopback
```

One process runs a rendezvous server thread plus both peers over real UDP
on the host's primary interface. You should see: pairing, matching
confirmation sparks, direct-path selection, tunnel establishment, encrypted
demo payloads, a deliberate socket rebind, migration validation, endpoint
commit, and payloads continuing afterwards.

## Two terminals, one machine or two machines

On the rendezvous host (any machine both peers can reach — self-hosted,
nothing about the demo requires a specific server):

```sh
cargo run -p vallum-demo -- serve --bind 0.0.0.0:44110
```

Offerer:

```sh
cargo run -p vallum-demo -- offer --rendezvous <server-ip>:44110
# prints a pairing phrase like: 71-globe-atlas
```

Joiner:

```sh
cargo run -p vallum-demo -- join --rendezvous <server-ip>:44110 --phrase 71-globe-atlas
```

Both sides print a confirmation spark. The pairing is only accepted when the
operator confirms the sparks match — that ceremony is the defense against
active man-in-the-middle attacks on the rendezvous path, and it is mandatory
outside loopback mode.

To watch validated roaming, arm the joiner with `--rebind-ms 5000`: five
seconds after tunnel establishment it closes its UDP socket and rebinds a
fresh one, which is exactly what a NAT remapping looks like to the peer.
The offer side then validates the new tuple before committing it.

## Zero-infrastructure mode

With `--copy-paste` there is no rendezvous server at all: the two pairing
blobs are exchanged as base64 text through any channel the operators choose
(chat, email, voice). This is the fallback for networks where no common
third party exists.

## What the demo demonstrates about composition

The security-critical wiring lives in `src/peer.rs`:

- `EndpointValidationRequired` from the tunnel feeds
  `SelectedPathDriver::observe_authenticated_remote`; nothing else may
  trigger migration validation.
- `EndpointValidated` is injected only after `MigrationSucceeded` for the
  matching tuple — authenticated traffic alone never commits an endpoint.
- Freshness/migration probes and tunnel datagrams share the same sockets
  and are demultiplexed by the `VRP2` frame shape.
- Exact local receive tuples come from binding concrete addresses rather
  than wildcard sockets, because `std::net::UdpSocket` cannot report the
  local destination of a received datagram. Production multihomed hosts
  need `IP_PKTINFO`/`IPV6_PKTINFO` instead.

## Deployment lesson: firewalls and roaming

Validated roaming can only happen if trigger traffic can *arrive*. Behind a
default-deny firewall, the first datagram from a peer's new tuple is dropped
before the tunnel ever sees it — no trigger, no validation, no migration.
This is not a protocol limitation; it is the same deployment truth as any
VPN server: **the listening peer's port must be opened in the firewall**,
exactly like a WireGuard listen port. Established-flow conntrack punching
covers the peer that sends first, but migration is precisely the moment when
one side starts sending from a tuple the firewall has never seen.

This was verified live against a production-hardened host (ufw default-deny,
no per-interface trust): with the offerer on an ephemeral port, migration
silently never started; bound into the host's firewall-open UDP range, the
same rebind validated and committed without interrupting traffic.

## Known demo simplifications

- One local candidate per peer; multi-interface inventory is out of scope.
- Demo payloads are minimal hand-built IPv4 packets with a custom protocol
  number, so no root/TUN privileges are needed.
- The rebinding side reconstructs its selected-path driver with the new
  local tuple; a production host would do the same through its interface
  management.
