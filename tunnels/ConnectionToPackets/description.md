<!--
Documentation version: 163
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ConnectionToPackets.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ConnectionToPackets.mdx, and all files must keep the same documentation version.
-->

# ConnectionToPackets Node

## Overview

`ConnectionToPackets` is the active-open inverse of `PacketsToConnection`. It takes an ordinary WaterWall connection
line, opens the matching TCP or UDP flow inside an in-process lwIP stack, and emits the resulting raw IPv4 packets on
the chain's packet side. Return packets arriving on the packet side are injected back into that flow, and the data
comes out as normal downstream payload on the original connection.

```text
ordinary WaterWall connection line
        -> ConnectionToPackets
        -> raw IPv4 TCP/UDP packets on the worker packet line

return IPv4 packets
        -> ConnectionToPackets
        -> downstream data/events on the original connection line
```

`mtu` is resolved and validated once at construction. Each instance keeps
its own MTU; other node overrides do not change it. An invalid inherited core
`misc.mtu` requires a supported explicit node override.

### What It Is

This is a userspace transport bridge, not a transparent replacement for an OS TUN interface. It needs no kernel TUN
device, no raw socket, and no root privileges.

Local applications must enter WaterWall through a connection adapter such as `TcpListener`, `UdpListener`,
`TcpUdpListener`, or `Socks5Server`. Capturing arbitrary traffic from unrelated kernel sockets is outside this node's
scope and still requires an OS routing or VPN mechanism.

### Scope

Supported:

- IPv4 TCP
- IPv4 UDP, including datagrams larger than one MTU
- IP destinations, and domain destinations through the internal `DomainResolver`
- multiple WaterWall event workers

Rejected or dropped:

- IPv6, permanently: see below
- ICMP and every other non-TCP/UDP protocol
- UDP payloads above `65507` bytes, which have no valid IPv4 encoding
- return packets that match no registered flow

ICMP error delivery and preserving the application's original source port are follow-up work.

#### IPv4 Only, By Design

This node emits IPv4 and nothing else. That is a product decision rather than a missing feature: it exists to bridge a
connection into a packet topology whose far side is an IPv4 stack, and an IPv6 packet on that side would have nowhere
to go.

The contract is enforced at both ends:

- With local resolution enabled, the effective `dns-behaviour.strategy` must be `only-ipv4`, so an AAAA-only domain fails DNS with a name in the message instead of
  resolving to an address this node then has to reject
- a literal IPv6 `target-address` is a configuration error
- a destination that is nonetheless IPv6 closes that one line with an explicit error

Enabled lwIP IPv6 support is unchanged. Nodes on one worker share its engine; this bridge still accepts only IPv4.

## Typical placement

### Topologies

For a fixed destination, configure `target-address` and `port` on `ConnectionToPackets`:

```text
TcpListener -> ConnectionToPackets -> packet transport
```

A direct rootless end-to-end path needs no packet transport:

```text
TcpListener -> ConnectionToPackets -> PacketsToConnection -> TcpUdpConnector -> destination
```

For destinations selected separately for each connection, let a preceding node supply the destination context:

```text
TcpListener -> Socks5Server -> ConnectionToPackets
            -> PacketsToConnection -> TcpUdpConnector -> destination
```

A practical encrypted topology sends the packets through WireGuard:

```text
TcpListener -> Socks5Server -> ConnectionToPackets -> WireGuardClient -> UdpConnector
UdpListener -> WireGuardServer(mode=connection) -> TcpUdpConnector -> destination
```

The server references its AuthenticationClient service and inserts its private
PTC, account binding and UserController automatically.

The configured virtual source address must be routable back through the packet topology. For WireGuard, the local side
normally selects the peer with a destination route such as `0.0.0.0/0`, and the remote peer must allow the configured
virtual source address, usually as a `/32`.

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Place this after a node such as Socks5Server that supplies an IPv4 destination and port. Define `packet-side` as the packet topology, and make `10.90.0.1` routable back through it. The node supports IPv4 TCP/UDP only; choose an MTU compatible with that topology.

```json
{
  "name": "connection-to-packets",
  "type": "ConnectionToPackets",
  "settings": {
    "source-ipv4": "10.90.0.1",
    "mtu": 1420
  },
  "next": "packet-side"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Settings

| Setting | Required | Default | Meaning |
| --- | --- | --- | --- |
| `source-ipv4` | yes | none | Virtual IPv4 source assigned to the per-worker lwIP netifs and to every actively opened PCB. There is deliberately no default, because a silently chosen address would eventually collide with a real one. Must not be `0.0.0.0`, a loopback, multicast, or broadcast address. |
| `target-address` | no | `dest_context->address` | IPv4 address or domain to connect to. The exact string `dest_context->address` keeps the incoming destination address. A configured address overrides only that address. Literal IPv6 is rejected. |
| `port` | no | `dest_context->port` | Integer destination port in `1` .. `65535`, or the exact string `dest_context->port` to keep the incoming destination port. |
| `mtu` | no | core `misc.mtu` | Raw IP MTU of the virtual netifs. Valid range `576` .. `9000`. TCP derives its send MSS from it; UDP fragments above it. An inherited core value outside the range is a configuration error, not something to round into range. Core `misc.mtu` is itself validated as a whole number in `68` .. `65535` before it is stored, so it can no longer wrap into a different MTU or into zero. |
| `dns-behaviour` | no | Native lookup with `only-ipv4` | Controls local lookup and DNS transport. Enabled resolution requires `only-ipv4`, or `core-settings` when core also selects it. |
| `tcp-congestion-control` | no | `"bbr3"` | Selects the TCP congestion controller for uploads toward the packet network. Specify the field at most once using the exact string `"classic"`, `"bbr"` (BBRv1) or `"bbr3"` (BBRv3). |
| `tcp-connect-timeout-ms` | no | `30000` | Deadline for the active TCP open. On expiry the line is closed toward the previous node. |
| `max-pending-bytes` | no | `262144` | Pending-data budget before connection establishment or while lwIP's send window is full. Valid range `1024` .. `67108864`. Admission adds 2–16 MiB of delivery headroom based on the RAM profile. Passing the combined bound closes that flow. |

Each peer chooses its own TCP congestion controller. `tcp-congestion-control` leaves UDP unchanged
and works independently of `misc.try-enabling-bbr`, which configures the Linux kernel.

Every optional number is validated rather than defaulted on error. A wrong type, a fractional value, and an
out-of-range value all fail configuration with the field named; only an *absent* field takes the default.

Example:

```json
{
  "name": "connection-to-packets",
  "type": "ConnectionToPackets",
  "settings": {
    "source-ipv4": "10.90.0.1",
    "mtu": 1420,
    "dns-behaviour": {"resolve": true, "strategy": "only-ipv4"},
    "tcp-connect-timeout-ms": 30000,
    "max-pending-bytes": 262144
  },
  "next": "wireguard-client"
}
```

### DNS behaviour

Resolving a hostname means looking up the IPv4 address needed to open the TCP or
UDP flow. This node first selects its target from `target-address`, `port`, or the
incoming destination. It performs a lookup only if the selected address is an
unresolved hostname and local resolution is enabled. A literal IPv4 address or a
destination already resolved to IPv4 needs no lookup. IPv6 is not supported.

Without `dns-behaviour`, local resolution is enabled in `native` mode with the
`only-ipv4` address strategy.

Configure this lookup with `settings.dns-behaviour`:

```json
{
  "dns-behaviour": {
    "resolve": true,
    "mode": "direct",
    "strategy": "only-ipv4",
    "servers": ["203.0.113.53:53"]
  }
}
```

The address is a documentation placeholder; replace it with your resolver.

| Field | Meaning |
| --- | --- |
| `resolve` | Required boolean: `true` allows lookup of unresolved hostnames; `false` disables local lookup. |
| `mode` | `native` (default when enabled), `direct`, or `chain`. |
| `strategy` | `only-ipv4` (default), or `core-settings` when core also selects `only-ipv4`. Other strategies are rejected. |
| `servers` | 1–32 numeric IP, IP:port or [IPv6]:port endpoints; required for direct/chain and rejected for native. |
| `dns-next` | Nonempty DNS-entry name for chain only. |

`native` uses core DNS settings and the worker's shared resolver. It is the default
DNS transport when local resolution is enabled.

`direct` sends DNS queries through a private WaterWall TCP/UDP connector to the
servers you specify.

`chain` sends DNS queries through a selected chain. Use a path with encryption,
such as your VPN, to protect those queries; the mode alone does not encrypt them.
The DNS path must carry both UDP queries and TCP fallback. A route or lookup
failure does not switch to native DNS or another mode.

For `chain`, set `dns-next` to the name of a separate DNS branch that supports
both UDP and TCP. The branch must not already belong to another node. This node
has no default DNS branch; naming this node itself is not allowed.

The disabled form is exactly `"dns-behaviour": {"resolve": false}`. It rejects `mode`, `strategy`, `servers` and `dns-next`. Empty/null/non-object policies, unknown fields and numeric strategies are rejected. Strategy names use the canonical lowercase strings above. `core-settings` chooses address preference only and never changes DNS transport.

With `resolve: false`, destination preparation still runs. Numeric IPv4 addresses or destinations already resolved to IPv4 work; unresolved hostnames fail through the normal line/datagram path without an OS/native DNS fallback.

When enabled, the effective strategy must be `only-ipv4`; `core-settings` is accepted only when core also selects it. This node requires explicit `dns-next` in chain mode.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Capacity

All `ConnectionToPackets` and `PacketsToConnection` instances share one growable
lwIP allocator and its startup limits across the process. Configure these fields
under `misc` in `core.json`, not in the node's `settings`:

| Core setting | Standard default | Resource |
| --- | ---: | --- |
| `lwip-memory-budget` | By [RAM profile](../../core/readme.md#ram-profile) | Pool storage and charged retained packet storage |
| `lwip-max-tcp-flows` | `655360` | TCP connection-state objects, including handshake and closing states |
| `lwip-max-udp-flows` | `65536` | UDP connection-state objects |
| `lwip-max-tcp-listeners` | `1024` | TCP listener objects |
| `lwip-max-tcp-segments` | `1048576` | TCP send, retransmit and receive segment objects |
| `lwip-max-rx-wrappers` | `262144` | PTC wrappers retaining input packets |

Object limits accept whole numbers in `1..4294967295`. The byte budget accepts
whole numbers from `1048576` to the smaller of the target's `SIZE_MAX` and
`9223372036854775807`. Invalid values fail startup; changes require a restart.
Custom builds can change TCP, UDP and listener defaults. Explicit core settings
take precedence. The RAM profile sets the default byte budget and leaves the five
object limits unchanged. All workers share these limits.

Storage grows on demand within both the byte ceiling and the relevant object
limit. The budget charges pool slabs, their headers and alignment, free objects
retained in worker caches, CTP packet-handoff storage in both directions, and
PTC input buffers for as long as their custom pbuf retains them. Cached pool
storage remains charged until reclaimed. It does not preallocate every allowed
flow or reserve the entire byte budget at startup.

The allocator reserves `R = min(1048576, floor(B / 16))` bytes within the
configured byte budget `B` for recovery traffic. Ordinary allocations and caches
are limited to `B - R`. Eligible validated zero-payload TCP ACK/RST ingress and
TCP ACK/RST/keepalive output use a separate recovery path so acknowledgements can
release queued send data even when ordinary capacity is full. This is headroom
inside the same cap, not extra or preallocated memory; recovery traffic can still
be refused if that headroom is exhausted.

RX wrappers have their own entry reserve within `lwip-max-rx-wrappers = L`:
`min(256, max(1, floor(L / 16)))` entries when `L > 1`, and none when `L = 1`.
The default `262144` therefore permits `261888` ordinary wrappers and `256`
recovery wrappers. API pool counts and limits include both classes. CTP's fixed
16 MiB/4096-allocation handoff ceiling similarly contains a 1 MiB/256-allocation
recovery partition, leaving 15 MiB/3840 for ordinary handoffs. Packet input and
handoff first try ordinary admission, then eligible recovery packets may fall
back to their reserved capacity. SYN, FIN and application payload remain ordinary.

When opening TCP, each CTP instance reserves room for one MTU-sized
outgoing packet, including padding, within its ordinary handoff and
shared memory limits. This lets a full TCP send queue emit a packet
so the peer can acknowledge it. All flows share the reservation.
The `external_bytes` field in `stack-stats` includes the unused portion until Stop.
If the reservation cannot fit, CTP refuses the new TCP flow.

The budget is not a process RSS limit. Application pending/ACK queues, receive
staging after pbuf ownership ends, line/node state, engine/port control tables,
unrelated buffers and native kernel resources have their own memory costs.
CTP's per-instance 16 MiB/4096-allocation handoff limit and both bridges'
per-flow queue, out-of-order and closer limits still apply independently.
`tcp-stack-receive-budget` controls advertised receive windows per worker and
does not enlarge any allocator limit. TCP send/receive windows are protocol
ceilings, not per-connection memory reservations.

Capacity refusal can reject a new flow, drop a packet or defer a TCP write until
resources return, according to the affected path. Actual heap allocation failure
remains fatal. Size for simultaneous flows and traffic, including handshakes and
closing connections; a user can have many flows. A
`TunDevice -> PacketsToConnection` chain uses this same userspace allocator.

Each worker still has 255 netif indices shared by its loopback and attached nodes.
Exhaustion refuses an attachment. Packet ingress still requires complete IPv4
datagrams; larger pool limits do not enable fragment input or change reassembly
policy.

#### Source-port capacity

CTP reserves the complete wire tuple before opening TCP or UDP: protocol,
source address and port, destination address and port. The same source port may
serve different destinations or different configured source addresses. Identical
tuples remain exclusive across workers and netifs until their PCB is freed,
including TCP `TIME_WAIT`; changing workers cannot bypass this protection.

For one fixed source IPv4, destination IPv4 and destination port, automatic
allocation has 16,383 TCP ports (`49152..65534`) or 16,384 UDP ports
(`49152..65535`), reduced by existing reservations. Unconnected or wildcard
reservations conservatively exclude their numeric port from scoped allocation.
Each CTP instance still uses one configured `source-ipv4`; this does not add an
automatic source-address pool. More diverse destinations can share port numbers,
but increasing PCB or memory limits cannot remove a fixed tuple's port ceiling.

### Capacity API (`stack-stats`)

Both bridge nodes register the read-only `stack-stats` operation. Grant an
APIServer client the exact configuration, node and operation permission. Use the
existing API client and [normal API framing](../../WaterWall-Docs/docs/05-devguides/api/protocol.mdx) to send a request such as:

```json
{
  "id": "capacity-1",
  "auth": {"client": "monitor", "token": "<configured token>"},
  "selector": {"config": "edge", "node": "connection-to-packets"},
  "operation": "stack-stats",
  "content_type": "application/json",
  "body_encoding": "utf8",
  "body": "{}"
}
```

Replace the selector and credentials with the configured values. The request
body is an empty JSON object, at most 64 bytes including optional JSON whitespace;
fields, trailing data and embedded NUL are rejected. The response is JSON encoded
as UTF-8 inside the ordinary API result body. It describes the whole process,
not just the selected node or calling worker.

| Result field | Meaning |
| --- | --- |
| `scope`, `dynamic` | `"process"` and whether pools grow on demand |
| `memory_budget`, `reserved_bytes`, `peak_reserved_bytes` | Configured ceiling, currently charged storage and its high-water mark |
| `recovery_headroom`, `recovery_bytes`, `external_recovery_bytes`, `recovery_refusals` | Recovery allowance inside the cap, its currently charged storage, its external-storage subset and recovery byte-capacity refusals |
| `external_bytes`, `external_refusals` | Charged CTP handoff/PTC pbuf-retained storage and refused external reservations |
| `byte_refusals`, `reclaimed_bytes` | Shared byte-budget refusals and storage reclaimed under pressure |
| `limits` | Effective TCP/UDP flow, listener, segment and RX-wrapper limits |
| `pools` | Per-pool name, object size, limit, allocated/held objects, peak held, reserved bytes and count/byte refusals |
| `ports.tcp`, `ports.udp` | Active/peak reservations, refusals and scoped/unscoped reservations |

Byte totals and cumulative counters are decimal strings to preserve full width;
object counts and limits are JSON integers. `reserved_bytes` includes recovery
storage, and `external_bytes` includes `external_recovery_bytes`; do not add those
subsets again. `held_includes_worker_caches` is true:
`held` and `peak_held` include free objects reserved in worker caches and must not
be interpreted as live-connection counts. Capacity and port sections are bounded
snapshots taken under their respective locks, not an atomic traffic-wide census.

The handler produces at most 32 KiB of result JSON and checks the gateway's
response limit, working-memory allowance and deadline. A malformed body returns
`expected_empty_object` when an error response fits those bounds; a refused result
can have an empty body. Use per-pool count refusals, shared byte refusals and port
refusals to identify which resource needs attention before changing a limit.

## Advanced behavior

### Checksum Finalization Boundary

On return-side packet ingress, `ConnectionToPackets` is the final consumer of the packet buffer's checksum
recalculation request. It takes and clears that request before any validation or drop path, normalizes the packet into
mutable aligned message storage, and then repairs the supported checksums before queueing bytes for lwIP. A malformed, IPv6,
stopping, or refused packet therefore cannot leak its request into the next unrelated packet on the worker line.

For a complete IPv4 TCP or UDP packet, finalization repairs the IPv4 header and transport checksum.

The packet input accepts complete IPv4 datagrams. MF or a nonzero fragment
offset causes a bounded drop before stack delivery; DF alone is allowed. Reassemble
at device ingress or before this node when fragmented datagrams must be delivered.
The first unsupported-fragment drop logs a warning; subsequent drops increment the
instance counter, whose total is logged at destruction. Rejection releases the
input resources, preserves the packet line and leaves other connections running.
Malformed packet structure follows the existing validation/drop path.

### Fragmentation

A UDP datagram larger than the configured MTU is emitted as IPv4 fragments rather than dropped. The whole datagram is
handed to lwIP, which splits it in `ip4_frag()`, so the identification, offsets and `MF` flag are the stack's rather
than this node's.

Incoming return packets must already be reassembled before this node's downstream
packet callback. The node does not accept fragments into its local stack.
Outgoing UDP fragmentation remains supported; a directly connected packet-to-stack
consumer must receive complete packets, so a path carrying such output needs
reassembly before that consumer. A device's `fragment-policy` only controls its
own reads and does not reassemble packets emitted elsewhere in the chain.

Every output packet of one flow, including fragments, is sent to the same packet
worker. TCP send MSS is derived from the configured MTU. Output fragmentation and
input reassembly are separate responsibilities.

Packet handoff copies in both directions share a per-instance limit of **16 MiB**
(including message metadata and explicit alignment padding) and **4096 allocations**.
Admission reserves both and the process-wide `lwip-memory-budget` before
allocation or copying. Output refusal returns lwIP
`ERR_MEM`; TCP retains its stack retry behavior and UDP follows its send-error/drop
policy. Return input that exceeds the budget is dropped, allowing TCP retransmission;
this never discards already accepted application stream bytes. Dispatch remains
queued even on the same worker. Cancellation, stale flow, shutdown and delivery
release each charge once; injected custom pbufs keep their charge until actual free,
using budget storage that can outlive the tunnel. Egress copies into one padded
buffer sized to the packet with the engine owner's chain padding and charges its
complete allocation. The queued message transfers that same buffer; after the neighbor takes ownership, that
receiver enforces its own retention budget. The first refusal in each direction logs
a warning, and Stop logs accumulated return/output refusal counters.

### Destination And Protocol Selection

ConnectionToPackets selects from the destination offer before preparing
its endpoint for DNS or lwIP. An exact protocol stays TCP or UDP, and a
flexible offer selects TCP. An unusable offer closes the individual line.

`target-address` and `port` select the destination independently. Omit either field, or use its exact
`dest_context->...` value, to keep that part of the incoming destination context. `source-ipv4` remains the virtual
source of emitted packets; it does not select the destination.

These destination settings are applied once, before any optional DNS lookup. With local resolution enabled, an
unresolved selected hostname is looked up whether it came from configuration or the incoming destination. The node
uses the resulting IPv4 address without applying the destination settings again.
The destination must have an address and nonzero port before a flow can open. A plain `TcpListener` supplies the
source TCP protocol, so fixed forwarding does not require SOCKS:

```json
{
  "name": "connection-to-packets",
  "type": "ConnectionToPackets",
  "settings": {
    "source-ipv4": "10.90.0.1",
    "target-address": "example.com",
    "port": 443
  },
  "next": "packets-to-connection"
}
```

This node configuration fits the direct rootless path above. Replace `next` with the entry of your packet transport
when the packet path runs to another host.

There is no fake DNS here. Preserving the original domain for policy decisions on the remote `PacketsToConnection` side
would need a separate metadata protocol and is not part of this node.

### Composition Notes

- The previous node must be layer 4 and the next node must be layer 3.
- A `next` node is required: it is where the packets go.
- Placing this node in a chain makes that chain a packet chain, so per-worker packet lines are allocated for it.

## Implementation details

### Flow Control

For TCP, the bridge controls each direction independently.

- While an application write waits for a connection or TCP send capacity,
  the bridge holds upstream input. Connection progress, a poll or an ACK
  can let queued writes replay. If another write stops partway through,
  the source stays paused until the bridge drains the backlog.
- Received TCP data travels downstream in pieces of up to 1 MiB.
  After each piece the bridge checks whether the consumer is paused
  or the next handoff is blocked at high water. If so, it keeps the
  remaining bytes and withholds window credit until it can continue.
  Otherwise it can return credit while WaterWall still has queued data.
  A clean FIN starts the close deadline. The bridge submits the
  remaining bytes in order before closing that edge.

The total pending-byte bound is `P + L`, where `P = max-pending-bytes` and `L`
is delivery headroom selected by the [RAM profile](../../core/readme.md#ram-profile).
It covers the payload that triggers the input hold. With the default
256 KiB budget, the combined limit is 2.25 MiB in S1 and 16.25 MiB in L2.
The bridge checks this bound before copying any part of the current
write to lwIP. Excess input aborts only that flow. WaterWall keeps the
uncopied part and parks later writes behind it. The line's shared input
budget applies independently, including storage for tiny deliveries.
Raising `max-pending-bytes` or the RAM profile cannot enlarge that budget.

The bridge checks UDP pressure when a datagram arrives for delivery and
again before draining its local queue. If the consumer is paused at either
check, the bridge drops incoming and locally queued datagrams. A hold
that clears between checks leaves the queue intact. A datagram already
handed off to WaterWall can still reach its receiver.

### Lifecycle Notes

- The connection line is **borrowed**. A rejected Init can report
  ordinary refusal. Losing required stream bytes aborts the affected line.
  A received Finish ends at this bridge and never goes back to the sender.
- The per-worker packet lines belong to the chain. They are never initialized as flows and never destroyed at runtime.
  A `Finish` on a packet line is a contract violation and aborts the process.
- Construction is staged: the netif pointer array and the flow registry are each committed before
  the next is attempted, and every failure unwinds through the one `onDestroy()` path. That path decides what to
  release from the state each stage published rather than from how far construction got, so a flow-registry sweep is a
  no-op until the registry exists - the registry owns `flows_lock`, and locking one that was never created, or one its
  own rollback already destroyed, is undefined behavior rather than a recoverable error.
- `onPrepare()` queues one packet-side Init per worker before any reader starts.
  `onStart()` opens bridge admission before workers run. The worker checks
  admission before forwarding Init.
- A gracefully closed TCP flow leaves a tombstone in the flow registry so late FIN/ACK traffic still reaches the right
  worker and netif. It is a routing grace period of `2 * TCP_MSL`, not a model of the PCB's lifetime. The node-owned
  closer uses TX-only `tcp_shutdown(pcb, 0, 1)` and tracks the PCB through `FIN_WAIT_1`, `FIN_WAIT_2`, `CLOSING`, or
  `LAST_ACK`; it does not use `tcp_close()` for a connected flow. When lwIP moves the PCB to `TIME_WAIT`, the closer
  detaches its application callbacks and retires its live registry entry immediately, leaving only lwIP to own the
  `TIME_WAIT` PCB. The separate tombstone may therefore outlive that PCB or expire before it; neither loses a live flow.
- Tombstones are held in a fixed `4096`-entry retirement ring rather than each holding its own worker timer - a timer
  per close made both the timer queue and shutdown cost grow with connection churn. The ring is what makes the bound
  hard: more flows can close inside one grace period than an age-based sweep would be allowed to remove, so past the cap
  the oldest tombstone gives up its place. Expiry is also honoured at lookup, so a node that has gone quiet - and
  therefore never registers or retires anything - cannot keep answering for a tuple whose grace period has passed.
- A registration that lands on a tombstone replaces it. lwIP has already chosen that exact local port, so refusing would
  trade an accepted late-packet ambiguity for a visible connection failure.
- A clean peer FIN ends reads. Keep the PCB until earlier accepted writes
  reach this bridge. At the Finish turn the bridge can transfer the final
  suffix to a node-owned closer. A connected flow uses this handoff even
  with no queued application bytes. The peer may still send data and ACKs.
  Return outstanding receive credit once when the closer takes ownership.
  A refused handoff aborts that flow.
- The closer writes until the peer has every accepted byte and then requests a TX-only shutdown. Its tuple stays
  registered as *draining* - neither active nor a tombstone - so it cannot be evicted while this node still owns the
  PCB. A `30` second deadline covers both queued-byte delivery and a FIN that lwIP has accepted but cannot yet allocate.
  In that latter state `tcp_shutdown()` returns success with `TF_CLOSEPEND`; the closer keeps its callbacks, registry
  ownership, and deadline, and records peer EOF without retiring. An actual transition to `FIN_WAIT_1`, `FIN_WAIT_2`,
  `CLOSING`, or `LAST_ACK` with `TF_CLOSEPEND` clear means the FIN was queued; this real state is reconciled before the
  pending-FIN deadline, so a transition made by the same timer tick wins at deadline equality. `TIME_WAIT` is graceful
  terminal reconciliation and retires the closer without aborting the PCB. A separate `60` second peer-close deadline
  covers active closing states. Closers are also bounded by a shared `16 MiB` byte budget and a `4096` object count;
  past any bound, the PCB is aborted exactly once rather than reporting a clean but truncated EOF or leaving an
  untracked PCB.
- The FIN is sent with a TX-only shutdown, never `tcp_close()`. lwIP resets and frees a PCB whenever `tcp_close()` runs
  in `ESTABLISHED` or `CLOSE_WAIT` with receive credit outstanding - and this node returns credit from an owner-worker
  task, and withholds it entirely while the previous tunnel is paused, so that is the ordinary state rather than an
  exceptional one. The reset would have taken every unacknowledged outbound byte with it, which is precisely what the
  closer exists to prevent. Only a flow that never reached a connected state still closes, where the rule cannot apply.
- On `ERR_MEM`, the bridge tries smaller prefixes and keeps the remaining bytes in order.
  While a write stays blocked, `tcp_poll` schedules retries even if no bytes are in flight
  to trigger `tcp_sent`. Any other write error closes the flow once.
- The line's worker arms a cancellable timer for the active open. Connection success or slot retirement
  cancels the timer immediately, even when the configured timeout spans several days.
- A generation counter stops a *queued* packet of an old flow from being injected into a new flow that reused its tuple
  between lookup and delivery, and it is revalidated on the original owner engine with exact netif identity immediately before injection. It cannot
  identify a packet that arrives from the network after a tuple was retired and reused, because an IP packet carries no
  generation. Tombstones reduce that late-network-packet window but cannot eliminate it.
- `onQuiesceRequest()` closes [bridge admission](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/packets/lwip#bridge-drain)
  for both the packet and connection sides. Queued work checks admission on the
  receiving worker. All bridge calls run on event workers. The coordinator waits
  for every worker to quiesce before starting the drain.
- `onWorkerStop()` detaches PCB callbacks, flow registrations, deadlines,
  drains and the netif inside that worker's engine. It aborts remaining TCP
  PCBs before removing their interface and clears the stack pointers.
  A surviving borrowed slot keeps its pending buffers and references until
  its source retires it, even if the bridge drains first. Main-thread
  `onStop()` verifies the worker barriers and releases shared registries.
- Creation establishes the per-worker netif array, initial flow map capacity and fixed tombstone ring before
  any flow callback can run. Heap allocation failure is fatal; other constructor failures unwind initialized resources.
- lwIP replays refused receive data from its owner-loop timer. Delivery retains the existing pbuf/credit and queued
  callback contract, including data-plus-FIN replay. A required control enqueue refusal first detaches
  the exact PCB callbacks and route inside the owner engine and publishes the borrowed line in the preallocated
  owner-worker terminal registry. Orderly process shutdown is escalation after that terminal handoff; cleanup does not
  depend on the refused queue or on Stop rediscovering the flow.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagNone` |
| `layer_group` | `kNodeLayer3` &#124; `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer3` |
| `required_padding_left` | `0` bytes |

### Engine resources and lifecycle

The runtime lazily creates one raw lwIP engine per ordinary event worker, shared by
all bridge instances on that worker. There is no separate stack thread or protocol
core mutex. PTC selects the flow worker from the current packet tuple; CTP preserves the application
line's owner and queues return packets after tuple/generation lookup. Packet output
and normal-line callbacks remain deferred, including same-worker delivery.

Growable flow/payload pools share the process-wide capacity limits above. Each
active engine adds bounded control tables and 17 timeout records; unused workers
allocate no engine. CTP connected source-port reservations distinguish full wire
tuples and stay held through PCB reclamation, including TIME_WAIT. Unconnected
reservations retain conservative port exclusion. Generated IPv4 and IPv6 fragment
IDs use separate shared sequences with their existing finite-width wrap behavior.
Worker-local detached drain lists retain each node's aggregate 4,096-object and
16 MiB allowance. Pool/quota locks never cover stack traversal or output.

Each worker closes normal loop admission before detaching its engine timer. Nodes
remove their local stack roots during owner drain. Runtime teardown then releases
engines after detached messages settle and before loops and pools disappear. Shared
pools, occupancy accounts and the process ISN secret finalize after all workers exit.
