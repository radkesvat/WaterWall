<!--
Documentation version: 164
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UdpConnector.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UdpConnector.mdx, and all files must keep the same documentation version.
-->

# UdpConnector Node

## Overview

`UdpConnector` is an outbound UDP client node. It manages worker-local UDP sockets, chooses a destination address and port, and forwards datagrams between the previous node and the selected remote peer.

In practice, this node is used at the end of a chain.

`UdpConnector` accepts normal layer-4 lines, including a carrier created by
WireGuardClient. In `TunDevice -> WireGuardClient -> UdpConnector`, use
`dest_context->address` and `dest_context->port` to connect to the WireGuard
endpoint, or configure another destination such as a UDP relay. Compatible
datagram transforms may appear between the client and connector.

UdpConnector selects UDP from the line's destination transport offer before
resolver preparation. A line offering UDP alone or both protocols can use
this adapter. A missing or incompatible offer closes the line before
a socket is opened.

## Typical placement

```text
UdpListener -> ... -> UdpConnector -> remote UDP service
```


## Minimal practical example

This is a **node fragment**, not a complete config. Put it in a config's `nodes`
array and connect the neighboring nodes shown above.

### Fixed DNS Destination

```json
{
  "name": "dns-out",
  "type": "UdpConnector",
  "settings": {
    "address": "1.1.1.1",
    "port": 53
  }
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"UdpConnector"`.

#### `settings`

- Either `address` + `port`, or `addresses`

  Choose exactly one style:
  - legacy single-destination fields: `address` and `port`
  - weighted multi-destination field: `addresses` (the parser also accepts `adresses`)

  Do not mix `addresses` with the top-level `address` / `port` fields.

- `address` `(string)`
  Destination address selection for the legacy single-destination form.

  Supported values in the current implementation:
  - a constant IPv4 address
  - a constant IPv6 address
  - a constant domain name
  - `"src_context->address"`
  - `"dest_context->address"`

  Constant domain names must contain between 1 and 255 bytes.

- `port` `(number or string)`
  Destination port selection for the legacy single-destination form.

  Supported values in the current implementation:
  - a constant number such as `53`
  - a numeric string such as `"53"`
  - `"src_context->port"`
  - `"dest_context->port"`
  - `"random(x,y)"`

  The `random(x,y)` form chooses one random port in the inclusive range `[x, y]` during line initialization.
  Both bounds must be in `1..65535`, with `x <= y`. The complete bounds are used;
  for example, `random(1000,2000)` selects from `1000..2000`. Text after `)` is rejected.

- `addresses` `(array of objects)`
  Weighted destination list.

  The parser also accepts the alias `adresses`, but `addresses` is the documented spelling.

  Each object must contain:
  - `address`
  - `port`
  - `weight`

  `address` and `port` inside each element support the same forms as the legacy top-level fields.

  `weight` must be a positive integer.
  By default, each new line chooses exactly one element from the array, with probability proportional to its weight.

### Optional `settings` Fields

- `balance-mode` `(string)`
  Controls when weighted destination selection happens.
  This field is optional and defaults to `"connection"`.
  It must be placed directly inside `settings`, not inside each `addresses` element.

  Possible values:
  - `"connection"`: choose one target during upstream `init`; all packets on that WaterWall line keep using that target.
  - `"packet"`: choose a target for each upstream payload packet before sending it.

- `large-send-buffer` `(boolean or positive integer)`
  Sets `SO_SNDBUF` on created UDP sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `true`

- `large-recv-buffer` `(boolean or positive integer)`
  Sets `SO_RCVBUF` on created UDP sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `true`

- `fwmark` `(integer)`
  Linux-style socket mark.
  When the platform provides `SO_MARK`, this value is applied to the UDP socket before bind.
  Default: not set

- `interface` `(string)`
  Restricts the UDP socket to a local network device where supported.
  On Linux this uses `SO_BINDTODEVICE`. On platforms without device binding, WaterWall falls back to binding the socket to the interface's IPv4 address.

- `source-ip` `(string)`
  Binds the UDP socket to a specific local source IP with an ephemeral source port.
  This is useful when the host has multiple local addresses and the default route would choose the wrong source address.
  If `TunDevice` loop protection has published an automatic egress pin, `source-ip` alone does not override that pin. Make sure the source IP belongs to the pinned/default interface, or set `interface` explicitly.

- `dns-behaviour` `(object)`
  Controls local lookup, address selection and DNS transport. By default, native resolution uses the core address preference. See DNS behaviour below.

### DNS behaviour

Resolving a hostname means looking up its IP address before sending a datagram.
`UdpConnector` first selects its destination from the address and port settings.
It looks up that destination only if it is an unresolved hostname and local
resolution is enabled. A literal IP address or an already-resolved destination
needs no lookup.

The policy applies both at connection setup and when packet balancing later
selects another destination. Without `dns-behaviour`, local resolution is enabled
in `native` mode, using the core `dns.domain-strategy` preference.

Configure this lookup with `settings.dns-behaviour`:

```json
{
  "dns-behaviour": {
    "resolve": true,
    "mode": "direct",
    "strategy": "prefer-ipv4",
    "servers": ["203.0.113.53:53"]
  }
}
```

The address is a documentation placeholder; replace it with your resolver.

| Field | Meaning |
| --- | --- |
| `resolve` | Required boolean: `true` allows lookup of unresolved hostnames; `false` disables local lookup. |
| `mode` | `native` (default when enabled), `direct`, or `chain`. |
| `strategy` | `core-settings`, `accept-dns-returned-order`, `prefer-ipv4`, `prefer-ipv6`, `only-ipv4`, or `only-ipv6`; omission uses this consumer's default address preference. |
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

With `resolve: false`, destination preparation still runs. Numeric or already-resolved destinations work; unresolved hostnames fail through the normal line/datagram path without an OS/native DNS fallback.

The policy covers Init and later packet-balanced destination lookups. Each request retains its domain, port and effective strategy before mutable routing context can change.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "udp-out",
  "type": "UdpConnector",
    "settings": {
    "address": "example.com",
    "port": "random(40000,40100)",
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "fwmark": 10,
    "interface": "eth0",
    "source-ip": "192.0.2.10",
    "dns-behaviour": {"resolve": true, "strategy": "prefer-ipv4"}
  }
}
```

#### Weighted Multi-Destination Example

```json
{
  "name": "udp-out",
  "type": "UdpConnector",
  "settings": {
    "balance-mode": "packet",
    "addresses": [
      {
        "address": "1.1.1.1",
        "port": 53,
        "weight": 3
      },
      {
        "address": "8.8.8.8",
        "port": "random(40000,40100)",
        "weight": 1
      }
    ],
    "large-send-buffer": true,
    "large-recv-buffer": true
  }
}
```

`balance-mode` is not a required JSON field. It stays in `settings`, outside the `addresses` array.

### Notes And Caveats

- Domain resolution in this path is asynchronous and keeps pre-resolution datagrams queued in the embedded resolver’s bounded queue.
- `fwmark` and device binding are platform-dependent. `fwmark` is not available on Windows.
- Connection-init DNS resolution is handled by an internal `DomainResolver`; `UdpConnector` uses the shared `dns-behaviour` policy.
- Paused reads drop inbound datagrams instead of buffering them.
- Local source ports are connector-managed and must not be used as line
  identifiers.
- `PacketsToStream` currently bridges self-consistent IPv4 packets and does not
  copy mutable per-packet routing context onto its normal output line. Use
  `PacketsToConnection` for per-flow IPv4 TCP/UDP conversion, or a packet-capable
  UDP adapter when direct packet-line routing semantics are required.
- Downstream `est` is triggered after the local UDP path is ready.

At 1 KiB of retained payload or charge, the connector blocks its input
and pauses the producer. Later datagrams wait in WaterWall with
their own routes.
When the DNS queues empty, input reopens for ordered replay.
The producer stays paused through replay. A new lookup can renew the hold.
The private queues accept an exact fit at
16 MiB of payload and 16 MiB of storage charge, including padding and
alignment. Even an empty buffer consumes charge.
All packet-destination DNS queues on a line share this budget. The embedded
resolver owns application payload queued during initialization. Overflow finishes
only that association; other associations sharing its socket remain usable. Datagram socket writes retain the existing send/drop policy
without a retry queue.

## Implementation details

### What It Does

- Manages outbound UDP sockets in worker-local state.
- Chooses a destination address and destination port.
- Resolves unresolved hostnames when local DNS is enabled.
- Forwards upstream payload from the previous node to the remote UDP peer.
- Forwards datagrams received from the remote UDP peer back downstream.
- Routes received datagrams back to the originating line and drops datagrams from unregistered peers.
- Tracks the UDP line with idle timeouts.
- Applies optional socket options such as `SO_MARK`, device binding, and source-IP binding when supported by the platform.

This node acts like a chain end. It is started by upstream `init` and does not
need a `next` node.

### Detailed Behavior

#### Socket setup

During upstream `init`, `UdpConnector`:

- computes the destination address and port for this line
- maps `dns-behaviour.strategy` onto the line destination context
- resolves an unresolved hostname if local DNS is enabled; IP destinations need no lookup
- prepares worker-local UDP resources for the resolved destination
- applies the configured buffers, source IP, interface, `fwmark`, and egress pin
  to any socket it creates
- starts receive processing as needed and stores independent line state and idle
  tracking

Unlike TCP, this tunnel does not perform a connection handshake.

#### Address and port selection

The destination address can come from:

- a constant JSON value
- `src_context->address`
- `dest_context->address`

The destination port can come from:

- a constant number
- a numeric string
- `src_context->port`
- `dest_context->port`
- `random(x,y)`

This makes `UdpConnector` useful after nodes that fill routing context dynamically.

An internal protocol tunnel can also mark a negotiated destination as authoritative for one outbound adapter. In that
case `UdpConnector` preserves the supplied address and port instead of applying its configured destination selector or
packet balancing. This is internal chain metadata, not a user JSON setting; it lets a SOCKS5 UDP relay use the
`BND.ADDR`/`BND.PORT` that its proxy negotiated.

Observed-protocol metadata may be cleared by a preceding `Router` or sniffer,
but this route-control authority survives that narrow reset. `UdpConnector`
consumes the authority exactly once during outbound setup and clears it before
normal later routing decisions.

When `addresses` is used, the same selection rules apply inside each array element.
In the default `"connection"` balance mode, the connector first picks one destination object by weight, then resolves that chosen object's `address` and `port` for the line.
In `"packet"` balance mode, the weighted choice happens for every upstream payload packet. A normal line may use both IPv4 and IPv6 destinations. Socket selection and local source-port selection are managed internally.

#### Domain resolution

The initial destination and lookup strategy survive routing changes until
the connector establishes its binding or the line closes. A fixed peer
needs only this initial selection.

If local resolution is enabled and the selected address is an unresolved hostname, the internal `DomainResolver` submits asynchronous DNS on the line's worker during upstream `init`. Payloads that arrive before resolution completes are kept in the resolver's bounded pending queue. If the initial lookup fails, the resolver initiates close.

With local resolution enabled, `"packet"` balance mode resolves additional hostnames lazily per destination object on each WaterWall line. The first packet that selects an unresolved domain starts one async DNS request for that destination and packets for that destination wait in a bounded queue. Destination resources are prepared before that queue is flushed; failure drops only the affected destination queue. Static destination contexts are cached, while destinations sourced from mutable line context are rebuilt before use. If mutable context changes while an earlier DNS request for the same destination slot is still pending, the new packet is dropped instead of being queued for the obsolete request. There is no time-based DNS cache and no per-packet DNS request.

#### Establishment semantics

UDP Est reports a ready local binding. A producer can send after Init
as flow control permits, before Est or any remote reply.

#### Worker-local socket management

Socket state is worker-local and address-family-aware. Replies are accepted only
from expected peer endpoints; unknown sources are dropped. Local socket and
source-port behavior is connector-managed and must not be used as line identity.
Pause and idle state remain per line.

#### Data flow direction

- Previous node to remote peer: upstream payload -> UDP send
- Remote peer to previous node: UDP receive -> downstream payload

In both balance modes, received datagrams are accepted only from registered
peers and routed to the originating line. If the owner requests the sender,
each reply carries the IP address and port of the responding peer, including
on fixed and pinned lines.

#### Pause behavior

While an earlier datagram awaits delivery or feedback, later datagrams
for that line wait in a bounded local receive queue.

The connector checks the current hold on each arrival and before
forwarding a queued datagram. An active hold drops the new arrival and any
datagrams still in this line's local receive queue. A hold that clears
between checks leaves that queue intact. Other lines on the socket keep
receiving.

#### Idle timeout behavior

Each association starts with a 30-second timeout. A complete accepted
reply or successful send extends it to 300 seconds from activity. A
valid empty datagram counts. A paused receive, a failed socket send or
a datagram waiting for DNS cannot refresh it. Expiry closes that line
and can abort a blocked exchange. Other peers on the shared socket
retain their own deadlines.
If worker shutdown prevents registration of the first idle entry, the
line closes before acquiring a socket binding.

#### Random destination port selection

If `port` uses `random(x,y)` with `"connection"` balance mode, the destination port is chosen once during line initialization. After that, the line keeps using that selected port for its lifetime.
With `"packet"` balance mode, a `random(x,y)` port is selected when that destination object is first materialized on the line, then reused for later packets that choose the same destination object.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd` &#124; `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |

### UDP splice sending

UDP receives remain ordinary buffers. On an eligible Linux chain, UDP sends accept ordinary data or a real prefix plus a private-pipe body as one datagram to its explicit destination, including empty datagrams. Supported layouts use pipe-to-socket splice. Highly fragmented pipes, or failure to establish a safe fragment bound before sending, use a complete ordinary fallback before socket assembly. Oversized datagrams are rejected without splitting.

Pressure before assembly retains the existing drop policy, without a UDP retry queue. An incomplete splice or failed commit after priming retires only the affected socket; its associated normal lines close through their owners. Shared-socket peers can therefore close together. No truncated remainder is retried, and unrelated sockets remain active. Ordinary sends retain their existing error policy.

The flag does not bypass platform support, `misc.splice`, packet exclusion, or support from every node in the finalized chain, including all branches and private helpers. No end-to-end zero-copy or measured performance gain is promised.

Socket retirement detaches all affected bindings and discards their
pending datagrams before notifying any owner. A late DNS answer cannot
send them through a replacement socket. If a source finishes its own
line first, it receives no Finish in reply.
