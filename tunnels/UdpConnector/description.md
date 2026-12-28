<!--
Documentation version: 164
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UdpConnector.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UdpConnector.mdx, and all files must keep the same documentation version.
-->

# UdpConnector Node

## Overview

`UdpConnector` sends whole datagrams for one logical flow per line.
Each active line owns one private UDP socket per usable address family.
Packet balancing can send successive datagrams to different servers
without changing the line's logical destination.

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
  - weighted multi-destination field: `addresses`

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

  Use one array key. The parser accepts `addresses`, `adresses` or
  `destinations`. Do not combine a list with top-level `address` or `port`.

  Each object must contain:
  - `address`
  - `port`
  - `weight`

  `address` and `port` inside each element support the same forms as the legacy top-level fields.

  `weight` must be an integer from `1` through `4294967295`.
  By default, each new line chooses exactly one element from the array, with probability proportional to its weight.

### Optional `settings` Fields

- `balance-mode` `(string)`
  Controls when weighted destination selection happens.
  This field is optional and defaults to `"connection"`.
  It must be placed directly inside `settings`, not inside each `addresses` element.

  Possible values:
  - `"connection"`: choose one target during upstream `init`; all packets on that WaterWall line keep using that target.
  - `"packet"` prepares all targets at setup and chooses by weight among usable targets for each datagram, including the first.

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
  WaterWall uses native device binding where available, including
  `SO_BINDTODEVICE` on Linux. On platforms without device binding, specifying
  `interface` requires a usable IPv4 address on that interface, even with
  `source-ip`. Omit `source-ip` or set it to `0.0.0.0` to use the interface's
  IPv4 address. A specific source address must match it. This fallback
  cannot open an IPv6 socket. A failed family loses all its targets.

- `source-ip` `(string)`
  Binds the UDP socket to a specific local source IP with an ephemeral source port.
  This is useful when the host has multiple local addresses and the default route would choose the wrong source address.
  If `TunDevice` loop protection has published an automatic egress pin, `source-ip` alone does not override that pin. Make sure the source IP belongs to the pinned/default interface, or set `interface` explicitly.

- `dns-behaviour` `(object)`
  Controls local lookup, address selection and DNS transport. By default, native resolution uses the core address preference. See DNS behaviour below.

### DNS behaviour

The connector looks up unresolved names only during setup. In
`"connection"` mode it prepares the chosen destination. In `"packet"`
mode it prepares the whole list before sending anything. Numeric and
already-resolved addresses need no query. Without `dns-behaviour`,
local resolution is enabled in `native` mode with the core
`dns.domain-strategy` preference. A usable target needs a nonzero port
and a concrete peer address. Wildcard addresses (`0.0.0.0` and `::`) cannot
identify a replying peer.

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

With `resolve: false`, only numeric or already-resolved targets can
succeed. Unresolved names are ineligible. There is no native DNS fallback.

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
- `PacketsToStream` carries complete IPv4 packets over a normal line.
  Use `PacketsToConnection` for per-flow IPv4 TCP/UDP conversion.
- Downstream `est` is triggered after the local UDP path is ready.

During setup, DomainResolver retains whole datagrams in arrival order
in a single queue limited to 2 MiB of payload and 2 MiB of storage charge.
Even an empty buffer consumes charge. It pauses the source only after
keeping the first datagram. Finish can cancel the queue. After setup
each send uses one target. A failed send is dropped without retrying
or picking another target.

## Implementation details

### What It Does

- Manages outbound UDP sockets in worker-local state.
- Chooses a destination address and destination port.
- Resolves unresolved hostnames when local DNS is enabled.
- Forwards upstream payload from the previous node to the remote UDP peer.
- Forwards datagrams received from the remote UDP peer back downstream.
- Drops replies from unknown or unused endpoints.
- Tracks the UDP line with idle timeouts.
- Applies optional socket options such as `SO_MARK`, device binding, and source-IP binding when supported by the platform.

This node acts like a chain end. It is started by upstream `init` and does not
need a `next` node.

### Detailed Behavior

#### Socket setup

1. Prepare the selected targets and resolve their names on the owner worker.
2. Register the idle timer and open one unconnected socket for each
   usable family, binding an ephemeral source port. Apply the configured
   buffers, `interface`, `fwmark`, source IP and egress pin to each socket.
3. Exclude all targets of a family whose socket fails to start and recompute
   the weights. If no target survives, close the line without `Est`.
4. Start receiving and send downstream `Est` once.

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
In `"packet"` mode each datagram uses a weighted draw over the surviving targets.

#### Domain resolution

The embedded resolver processes one unresolved name at a time. A slow
name delays the first send. In connection mode a failed target closes
the line. In packet mode each failed target stays out for this line's
lifetime. No target is refreshed in the background. A new line tries
again.

For example, with weights A = 3, B = 5 and C = 1, if B fails, A receives
three of the four possible draws and C receives one. Draws are independent.
Several successive datagrams may go to A.

#### Establishment semantics

UDP Est reports a ready local binding. A producer can send after Init
as flow control permits, before Est or any remote reply.

#### Worker-local socket management

Allow one descriptor and ephemeral port per active line, plus one more
for each line using both IPv4 and IPv6. Check host port and descriptor
limits, kernel socket buffers and Windows posted read buffers. After
close, the OS may reuse a local address and port. A late reply from the
same remote endpoint then cannot be distinguished by UDP addressing.

#### Data flow direction

- Previous node to remote peer: upstream payload -> UDP send
- Remote peer to previous node: UDP receive -> downstream payload

Accept a reply only from an endpoint this line has successfully sent to
on that socket, matching family, IP address, port and IPv6 scope. A delayed
reply from any used endpoint is valid. An unused candidate cannot send
an unsolicited reply. A SOCKS5 reply identifies the original requested
address and port, even when servers answer out of order.

#### Pause behavior

While an earlier datagram awaits delivery or feedback, later datagrams
for that line wait in a bounded local receive queue.

The connector checks the current hold on each arrival and before
forwarding a queued datagram. An active hold drops the new arrival and any
datagrams still in this line's local receive queue. A hold that clears
between checks leaves that queue intact. Other lines keep receiving.

#### Idle timeout behavior

Each association starts with a 30-second timeout. A complete accepted
reply or successful send extends it to 300 seconds from activity. A valid
empty datagram counts. A paused or rejected receive and a failed send
cannot refresh it. Expiry closes only this line and can abort a blocked
exchange. If the first idle registration fails, the line closes before
opening any sockets.

#### Random destination port selection

Read all address and port selectors from the same line context at setup.
For a static UdpListener, `src_context->port` is the listener port.
The client's actual port is separate. Choose each selected `random(x,y)`
port once per entry per line.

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

Pressure before assembly drops the datagram. A failed splice or commit
after priming retires this line and closes its sockets. Other lines
continue. No suffix is sent separately and no UDP retry is queued.

The flag does not bypass platform support, `misc.splice`, packet exclusion, or support from every node in the finalized chain, including all branches and private helpers. No end-to-end zero-copy or measured performance gain is promised.
