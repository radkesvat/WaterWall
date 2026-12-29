<!--
Documentation version: 156
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TcpConnector.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TcpConnector.mdx, and all files must keep the same documentation version.
-->

# TcpConnector Node

## Overview

`TcpConnector` is an outbound TCP client node. It builds a destination address from its own configuration or from the line routing context, opens a TCP connection, and forwards traffic between the previous node and the remote server.

In practice, this node is used at the end of a chain.

TcpConnector selects TCP from the line's destination transport offer before
resolver preparation. A line offering TCP alone or both protocols can use
this adapter. A missing or incompatible offer closes the line before
a socket is opened.

## Typical placement

```text
TcpListener -> ... -> TcpConnector -> remote TCP service
```


## Minimal practical example

This is a **node fragment**, not a complete config. Put it in a config's `nodes`
array and connect the neighboring nodes shown above.

### Fixed Remote Destination

```json
{
  "name": "out",
  "type": "TcpConnector",
  "settings": {
    "address": "example.com",
    "port": 443,
    "dns-behaviour": {"resolve": true, "strategy": "prefer-ipv4"}
  }
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TcpConnector"`.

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

  Examples:
  - `"93.184.216.34"`
  - `"2606:2800:220:1:248:1893:25c8:1946"`
  - `"example.com"`
  - `"src_context->address"`

- `port` `(integer or special string)`
  Destination port selection for the legacy single-destination form.

  Supported values in the current implementation:
  - a JSON integer from `1` through `65535`, such as `443`
  - `"src_context->port"`
  - `"dest_context->port"`

- `addresses` `(array of objects)`
  Weighted destination list.

  The parser also accepts the alias `adresses`, but `addresses` is the documented spelling.

  Each object must contain:
  - `address`
  - `port`
  - `weight`

  `address` and `port` inside each element support the same forms as the legacy top-level fields.

  `weight` must be a JSON integer from `1` through `4294967295`.
  Write numeric ports and weights without a decimal point or exponent.
  Each new line chooses exactly one element from the array, with probability proportional to its weight.

  Each object may also contain its own:
  - `nodelay`
  - `fastopen`
  - `large-send-buffer`
  - `large-recv-buffer`
  - `fwmark`
  - `interface`
  - `source-ip`
  - `dns-behaviour` with only a `strategy` field

  If any of these fields is omitted in an address object, the top-level value from `settings` is used as that object's default. For `interface` and `source-ip`, a per-address JSON `null` disables an inherited top-level value.

### Optional `settings` Fields

- `nodelay` `(boolean)`
  Enables `TCP_NODELAY` on the outbound socket.
  Default: `true`

- `linger-on-normal-close` `(boolean)`
  Enables bounded linger for ordinary outbound TCP sockets on Linux. This node setting applies across all destinations.
  Default: `true`

- `linger-max-discard-bytes` `(nonnegative integer)`
  Limits input discarded per socket during ordinary close linger. This node setting applies across all destinations; fallback and explicit fallback linger requests are exempt. `0` disables the byte cap.
  Default: `1048576` (1 MiB)

- `fastopen` `(boolean)`
  Requests `TCP_FASTOPEN` on the outbound socket when the platform exposes that socket option.
  Default: `false`

- `large-send-buffer` `(boolean or positive integer)`
  Sets `SO_SNDBUF` on outbound sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `false`, or `true` when this option is omitted and the chain contains `MuxClient` or `MuxServer`.

- `large-recv-buffer` `(boolean or positive integer)`
  Sets `SO_RCVBUF` on outbound sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `false`, or `true` when this option is omitted and the chain contains `MuxClient` or `MuxServer`.

  Mux chains explicitly request 16 MiB for omitted buffer options, regardless of
  core `misc.tcp-tune` or sysctl success. Without a Mux node, omitted options use
  kernel defaults. Explicit `false`, `true`, or byte sizes keep their meanings.

- `fwmark` `(integer)`
  Linux-style socket mark.
  When the platform provides `SO_MARK`, this value is applied to the outbound socket before connect.
  Default: not set

- `interface` `(string)`
  Restricts the outbound socket to a local network device where supported.
  On Linux this uses `SO_BINDTODEVICE`. On platforms without device binding, WaterWall falls back to binding the socket to the interface's IPv4 address.

- `source-ip` `(string)`
  Binds the outbound socket to a specific local source IP with an ephemeral source port before connect.
  This is useful when the host has multiple local addresses and the default route would choose the wrong source address.
  If `TunDevice` loop protection has published an automatic egress pin, `source-ip` alone does not override that pin. Make sure the source IP belongs to the pinned/default interface, or set `interface` explicitly.

- `dns-behaviour` `(object)`
  Controls local lookup, address selection and DNS transport. By default, native resolution uses the core address preference. See DNS behaviour below.

When `addresses` is used, destination-specific options can be set at the top level as defaults and overridden independently by each address object. A destination's `dns-behaviour` accepts only `strategy`; lookup enablement and DNS transport remain node settings.
For `large-send-buffer` and `large-recv-buffer`, an omitted top-level value becomes `true` automatically when the finalized chain contains `MuxClient` or `MuxServer`, independently of core `misc.tcp-tune`. A per-address omitted value inherits the effective top-level value. Explicit `false` still disables explicit socket buffer sizing.

### DNS behaviour

Resolving a hostname means looking up its IP address. `TcpConnector` first chooses
the destination from its address and port settings, including any weighted
selection. It then looks up the selected address only if it is an unresolved
hostname and local resolution is enabled. A literal IP address or an already-resolved
destination needs no lookup.

The lookup concerns the server this connector will dial. After a proxy client,
that is the proxy server; in a direct connection, it is the application's target.
Without `dns-behaviour`, local resolution is enabled in `native` mode, using the
core `dns.domain-strategy` address preference.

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

A weighted `destinations[]` entry may use `"dns-behaviour": {"strategy": "only-ipv4"}` as a strategy-only override; `addresses` remains accepted. It inherits node transport, servers and DNS branch. Other policy fields there, or any explicit override with node resolution disabled, are rejected. The destination is selected once; its socket options and strategy survive DNS.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "outbound-tcp",
  "type": "TcpConnector",
  "settings": {
    "address": "example.com",
    "port": 443,
    "nodelay": true,
    "fastopen": false,
    "large-send-buffer": true,
    "large-recv-buffer": 4194304,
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
  "name": "outbound-tcp",
  "type": "TcpConnector",
  "settings": {
    "addresses": [
      {
        "address": "192.0.2.10",
        "port": 443,
        "weight": 5,
        "nodelay": true,
        "fastopen": false,
        "large-send-buffer": true,
        "large-recv-buffer": 4194304,
        "fwmark": 10,
        "interface": "eth0",
        "source-ip": "192.0.2.10",
        "dns-behaviour": {"strategy": "prefer-ipv4"}
      },
      {
        "address": "198.51.100.20",
        "port": "dest_context->port",
        "weight": 1,
        "interface": "eth1",
        "source-ip": "198.51.100.10"
      }
    ],
    "nodelay": true,
    "fastopen": false,
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "fwmark": -1,
    "dns-behaviour": {"resolve": true, "strategy": "prefer-ipv4"}
  }
}
```

### Notes And Caveats

- This node is meant to be used as an outbound chain end.
- `fwmark` and device binding are platform-dependent. `fwmark` is not available on Windows.
- DNS resolution in this path is asynchronous and handled by an internal `DomainResolver`; `TcpConnector` uses the shared `dns-behaviour` policy.

## Implementation details

### What It Does

- Chooses a destination address and port.
- Resolves unresolved hostnames when local DNS is enabled.
- Opens an outbound TCP socket.
- Forwards upstream payloads from the previous node to the remote socket.
- Forwards remote socket payloads back downstream to the previous node.
- Applies optional socket options such as `TCP_NODELAY`, `TCP_FASTOPEN`, `SO_MARK`, device binding, and source-IP binding when supported by the platform.

This node behaves like a chain end. Its downstream entry callbacks are disabled because the outbound connection is initiated from upstream `init`.

### Detailed Behavior

#### Chain behavior

`TcpConnector` receives line creation from upstream. During upstream `init`, it chooses the destination and stores the selected connector options, then passes the line through its internal `DomainResolver`. The connector core starts the outbound TCP connection only after the selected destination is already an IP address.

The normal flow is:

- previous node creates or passes a line
- `TcpConnector` selects destination address and port
- internal `DomainResolver` looks up an unresolved selected hostname when local DNS is enabled
- outbound socket is created
- asynchronous connect begins
- accepted writes can queue while connecting
- connection success starts pending writes before downstream `est` on an open edge
- a hold can delay the first read without delaying establishment

#### Address selection

`address` can come from three places:

- constant value from JSON
- `src_context->address`
- `dest_context->address`

The same is true for `port`.

When `addresses` is used, the same selection rules apply inside each array element.
The connector first picks one destination object by weight, then resolves that chosen object's `address` and `port` for the line.
The chosen object's socket options and `dns-behaviour.strategy` are used for that line; omitted option fields inherit the top-level defaults.

This makes `TcpConnector` useful in chains where earlier nodes decode or rewrite routing information. For example, a protocol-aware node can fill `dest_context`, and `TcpConnector` can connect to that decoded target.

#### Domain resolution

If local DNS is enabled and the selected destination is an unresolved hostname, `TcpConnector` maps its `dns-behaviour.strategy` setting onto the line destination context and its internal `DomainResolver` resolves it asynchronously before socket creation. During DNS lookup the resolver pauses the source and the dispatcher holds incoming payloads. WIO queues writes while the socket connects. If resolution fails, the line is finished and no outbound connection is created.

#### Subnet randomization on constant IP addresses

If `address` is a constant IP string with a CIDR suffix, the connector randomizes the host part before connecting.

Examples:

- `"198.51.100.0/24"`
- `"2001:db8:1::/64"`

This is only used for constant IP addresses, not for domains and not for `src_context` or `dest_context` lookups.

The suffix must contain only decimal digits. Empty, malformed, and out-of-range prefixes are rejected.

- IPv4 supports `/0` through `/32`; `/0` randomizes all 32 address bits.
- IPv6 supports `/64` through `/128`; `/64` randomizes all 64 host bits while preserving the network prefix.
- More specific prefixes randomize only the remaining host bits.
- `/32` for IPv4 and `/128` for IPv6 keep the address fixed.

#### Socket creation and options

After the destination is ready, `TcpConnector` creates a TCP socket and may apply these options:

- `TCP_NODELAY` when `nodelay` is enabled
- `TCP_FASTOPEN` when `fastopen` is enabled and the platform supports it
- `SO_SNDBUF` when `large-send-buffer` is enabled or set to a byte size
- `SO_RCVBUF` when `large-recv-buffer` is enabled or set to a byte size
- `SO_MARK` when `fwmark` is set and the platform supports it
- `SO_BINDTODEVICE` when `interface` is set and the platform supports it
- the automatic `TunDevice` egress pin when loop protection is active and `interface` is omitted
- `bind(source-ip, 0)` when `source-ip` is set

For weighted `addresses`, these options are taken from the selected address object after applying top-level defaults.

#### Data flow direction

- Previous node to remote server: upstream payload -> socket write
- Remote server to previous node: socket read -> downstream payload

Once the outbound socket connects, the node calls downstream `est` toward the previous node.

#### Flow control and buffering

The connector checks for pressure when the connection succeeds
and after handing off each read from the server. If a hold starts between
reads, one more buffer can enter WaterWall or the socket can report EOF.
After a handoff sees pressure, further reads wait until the path is ready.

A direct send that leaves bytes unsent blocks upstream input and
pauses the producer. Queued writes apply the same hold at 4 KiB pending
or 1 MiB of storage charge. Once the socket drains, WaterWall reopens
input for ordered replay. The producer stays paused until replay finishes,
including any write that blocks again.

WIO owns one write queue per socket. It includes the write in progress
and accepts an exact fit at 16 MiB of pending bytes and 16 MiB of storage
charge. Partial writes reduce pending bytes. The entire allocation stays
charged until completion or cancellation. Even an empty buffer must fit
before WIO releases it. A reset, fatal write error or lost output on
overflow aborts this connection and discards the remaining writes.

#### TCP close linger

An orderly close waits for uploads already accepted at the connector.
If a dial is still pending, the connector cancels it only when it has
no output to send. Otherwise it keeps the dial and writes the accepted
bytes without starting new reads or reporting establishment to the
finished side. A failed dial or write aborts the line.

On Linux, an eligible established socket flushes the last pending bytes,
sends FIN and briefly discards late input to reduce the risk of a reset.
This also applies when reads are paused. A socket that has already observed
its own EOF skips receive linger and preserves its outstanding writes.

Set `linger-on-normal-close` to `false` for ordinary WIO close on ordinary
connections. This avoids the extra socket retention and increases the risk that
unread peer data causes a reset and truncates outgoing data. A confirmed fallback
peer write shutdown still requests linger so the receiving peer can finish
reading. A full fallback close or an unconfirmed shutdown uses ordinary close.
Platforms without linger support accept the settings and use ordinary close.

`linger-max-discard-bytes` sets a per-socket budget for input discarded during
ordinary close linger. It is an integer from `0` through `9223372036854775807`,
shared across this node's destinations. Omission uses `1048576` bytes (1 MiB).
An explicit `0` disables the byte cap.
It does not enable linger when `linger-on-normal-close` is `false`. Fallback
connections and explicit fallback peer-write-shutdown linger requests are exempt.
`TcpListener` has no corresponding byte cap.

The budget counts input from the moment the socket detaches, including the
initial output-flush phase. At or above the budget, reads stop. If WIO has no
pending output, the socket closes immediately. Otherwise only already-accepted
output continues draining under the original 60-second flush deadline; completion
closes the socket without starting another receive-linger period. Reaching the
budget never resets or extends that deadline. Below the budget, the existing
5-second receive inactivity and 30-second post-write-shutdown deadlines still
apply. EOF, error or worker stop can end cleanup sooner.

The budget is checked after each read, so the discarded amount can exceed it by
the read that reaches the threshold. Kernel-buffered and in-flight traffic is
also outside this application-level count. Stopping reads preserves the
opportunity to flush accepted output, but eventual close with unread input can
still cause a reset; an empty WIO queue does not prove peer delivery.

For a connector that exits directly to internet destinations, this settings
fragment permits 1 MiB of detached receive draining per ordinary socket:

```json
{
  "linger-on-normal-close": true,
  "linger-max-discard-bytes": 1048576
}
```

Merge these fields into the connector's existing `settings` object. A connector
may instead carry a VPN or proxy transport; choose the budget for that role, or
use `0` to keep time-only cleanup.

After backend EOF, a still-live client-facing adapter makes its own decision.
On clean fallback EOF, the connector can use the Linux diagnostic to confirm
peer write shutdown in the same network namespace and mark the line before
propagating `Finish`.

#### Connection establishment timeout

Each outbound TCP connection attempt has a `60-second` deadline, matching NGINX's default `proxy_connect_timeout`.
It starts after address resolution, when the TCP connection attempt begins, and is canceled once the socket connects.
Immediate connection errors still close the line earlier. This is separate from the listener's initial idle deadline
and the connector's idle cleanup limit; `TcpConnector` does not have a separate first-payload idle phase.

#### Idle timeout behavior

Every outbound socket starts with a 600-second inactivity limit.
Only a positive read or actual send extends it, including a partial send.
Expiry aborts the line. A separate closing deadline bounds ordered
cleanup even when output continues to make progress.

A clean target EOF starts orderly close immediately. A clean source EOF
during DNS can still require one dial for previously accepted bytes.
A reset or empty retirement cannot start a late dial.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd \| kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |
