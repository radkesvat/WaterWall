<!--
Documentation version: 158
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UdpListener.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UdpListener.mdx, and all files must keep the same documentation version.
-->

# UdpListener Node

## Overview

`UdpListener` is a UDP server node. It receives datagrams on a local address and port. A static listener groups them by the remote and local endpoints and forwards each line's payloads upstream to the next node.

In practice, this node is used at the beginning of a chain.

Each new normal line publishes exact UDP in both its source and destination
contexts before upstream `Init`.

## Typical placement

```text
client -> UdpListener -> ... -> UdpConnector -> remote UDP service
```


## Minimal practical example

### UDP DNS relay

#### Relay UDP DNS requests to a chosen resolver

```json
{
  "name": "local-udp-dns-relay",
  "nodes": [
    {
      "name": "dns-in",
      "type": "UdpListener",
      "settings": {
        "address": "127.0.0.1",
        "port": 1053
      },
      "next": "dns-out"
    },
    {
      "name": "dns-out",
      "type": "UdpConnector",
      "settings": {
        "address": "192.0.2.53",
        "port": 53
      }
    }
  ]
}
```
This complete node config forwards UDP sent to `127.0.0.1:1053` to one DNS
resolver. Replace `192.0.2.53:53` with your reachable resolver and list the file
in `core.json.configs`. Replies return to the originating local peer; WaterWall
does not parse or cache the DNS messages. This chain carries UDP only. Use the
[TcpUdpListener DNS example](../../WaterWall-Docs/docs/02-noderefs/TcpUdpListener.mdx#basic-example) if the same
frontend must support DNS over both UDP and TCP.


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"UdpListener"`.

- `next` `(string)`
  The next node that should receive UDP lines and payloads.

#### `settings`

- `address` `(string)`
  Bind address for the UDP socket.
  Common values are `"0.0.0.0"`, `"::"`, or a specific local address.

One of `port` or `port-range` is required.

- `port` `(number or array of numbers)`
  Listening port definition.
  Supported forms are:
  - a single number, for example `5353`
  - an array of explicit ports, for example `[5353, 853, 123]`

- `port-range` `(array[2])`
  A contiguous listening port range, for example `[20000, 20100]`.
  Use this only when every port between the two endpoints should be accepted.

### Optional `settings` Fields

- `interface` `(string)`
  Restricts the listener to a local network interface.
  Example: `"eth0"`

  On Linux this uses `SO_BINDTODEVICE`. On platforms without device binding, WaterWall falls back to binding the listener using the interface's IPv4 address.

  On a device-bound socket, dispatch considers listeners restricted to that same
  interface and listeners without an interface restriction. A different interface
  is ineligible, even with higher ACL priority or a cached balance choice.
  Unrestricted listeners still compete under the usual address/ACL priorities and
  registration order; interface scope does not add priority. An unrestricted socket
  has unknown ingress scope and cannot select an explicitly interface-bound
  listener. On other platforms, dispatch matches the effective interface bind
  address instead. Sticky balancing separates protocol and effective interface
  scope as well as client IP, local address and logical destination port.


- `fwmark` `(integer)`
  Linux-style socket mark.
  When the platform provides `SO_MARK`, this value is applied to the listening socket before bind.
  Default: not set

- `large-send-buffer` `(boolean or positive integer)`
  Sets `SO_SNDBUF` on UDP listener sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged, including for dynamic association sockets. A positive integer sets the requested byte size directly.
  Default: `true`

- `large-recv-buffer` `(boolean or positive integer)`
  Sets `SO_RCVBUF` on UDP listener sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged, including for dynamic association sockets. A positive integer sets the requested byte size directly.
  Default: `true`

- `balance-group` `(string)`
  Places this listener into a socket-manager balance group shared with other compatible listeners on the same port.

- `balance-interval` `(integer, milliseconds)`
  Sticky duration used by the balance group.

- `multiport-backend` `(string)`
  Backend used when `port-range` is configured.
  Supported values:
  - `"iptables"`
  - `"socket"`

  This field only matters for contiguous port ranges. Explicit `port` arrays use socket-per-port listening.

- `whitelist` `(array of strings)`
  List of allowed client IPs or CIDR ranges.
  Supports IPv4 and IPv6.

- `blacklist` `(array of strings)`
  List of blocked client IPs or CIDR ranges.
  Supports IPv4 and IPv6.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "udp-listener",
  "type": "UdpListener",
  "settings": {
    "address": "0.0.0.0",
    "port": [5353, 853, 123],
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "interface": "eth0",
    "fwmark": 10,
    "balance-group": "udp-public",
    "balance-interval": 30000,
    "multiport-backend": "socket",
    "whitelist": [
      "192.168.1.0/24",
      "2001:db8::/64"
    ],
    "blacklist": [
      "192.168.1.50/32"
    ]
  },
  "next": "next-node-name"
}
```

### Notes And Caveats

- `port` is parsed as a number or an array of explicit port numbers, and `port-range` is parsed as a two-item range array.
- `fwmark` and device binding are platform-dependent. `fwmark` is not available on Windows.
- Paused peer lines drop inbound datagrams instead of buffering them.
- Dynamic endpoints are internal capability plumbing for protocol tunnels; they are not additional public listening
  ports configured by `port` or `port-range`.
- For built-in SOCKS5 UDP service, configure `TcpUdpListener -> ... -> Socks5Server`, not a standalone `UdpListener` or
  `TcpListener` entry.

## Implementation details

### What It Does

- Binds and listens on one UDP port, several explicit UDP ports, or a UDP port range.
- Accepts inbound UDP packets through the socket manager.
- Applies optional filtering such as whitelist/blacklist checks and balance groups.
- Tracks static lines by the remote and local endpoint pair in the selected tunnel.
- Sends inbound datagrams to the next node as upstream payload.
- Sends downstream payload back to the remembered peer address.

This node is a chain head. Its upstream entry callbacks are disabled because packets arrive from external peers, not from a previous tunnel.

### Detailed Behavior

#### Per-peer line model

The first accepted datagram creates a line in the selected tunnel. It records
the peer IP and source port, local destination IP and logical listener port.
Datagrams with the same endpoint pair and reply source reuse that line until
it expires. A client sending from one socket to two unicast
addresses on a wildcard listener gets two lines. Each replies from the address
the client contacted.

For broadcast or multicast, listener selection and routing use the packet's
destination, and replies use a local unicast source. If datagrams between the
same endpoints have different preferred reply IPs, the listener keeps separate
lines so a delayed reply retains its source. An IPv4 datagram received through
a dual-stack `::` listener has an IPv4 destination in `dest_ctx`, so IPv4 Router
rules can match it.

The `iptables` port-range backend can rewrite the destination IP before the
socket receives the packet. WaterWall uses the delivered IP and attempts to
recover the original destination port as the logical listener port. If that
lookup fails, it uses the socket's bound port.

#### Accept path

When a packet arrives and passes socket-manager filtering:

- the selected tunnel looks up the line for the remote and local endpoints and reply source
- if no entry exists, a new line is created and upstream `init` is sent
- the packet is then forwarded upstream as payload

On a static line, the UDP source context carries the peer IP and logical
listener port. The peer's actual source port is in `routing_context.peer_source_port`.
The UDP destination context carries the local destination IP and logical listener port.

#### Data flow direction

- Peer to chain: received UDP datagram -> upstream payload to the next node
- Chain to peer: downstream payload -> UDP send to the remembered peer address

#### Establishment semantics

The first accepted datagram creates a line. If the line remains open
and reads are enabled, the listener forwards that datagram after Init.
Downstream `Est` reports transport readiness. The listener accepts repeated
notifications and can forward the first datagram before any `Est` arrives.

#### Pause behavior

While an earlier datagram awaits delivery or feedback, later datagrams
for that line wait in a bounded local receive queue.

The listener checks the current hold on each arrival and before
forwarding a queued datagram. An active hold drops the new arrival and any
datagrams still in this line's local receive queue. A hold that clears
between checks leaves that queue intact. Other lines on the socket keep
receiving.

#### Idle timeout behavior

Each static or dynamic peer line starts with a 30-second deadline.
A complete accepted receive or successful send extends it to 300 seconds
from activity. The first accepted datagram and a valid empty datagram
both count. A paused or over-budget discard, a posted reply or a failed
send cannot refresh the peer. Other users of the socket have their own
deadlines.

On expiry the listener removes the peer from the idle table and initiates
close. A blocked or already closing line can be aborted. A new datagram
from the same peer can create a new line. If the
worker refuses the first idle timer or the next node rejects Init, the
listener drops the first datagram and leaves no stale peer.

#### Dynamic endpoint provider

`UdpListener` also exposes a typed, in-process dynamic-endpoint provider to compatible protocol tunnels later in the
same chain. `Socks5Server` is one consumer of this capability. For a normal SOCKS5 service, use `TcpUdpListener`: its
internal `TcpListener` accepts the required TCP control connection and its internal `UdpListener` delegates this
provider. A bare `UdpListener` cannot provide a complete SOCKS5 entry by itself because it cannot accept that TCP
control connection.

This is not a JSON setting or an external `instance/api.c` message API. `Socks5Server` discovers it automatically from
its finalized preceding path; operators do not configure a provider node name.

The provider opens one dedicated UDP socket with an exclusive `port: 0` bind on the requesting event worker and returns
an opaque value handle (`owner_wid` plus generation), the kernel-assigned local address, and the actual local port. The
handle is valid only on its owner worker and may be closed repeatedly without affecting a newer endpoint.

Dynamic ingress uses the normal callback path: dynamic UDP socket -> `UdpListener` -> any wrapper such as
`TcpUdpListener` -> the configured next chain. Downstream replies return through that same endpoint to its pinned peer.
The dynamic socket honors the listener address, interface, `fwmark`, send/receive buffers, whitelist, and blacklist. It
does not use the configured static `port`, port range, balance group, or multiport backend.

Before a dynamic datagram can create or use its provider-owned line, its normalized
peer IP must equal the endpoint's expected peer IP. A configured nonzero source
port must also match exactly; source port zero pins the first valid sender and all
later ports must match that pin. Mismatching datagrams are silently dropped and
never close or message the TCP control association.

Closing a dynamic endpoint immediately disables its handle and socket.
A close requested from a control callback can finish the UDP line on a
later owner turn. If the next node finishes only the UDP line, an active
endpoint can accept a new line from its pinned peer. Quiescence stops
opens and activations. Worker shutdown drains the remaining endpoints
independently of the static peer table.

#### Whitelist, blacklist, and balance behavior

Filtering and balancing are handled through the shared socket manager:

- `whitelist` limits which peer IPs are accepted by this listener
- `blacklist` rejects matching peer IPs for this listener
- `balance-group` enables sticky distribution between multiple listeners on the same port
- `multiport-backend` controls how `port-range` listeners are implemented

When both ACL lists are configured, a peer must match the whitelist, if any, and must not match the blacklist.

For `port` arrays, each element is treated as one explicit port. For example, `[5353, 853, 123]` listens only on those
three ports, not on the whole range between `123` and `5353`.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagSupportsSplice` |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer3 \| kNodeLayer4Datagram` |
| `required_padding_left` | `0` bytes |

### UDP splice sending

UDP receives remain ordinary buffers. On an eligible Linux chain, UDP sends accept ordinary data or a real prefix plus a private-pipe body as one datagram to its explicit destination, including empty datagrams. Supported layouts use pipe-to-socket splice. Highly fragmented pipes, or failure to establish a safe fragment bound before sending, use a complete ordinary fallback before socket assembly. Oversized datagrams are rejected without splitting.

Pressure before assembly retains the existing drop policy, without a UDP retry queue. An incomplete splice or failed commit after priming retires only the affected socket; its associated normal lines close through their owners. Shared-socket peers can therefore close together. No truncated remainder is retried, and unrelated sockets remain active. Ordinary sends retain their existing error policy.

The flag does not bypass platform support, `misc.splice`, packet exclusion, or support from every node in the finalized chain, including all branches and private helpers. No end-to-end zero-copy or measured performance gain is promised.

Static listener retirement stops admission before notifying each worker.
Canceled notifications leave existing peers to expire or drain during
shutdown. Retired traffic cannot create peers or refresh deadlines.
