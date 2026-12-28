<!--
Documentation version: 154
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TcpListener.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TcpListener.mdx, and all files must keep the same documentation version.
-->

# TcpListener Node

## Overview

`TcpListener` is a TCP server node. It listens for inbound TCP connections, creates a new line for each accepted client, and passes that line upstream to the next node in the chain.

Each accepted line records TCP as its source protocol and offers only TCP in
its destination context before upstream `Init`.

In practice, this node is used at the beginning of a chain.

### What It Does

- Binds and listens on one TCP port, several explicit TCP ports, or a TCP port range.
- Accepts incoming client connections.
- Creates a WaterWall line for each accepted socket.
- Sends data received from the client to the next node.
- Sends downstream data from the next node back to the client socket.
- Applies optional accept-time filters such as whitelist/blacklist checks and balance groups.

This node is a chain head. Its upstream entry callbacks are disabled because connections are created by external clients, not by a previous tunnel.


## Typical placement

```text
client -> TcpListener -> ... -> TcpConnector -> remote service
```

This node begins a stream chain. `next` names a configured node that receives
accepted client traffic; `TcpListener` supplies the socket, while protocol nodes
and the final connector handle their own roles.

## Minimal practical example

This is a **node fragment**. Define `outbound` in the same config or replace
`next` with the name of the node that should receive accepted TCP lines.

### Local Test Listener

```json
{
  "name": "local-entry",
  "type": "TcpListener",
  "settings": {
    "address": "127.0.0.1",
    "port": 8080
  },
  "next": "outbound"
}
```

This only accepts clients on the same machine.


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TcpListener"`.

- `next` `(string)`
  The next node that should receive accepted TCP lines.

#### `settings`

- `address` `(string)`
  The bind address for the listener.
  Common values are `"0.0.0.0"`, `"::"`, or a specific local address.

One of `port` or `port-range` is required.

- `port` `(number or array of numbers)`
  The listening port definition.
  Supported forms are:
  - a single number, for example `443`
  - an array of explicit ports, for example `[443, 80, 2083]`

- `port-range` `(array[2])`
  A contiguous listening port range, for example `[40000, 40100]`.
  Use this only when every port between the two endpoints should be accepted.

  Older string-style examples such as `"40000-40100"` are not what the current code parses.

### Optional `settings` Fields

- `nodelay` `(boolean)`
  Enables `TCP_NODELAY` on accepted sockets.
  Default: `true`

- `linger-on-normal-close` `(boolean)`
  Enables bounded linger for ordinary accepted TCP sockets on Linux.
  Default: `true`

- `large-send-buffer` `(boolean or positive integer)`
  Sets `SO_SNDBUF` on accepted TCP sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `false`, or `true` when this option is omitted and the chain contains `MuxClient` or `MuxServer`.

- `large-recv-buffer` `(boolean or positive integer)`
  Sets `SO_RCVBUF` on accepted TCP sockets.
  `true` uses WaterWall's default large socket buffer size, currently `16777216` bytes. `false` leaves the kernel default unchanged. A positive integer sets the requested byte size directly.
  Default: `false`, or `true` when this option is omitted and the chain contains `MuxClient` or `MuxServer`.

  Mux chains explicitly request 16 MiB for omitted buffer options, regardless of
  core `misc.tcp-tune` or sysctl success. Without a Mux node, omitted options use
  kernel defaults. Explicit `false`, `true`, or byte sizes keep their meanings.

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

- `balance-group` `(string)`
  Places this listener into a balance group with other listeners on the same port.
  New clients are distributed between matching listeners, and repeat clients stay sticky for a period of time.

- `balance-interval` `(integer, milliseconds)`
  Sticky duration for a client entry inside a balance group.
  After this interval expires, the next connection from that client can be routed to a different listener in the same group.

- `initial-idle-timeout-ms` `(positive integer, milliseconds)`
  Idle timeout for a newly accepted TCP connection before any listener-side payload activity is seen.
  Default: `60000`

- `active-idle-timeout-ms` `(positive integer, milliseconds)`
  Idle timeout after the listener sees activity on the connection.
  Default: `600000`

  For chains such as `TcpListener -> TlsServer`, this is still listener-side activity, not proof that TLS has completed.
  A client that sends a partial TLS record can move to this timeout while `TlsServer` is still waiting for more handshake
  bytes. When using `TlsServer` fallback for probe resistance, tune this value together with the public TLS service you
  are trying to resemble.

- `multiport-backend` `(string)`
  Backend used when `port-range` is configured.
  Supported values:
  - `"iptables"`
  - `"socket"`

  This field only matters for contiguous port ranges. Explicit `port` arrays use socket-per-port listening.

- `whitelist` `(array of strings)`
  List of allowed client IPs or CIDR ranges.
  Supports IPv4 and IPv6.
  Example:

  ```json
  ["10.0.0.0/8", "2001:db8::/64"]
  ```

- `blacklist` `(array of strings)`
  List of blocked client IPs or CIDR ranges.
  Supports IPv4 and IPv6.
  Example:

  ```json
  ["10.0.0.13/32", "2001:db8:bad::/64"]
  ```

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "inbound-listener",
  "type": "TcpListener",
  "settings": {
    "address": "0.0.0.0",
    "port": [443, 80, 2083],
    "nodelay": true,
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "interface": "eth0",
    "fwmark": 10,
    "balance-group": "public-443",
    "balance-interval": 30000,
    "initial-idle-timeout-ms": 60000,
    "active-idle-timeout-ms": 600000,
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

- The parser expects `port` as a number or an array of explicit port numbers, or `port-range` as a two-item range array.
- `fwmark` and device binding are platform-dependent. `fwmark` is not available on Windows.
- This node is designed to be used as an inbound entry point in the chain.

## Implementation details

### Detailed Behavior

#### Accept path

When a TCP client connects, `TcpListener`:

- attaches the accepted socket to a worker loop
- creates a new line
- stores line state for that connection
- fills routing information for the new line
- notifies the next node with upstream `init`
- arms reads when the line and socket remain open and pressure allows

An early read waits behind Init and respects the receiving node's input gate.

The line's source context is populated from the accepted connection. The peer IP is recorded in `src_ctx`, the local port that accepted the connection is stored in `src_ctx.port` and `local_listener_port`, and the client's real TCP source port is stored separately in `peer_source_port`.

#### Data flow direction

- Client to chain: socket read -> upstream payload to the next node
- Chain to client: downstream payload -> socket write

That means the next node should expect to receive traffic from accepted clients and should send responses back downstream.

#### Flow control and buffering

The listener checks for pressure after submitting `Init`
and after handing off each read from the client. If a hold starts between
reads, one more buffer can enter WaterWall or the socket can report EOF.
After a handoff sees pressure, further reads wait until the path is ready.

A direct send that leaves bytes unsent blocks downstream input and
pauses the producer. Queued writes apply the same hold at 4 KiB pending
or 1 MiB of storage charge. Once the socket drains, WaterWall reopens
input for ordered replay. The producer stays paused until replay finishes,
including any write that blocks again.

WIO owns one write queue per socket. It includes the write in progress
and accepts an exact fit at 16 MiB of pending bytes and 16 MiB of storage
charge. Partial writes reduce pending bytes. The entire allocation stays
charged until completion or cancellation. Even an empty buffer must fit
before WIO releases it. A reset, fatal write error or lost output on
overflow aborts the connection. WaterWall discards the remaining writes.

#### TCP close linger

Clean client EOF ends new traffic on this edge. The listener preserves
response bytes it already accepted, including writes still queued in
WaterWall. A later response cannot restart the socket. On orderly
`Finish` the listener can transfer its last pending socket write to an
independent flush. A socket that already saw EOF skips receive linger.
On Linux, an eligible socket flushes accepted writes, sends FIN and briefly
discards late client input, including when reads were paused before `Finish`.
This reduces the risk that unread input causes a reset and truncates the
response. The client can see EOF while the detached socket is still open.

Set `linger-on-normal-close` to `false` in this node's `settings` to use
ordinary WIO close for ordinary connections. This avoids the extra socket
retention at the cost of a greater risk of reset and truncation. A confirmed
fallback peer write shutdown still uses linger so the client can finish reading
the response. A full fallback close or an unconfirmed shutdown uses ordinary
close. Platforms without linger support accept the setting and use ordinary close.

```json
{
  "address": "127.0.0.1",
  "port": 8080,
  "linger-on-normal-close": false
}
```

#### Idle timeout behavior

Each admitted connection is tracked in an idle table on its owner worker.
If shutdown refuses the table timer, the accepted socket is closed before
the next node is initialized.

- a newly accepted connection starts with the configured initial timeout, `60 seconds` by default
- positive reads and writes, including partial sends, extend the deadline using the active timeout, `600 seconds` by default
- queued or stalled writes cannot extend the idle deadline
- expiry aborts the line and closes the socket

The initial and active timeout values are configurable with `initial-idle-timeout-ms` and `active-idle-timeout-ms`.
The initial duration follows NGINX's default initial wait. The active duration is a ten-minute cleanup limit,
aligned with `TcpConnector`, so fallback connections can follow the target's shorter close timing. A target close
propagates through the chain without waiting for the idle deadline, subject to flushing queued output.
Ten minutes is not a maximum imposed by NGINX. A shorter explicit listener timeout can still close a fallback
connection before its target; targets allowing longer inactivity require both adapter idle limits to accommodate it.
These are generic TCP idle timers: activity extends the deadline without tracking HTTP request stages. `TlsServer`
independently enforces its handshake deadline, `60s` by default, and disarms it when entering fallback. HTTP header/body
deadlines, response write timeouts, and NGINX lingering-close behavior are not implemented by these two settings.

#### Balance groups

If multiple listeners share the same `balance-group` and port, the socket manager selects one of them for a new client and remembers that choice using a hash of the client IP. During `balance-interval`, later connections from the same client IP stay pinned to the same listener.

#### Whitelist and blacklist matching

If `whitelist` is present, only matching client IPs are accepted by this listener. If multiple listeners are registered on the same port, another listener may still receive the same connection if its filter matches and this listener's filter does not.

If `blacklist` is present, matching client IPs are rejected by this listener. When both lists are configured, a client must match the whitelist, if any, and must not match the blacklist.

#### Multiport backend notes

For `port-range`, the runtime can either:

- create one listening socket per port with the `socket` backend
- use a single main socket plus redirection rules with the `iptables` backend

If you want `iptables` specifically, set it explicitly.

For `port` arrays, each element is treated as one explicit port. For example, `[443, 80, 2083]` listens only on those
three ports, not on the whole range between `80` and `2083`.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead \| kNodeFlagSupportsSplice` |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |
