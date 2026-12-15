<!--
Documentation version: 162
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/Socks5Server.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/Socks5Server.mdx, and all files must keep the same documentation version.
-->

# Socks5Server Node

## Overview

`Socks5Server` is a server-side SOCKS5 middle tunnel for Waterwall.

It accepts SOCKS5 control traffic from its previous node, negotiates either
username/password authentication through an existing `AuthenticationClient` or
explicit no-auth mode, then either:

- opens a normal Waterwall upstream connection for `CONNECT`, or
- creates a UDP relay association tied to the accepted TCP control connection for `UDP ASSOCIATE`

Control traffic uses a stream even when only UDP ASSOCIATE is enabled.
The dynamic endpoint carries relay traffic as datagrams. On the service side,
CONNECT opens a stream and UDP ASSOCIATE opens datagram lines.

On a normal line, the exact source protocol identifies TCP control or UDP relay.
The destination must offer that same protocol. During `Init` the server narrows
a flexible destination to the source protocol, or closes the line if the offer is
incompatible. A UDP relay also needs an active dynamic endpoint association.

## Typical placement

**SOCKS5 server with TCP `CONNECT` and `UDP ASSOCIATE`**

- `TcpUdpListener -> [optional middle tunnels] -> Socks5Server -> TcpUdpConnector`

See the [complete TCP/UDP configuration](#complete-socks5-tcpudp-topology-example)
for the listener, advertised relay address, and destination connector settings.

There is one previous callback path, not separate TCP and UDP chains into one
`Socks5Server`. `TcpUdpListener` supplies both TCP control ingress and the
private dynamic UDP provider on that one path. `udp: true` fails startup if the
finalized preceding path has no `UdpListener`/`TcpUdpListener` provider.
A preceding `Router` can select this server through a rule or its default route.
Both TCP control connections and UDP relay datagrams must reach the same
`Socks5Server` instance. UDP ASSOCIATE uses TCP to negotiate the relay even
with `connect: false`.

> **Required topology for SOCKS5 UDP:** Use `TcpUdpListener` for the normal built-in deployment. `TcpListener` alone can
> carry the SOCKS5 TCP control connection and `CONNECT`, but it cannot provide the dynamic UDP endpoint required by
> `UDP ASSOCIATE`. A bare `UdpListener` exposes the provider capability, but by itself cannot accept the required TCP
> control connection. It is useful only inside a custom fan-in topology that supplies TCP on the same callback path.
> `Socks5Server` discovers the provider automatically from its finalized preceding path; there is no provider-name or
> provider-API JSON setting.

**TCP only**

- `TcpListener -> Socks5Server -> TcpConnector`

Important:

- Do not manually place a `UserController` directly after an authenticated `Socks5Server`; it is inserted internally.
- `CONNECT` uses the TCP control line and forwards upstream through the normal next tunnel.
- `UDP ASSOCIATE` does not create a downstream TCP stream.
- UDP payload is only accepted when the sender matches a live, accepted TCP control association.


## Minimal practical example

This is a **node fragment** for a local TCP-only service. Precede it with a
`TcpListener` bound to loopback, and configure `outbound` to follow the requested
destination. Use authentication before accepting remote clients.

### No-auth example

```json
{
  "name": "socks-server",
  "type": "Socks5Server",
  "settings": {
    "no-auth": true,
    "connect": true,
    "udp": false
  },
  "next": "outbound"
}
```

Exactly one authentication mode must be selected: either `auth-client-node-name` or `no-auth: true`.


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"Socks5Server"`.

#### `settings`

- `auth-client-node-name` `(string)`
  Name of an existing `AuthenticationClient` node in the same config file. Required unless `no-auth` is explicitly `true`.

- `no-auth` `(boolean)`
  Enables SOCKS5 no-authentication mode when `auth-client-node-name` is not set.
  Default: `false`

However:

- exactly one authentication mode must be selected: either `auth-client-node-name` or `no-auth: true`
- at least one of `connect` or `udp` must be enabled
- when `udp` is enabled, `ipv4` is required
- when `udp` is enabled, the finalized preceding path must expose a dynamic UDP provider; normally this means starting
  the service with `TcpUdpListener`

### Optional `settings` Fields

- `connect` `(boolean)`
  Enables SOCKS5 `CONNECT`.
  Default: `true`

- `udp` `(boolean)`
  Enables SOCKS5 `UDP ASSOCIATE`.
  Default: `false`

- `ipv4` or `udp-ipv4` `(string)`
  Required when `udp` is enabled.

  This is the reachable IPv4 address placed in the SOCKS5 UDP associate reply as `BND.ADDR`; it is not the listener bind
  address.
  The reply port is dynamically allocated: `Socks5Server` requests a dynamic, dedicated bound UDP endpoint from the preceding `UdpListener` (or `TcpUdpListener`), and returns the assigned ephemeral port to the client.

- `verbose` `(boolean)`
  Enables additional diagnostics, such as a warning for a zero CONNECT port.
  The default is `false`. Each instance logs its first method or authentication
  rejection immediately even with `verbose` disabled, then at most one such
  warning per second across workers.

- `sweep-interval-ms` `(integer)`
  Integer from `1` to `2147483647`, default `1000`. In authenticated mode, the
  internal `UserController` uses this interval in milliseconds.

Defaults apply only to omitted fields. Use JSON booleans for `connect`, `udp`,
`verbose` and `no-auth`. A string such as `"false"` fails node creation. If
provided, the IPv4 address and sweep interval must be valid even when their
features are disabled. The address and authentication client name must be
nonempty strings without embedded NULs.

## Usage and troubleshooting

### Chaining to a protocol server

TCP `CONNECT` can feed a protocol server directly in the same WaterWall chain.

```text
TcpListener -> Socks5Server -> TrojanServer -> TcpConnector
```

Set `next` to the protocol server instance. With `TrojanServer`, `VlessServer`, or `VmessServer`, the client sends that
server's protocol header through the SOCKS stream. The protocol server can use its header to select the final outbound
destination.

### Complete SOCKS5 TCP/UDP Topology Example

```json
{
  "name": "socks5-service",
  "nodes": [
    {
      "name": "socks-entry",
      "type": "TcpUdpListener",
      "settings": {
        "address": "127.0.0.1",
        "port": 1080,
        "nodelay": true
      },
      "next": "socks-server"
    },
    {
      "name": "socks-server",
      "type": "Socks5Server",
      "settings": {
        "no-auth": true,
        "connect": true,
        "udp": true,
        "ipv4": "127.0.0.1"
      },
      "next": "outbound"
    },
    {
      "name": "outbound",
      "type": "TcpUdpConnector",
      "settings": {
        "address": "dest_context->address",
        "port": "dest_context->port",
        "nodelay": true,
        "fastopen": false
      }
    }
  ]
}
```

This no-auth example is intentionally bound to loopback. For remote clients,
configure `auth-client-node-name` with an `AuthenticationClient`, then replace
both listener and advertised addresses with addresses appropriate for the
deployment.

The addresses and ports in this topology have different jobs:

| Setting or value | Meaning |
| --- | --- |
| `TcpUdpListener.settings.address` | Local address on which the TCP listener and dynamically created UDP sockets bind. |
| `TcpUdpListener.settings.port` | Public SOCKS5 TCP control port. The internal static UDP child also listens here, but `Socks5Server` does not accept that fixed port as a SOCKS UDP association. |
| `Socks5Server.settings.ipv4` | IPv4 address advertised to the SOCKS5 client in `BND.ADDR`; it must be reachable by that client. It is not the socket bind setting. |
| Reply `BND.PORT` | Per-association UDP relay port chosen dynamically by the operating system and returned by `UDP ASSOCIATE`. |

For authenticated mode, replace `no-auth` with `auth-client-node-name`. That name must refer to a configured
`AuthenticationClient` in the same file. `Socks5Server` uses that existing node and inserts its own internal
`UserController` before `outbound`.

### Notes And Caveats

- `BIND` is currently rejected with `command not supported`.
- SOCKS5 UDP fragmentation is not reassembled; packets with `FRAG != 0` are ignored.
- `TcpListener -> Socks5Server` is a TCP-only topology. Use `TcpUdpListener` when `udp: true`; do not send SOCKS UDP
  datagrams to the configured static listener port.
- SOCKS5 usernames and passwords are converted into one AuthenticationClient password lookup key with a literal `:`
  separator. Embedded NUL bytes are rejected because AuthenticationClient password lookup uses C strings.
- Dynamic UDP relay ports require a reachable firewall/NAT path; permitting only the TCP control port is insufficient.
- With UDP enabled, the server reserves room for the largest SOCKS5 UDP header.

## Advanced behavior

### What It Does

- Implements SOCKS5 method negotiation.
- Supports username/password authentication through `AuthenticationClient`.
- Supports `CONNECT`.
- Supports `UDP ASSOCIATE` with dynamic endpoint allocation via `UdpListener` / `TcpUdpListener`.
- Rejects `BIND`.
- Holds TCP payload until the SOCKS5 `CONNECT` request is accepted.
- Accepts UDP datagrams only for a live, accepted TCP control association.
- Forwards UDP payloads through the configured next node using the requested destination context.
- Wraps returned UDP payload back into SOCKS5 UDP datagrams.

### Detailed Behavior

#### Control-line behavior

When a TCP line reaches `Socks5Server`:

- line state is initialized as a TCP control line
- the tunnel waits for the SOCKS5 greeting
- when `auth-client-node-name` is configured, it requires SOCKS5 username/password authentication
- in username/password mode, it builds one authentication lookup key as `username:password`
- in username/password mode, it checks that combined string through the configured `AuthenticationClient` as the user's password
- when `no-auth` is explicitly `true`, it selects SOCKS5 no-authentication if the client offered it
- after successful authentication or accepted no-auth negotiation, it waits for the SOCKS5 request

The old local `username`, `password`, `users`, and `accounts` settings are no longer accepted.

In username/password mode, AuthenticationServer users for this tunnel should store the SOCKS credential pair in the user
object's `password` field using that exact `username:password` form. The user object's `name` is not used for
Socks5Server authentication and may be kept as operator metadata.

The resulting user identity is attached to the line together with credential
metadata used by compatible downstream `Router` rules. The internal
`UserController` applies the configured user policy before the line reaches the
configured next tunnel. In no-auth mode no authenticated user identity is
available for user-specific policy, so deployment-level access controls remain
important.

For `CONNECT`:

- the requested destination is copied into `lineGetDestinationAddressContext(line)`
- the transport protocol is set to TCP
- upstream `Init` is sent to the next tunnel
- once next `Init` returns on a live control line, the SOCKS5 success reply is sent once before any backend response bytes
- a next-side `Finish` before the reply takes the SOCKS5 failure path. After success, next-side `Finish` closes the stream
- after success, ready payload drains in FIFO order, including bytes received during `Init`
- downstream `Est` is forwarded immediately, including repeats

CONNECT success reports stream admission by WaterWall. The next tunnel may still be dialing a socket or waiting for
protocol bytes that determine the final destination.

For `UDP ASSOCIATE`:

- no upstream transport line is created from the control line
- the provider is discovered automatically from the finalized preceding callback path
- in authenticated mode, the server rechecks the account before requesting a relay port, so expiry or an exhausted traffic quota prevents allocation even if the earlier login succeeded
- a dynamic bound UDP endpoint is opened via the upstream `UdpListener` (or `TcpUdpListener`)
- a UDP association is registered in the worker-local registry
- the reply address uses `settings.ipv4`
- the reply port uses the assigned dynamic ephemeral port

At UDP `Init` and again before the first UDP payload, the endpoint metadata must
name the line's actual owner WID and active association handle. A valid-current-
worker metadata/WID mismatch is an ordinary fail-closed UDP-only rejection: it
drops the datagram, sends no reply, and leaves the TCP control line unchanged. A
callback invoked from a different current worker is instead a
fatal core invariant; it is rejected before line state or worker-local resources
are accessed.

If the dedicated bind, endpoint activation, or reply allocation fails, only that association fails with a SOCKS5
general-failure reply; existing associations remain intact. The returned endpoint must be reachable through any firewall
or NAT policy. Static/fixed-port UDP listener traffic is not accepted as a SOCKS association.

#### UDP association security model

This tunnel does not allow the UDP port to behave like an open proxy.

Current checks:

- the datagram arrives on the dynamic bound UDP socket assigned to that client association
- the datagram source matches the pinned or expected peer address
- the association was created by an accepted TCP control line on the current worker
- the association registry entry must still be present

A concrete UDP-associate peer IP that differs from the TCP control peer is rejected. A wildcard peer IP uses the control
peer IP; a zero UDP source port is pinned by the first matching datagram. Standard SOCKS5 does not cryptographically
authenticate individual UDP datagrams. Consequently, a peer sharing the expected public IP that learns a dedicated relay
port can race the first packet when the requested source port is zero; stronger per-datagram authentication needs a
separately designed encapsulation or token protocol.

When the TCP control line closes:

- the dynamic UDP endpoint is closed in `UdpListener`
- the UDP association is removed immediately from the worker-local map
- later UDP packets from that sender are rejected

Association state is worker-local and uses an opaque dynamic-endpoint identity.
It stores copied metadata rather than a usable pointer to the TCP control line,
and a closing control line removes only its current matching association.

#### UDP payload behavior

When a UDP datagram from an accepted association arrives:

- the tunnel validates the SOCKS5 UDP header
- fragmented SOCKS5 UDP packets (`FRAG != 0`) are ignored conservatively
- the requested destination is parsed from the UDP header
- the UDP payload body is forwarded upstream using that destination context
- the remote line keeps the client's UDP source port separately from the local relay port

When a reply comes back from the next tunnel:

- the reply payload is wrapped into a SOCKS5 UDP response header
- the source address in that header identifies the remote endpoint associated with that reply
- the wrapped datagram is sent back toward the previous node

With `UdpConnector` on the same remote line and `"balance-mode": "packet"`,
different servers can answer datagrams from one flow. Each reply carries the
responding server's IP and port, even when replies arrive out of order or a
queue delays the datagram. This requires the return path to preserve the
datagram's sender metadata.

#### Outbound UDP processing

The client-facing association remains separate from outbound processing and
uses the normal layer-4 callback contract. Association-owned outbound state is
released when the control line closes.

#### Finish behavior

The implementation follows normal Waterwall finish ordering:

- control-line teardown marks the line closing before final SOCKS5 bytes, closes the dynamic endpoint, and destroys local state
  before propagating real `Finish` callbacks
- UDP associations are unregistered before the control line is allowed to die
- association-owned outbound state is released before close
- re-entrant callbacks are protected so the tunnel does not read line state after shutdown paths

## Implementation details

This tunnel is written to fit normal Waterwall chain rules:

- TCP-only service normally starts at `TcpListener`; service with UDP support normally starts at `TcpUdpListener`
- the next node receives the requested destination and can select or open the outbound path
- line state is created during `Init`
- finishes destroy local state before propagating the real Waterwall close
- in authenticated mode, `Socks5Server` creates and inserts its own internal `UserController` between itself and the
  configured next node


### Cached Account Admission

With AuthenticationClient, admission uses its last valid RAM table and clock basis during ordinary network outages
and re-authentication. Cached enabled status, expiry, traffic quota and local connection/IP reservations still apply.
No initial cache, stopping, terminal accounting-continuity failure or explicit client credential rejection blocks new
admission. Only validated authorization clears that rejection; existing authorized traffic keeps cached enforcement and
accounting. Offline administrative changes apply after refresh. Local allowances can overshoot aggregate limits across
multiple disconnected clients; they are not global reservations.

### Splice Support

Socks5Server supports splice-backed TCP CONNECT payloads. Complete client
deliveries are materialized with `sbufEnsureOrdinary()` until the TCP setup phase
is established, before parser or nested-input admission. Later TCP payloads and
necessary opaque ordering queues can retain their original buffers. Success
replies still precede backend response bodies, and existing limits remain intact.

UDP client and remote lines request ordinary reads in both directions. A UDP-only
service also requests ordinary reads on its TCP control line during Init. In a
mixed CONNECT/UDP service, that control-line preference is set when an allowed
UDP ASSOCIATE command is parsed. Preferences last for the exact line's lifetime
and do not propagate between associated lines. UDP datagrams are still fully
materialized before header decoding or framing because already-delivered or
transformed input can remain splice-backed.

The internal UserController remains splice-capable; AuthenticationClient is a
lookup dependency rather than a payload hop. Actual splice activation requires
an eligible finalized chain and `misc.splice`.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` for TCP only, otherwise `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4Stream` for TCP only, `kNodeLayer4Datagram` for UDP only, `kNodeLayer4` for both |
| `required_padding_left` | `262` bytes with UDP enabled, `0` for TCP only |

A TCP-only server also skips the per-worker UDP association maps.

Transport Est and the SOCKS reply are separate obligations. Init/Est reentry cannot overtake older request bytes.
TCP Pause/Resume and transport Est propagate repeatedly without suppressing duplicates. Ready success replies
and ordered application backlogs do not wait for Resume. A Pause received before next Init is replayed once
that side is initialized; a Resume before replay cancels it. UDP association boundaries retain their existing signal mapping.
The request and reply queues each allow 1 MiB of payload and 8 MiB of queue charge. Ready direct payloads
remain synchronous. Reply admission is published before callbacks so nested data cannot precede the reply.

After a CONNECT success reply has been handed off and next Init, startup Pause replay, and all request/reply
ordering work have finished, the server destroys its local state and permanently bypasses itself on that TCP
line. Published line credentials remain available. Later callbacks, including Finish, go directly to adjacent
active nodes. UDP control, client, and remote lines remain active for association handling.

Control input advances in one synchronous parser scope. Nested deliveries follow
older input; method/authentication state and identity are published before reply
callbacks. Each negotiation message contains at most 513 metadata bytes. A
complete CONNECT header followed by application bytes is accepted like separate
deliveries; only genuinely retained application data consumes the shared ordering
budget. Empty TCP input is ignored. After UDP ASSOCIATE, TCP control tails are
discarded rather than interpreted as datagrams or new CONNECT requests.

An address with a zero-length domain is invalid as soon as its length byte is
received. TCP requests receive the unsupported-address reply and close. Such UDP
datagrams are discarded without closing the association or creating a backend.
The same datagram-only drop applies to a truncated address or a destination
domain containing a NUL byte anywhere in its declared length. No remote lookup
or DNS resolution starts. The next valid datagram can use the same association.

UDP backends are matched by the complete original address kind, exact address or
domain bytes, and port within their client association. Hash collisions and later
DNS/routing changes do not merge distinct destinations or change removal identity.
Domain spelling and case are preserved.
