<!--
Documentation version: 158
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TrojanServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TrojanServer.mdx, and all files must keep the same documentation version.
-->

# TrojanServer Node

## Overview

`TrojanServer` is a server-side Trojan protocol middle tunnel for Waterwall.

It accepts a Trojan byte stream from the previous node, checks the request header under the configured admission mode,
parses the requested TCP or UDP destination, and forwards accepted traffic to the configured `next` node.

Choose one admission mode.

- With local raw passwords configured, `TrojanServer` checks the local allowlist.
- With `auth-client-node-name`, `TrojanServer` authenticates through `AuthenticationClient`, records the resulting
  `user_handle_t` on the line, and internally inserts a `UserController` before the configured outbound `next` node.
- With `"no-auth": true`, `TrojanServer` accepts every well-formed Trojan password hash.

This node replaces the old two-node Trojan server setup for database-backed deployments. Users no longer need to place
separate `TrojanAuthServer` and `TrojanSocksServer` nodes in the chain.

The wire side requires a byte stream. Enabled CONNECT commands originate
stream lines and enabled UDP commands originate datagram lines on the service
side. A dual-command service needs a compatible dual backend or a protocol
route. The fallback branch carries a byte stream.

## Typical placement

For a Trojan server that exits to TCP and UDP destinations, use this chain.

```text
TcpListener -> TlsServer -> TrojanServer -> TcpUdpConnector
```

Set `"connect": true` and `"udp": true` on `TrojanServer`. Both commands arrive
over TCP. `TrojanServer` decodes the request and publishes each destination's
transport so `TcpUdpConnector` can open the corresponding socket.

For TCP-only outbound, set `"connect": true` and `"udp": false` on `TrojanServer`.

```text
TcpListener -> TlsServer -> TrojanServer -> TcpConnector
```

For a matching client and complete TLS configuration, see the
[Trojan TCP and UDP example](https://radkesvat.github.io/WaterWall-Docs/docs/examples/proxies/protocol-proxies).

Important:

- `TrojanServer` does not create or manage TLS.
- Operators must place `TlsServer` before `TrojanServer` for a normal Trojan deployment.
- Without TLS, Trojan password hashes and request metadata are exposed on the wire.
- Do not manually place a `UserController` directly after `TrojanServer` in database mode; that mode creates one
  internally.
- In user-database mode, `auth-client-node-name` must point to an existing `AuthenticationClient` node in the same
  configuration.


The protocol node supplies no transport encryption. Configure the TLS nodes
shown above and the matching peer credentials before exposing the service.

## Minimal practical example

This is a **node-array fragment**, not a complete config file. Add the entry listener
and the neighboring nodes shown above, and replace the sample credentials and
server addresses. Certificate/key paths must name your server files.

### Minimal Local-Password Example

```json
[
  {
    "name": "tls-in",
    "type": "TlsServer",
    "settings": {
      "cert-file": "/etc/waterwall/fullchain.pem",
      "key-file": "/etc/waterwall/privkey.pem"
    },
    "next": "trojan-server"
  },
  {
    "name": "trojan-server",
    "type": "TrojanServer",
    "settings": {
      "password": "secret-password",
      "connect": true,
      "udp": true,
      "verbose": false
    },
    "next": "outbound"
  },
  {
    "name": "outbound",
    "type": "TcpUdpConnector",
    "settings": {
      "address": "dest_context->address",
      "port": "dest_context->port"
    }
  }
]
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TrojanServer"`.

- `next` `(string)`
  Required. Accepted Trojan traffic is forwarded to this node.

#### `settings`

Choose exactly one admission mode.

For local allowlist mode, omit `auth-client-node-name` and configure at least one raw password using one or more of:

- `password` `(string)`
  A single raw Trojan password.

- `pass` `(string)`
  Alias for `password`. Use either `password` or `pass`, not both.

- `passwords` `(array of strings)`
  Multiple raw Trojan passwords.

- `users` `(array)`
  Each entry may be a raw password string or an object containing `password` or `pass`, but not both. Object entries may
  also include an optional `username` string, which is recorded on the line if that password authenticates.

- `clients` `(array)`
  Alias for `users`. Use either `users` or `clients`, not both.

Duplicate local passwords are a fatal configuration error, regardless of whether the duplicate entries use different
`username` values.

For user-database mode, configure:

- `auth-client-node-name` `(string)`
  Name of an existing `AuthenticationClient` node in the same config file. It must point to `AuthenticationClient`, not
  to `TrojanServer` itself.

In this mode, local password settings (`password`, `pass`, `passwords`, `users`, `clients`) are rejected so the user
database remains the only authority.

At least one of `connect` or `udp` must be enabled.

### Optional `settings` Fields

Supply `no-auth`, `connect`, `udp` and `verbose` as JSON booleans. Both fallback
timing settings accept integer milliseconds from 0 through 4,294,967,295.
Omission selects the default. A wrong type or an out-of-range value causes a
configuration error.

- `no-auth` `(boolean)`
  Defaults to `false`. Set `"no-auth": true` to admit any Trojan SHA-224 digest
  consisting of 56 ASCII hexadecimal characters. Omit `auth-client-node-name`,
  `password`, `pass`, `passwords`, `users` and `clients`. The client still sends
  its hash. This mode admits connections anonymously, preserves earlier nodes'
  identities and skips per-account connection, IP and usage enforcement and
  accounting. Protocol validation, buffer limits and limits configured on
  other nodes still apply.

- `fallback-node-name` `(string)`
  Name of an existing node used as fallback for unauthenticated invalid probes or failed authentication.

  Aliases:

  - `fallback-node`
  - `fallback`

- `fallback-intentional-delay-ms` `(integer, milliseconds)`
  Delay applied to upstream payloads sent to the fallback branch.
  Default: `7`

  The fallback branch still receives `Init` immediately. Only payload is delayed. This small delay exists to reduce
  timing-based active-probe fingerprints where a detector compares how quickly an invalid probe is handed to fallback.
  Set to `0` to disable the intentional delay. Accepted input then forwards synchronously, including completion after
  Pause. Temporary Init/reentry storage preserves order; it does not create an independent delayed drain.

  This value must be calibrated against the public behavior the fallback should resemble. The important question is
  whether the fallback branch would answer faster or slower than that behavior, not whether it is co-located or remote.
  A co-located fallback can still be too fast when the protected path normally includes an upstream round trip, such as
  proxy-like traffic fetching remote content, so a positive delay may be appropriate. A remote fallback may already carry
  enough latency, and a local-service imitation may be closer with `0`. Measure the target behavior; delay and jitter are
  mitigations, not proof of timing indistinguishability.

- `fallback-intentional-delay-jitter-ms` `(integer, milliseconds)`
  Random jitter applied to delayed fallback payload scheduling.
  Default: `1`

  When `fallback-intentional-delay-ms` is non-zero, each delayed FIFO drain is scheduled in the range
  `max(0, delay - jitter)` through `min(4294967295, delay + jitter)` milliseconds.
  A delay of `0` disables jitter.

- `connect` `(boolean)`
  Enables Trojan TCP `CONNECT`.
  Default: `true`

- `udp` `(boolean)`
  Enables Trojan UDP `ASSOCIATE` over the Trojan TCP stream.
  Default: `true`

- `verbose` `(boolean)`
  Enables focused authentication diagnostics.
  Default: `false`

- `sweep-interval-ms` `(integer)`
  Optional setting forwarded to the internally created `UserController`.
  Default: `1000`

### Authentication

Trojan clients send a 56-character hex string:

```text
hex(SHA224(password))
```

`TrojanServer` validates that hash and checks it against the configured credentials in authenticated modes.

In local allowlist mode, `TrojanServer` precomputes SHA-224 for each configured raw password and compares the decoded
wire hash against that allowlist. After the full Trojan request is parsed, it stores the matched raw password on the
`line_t` with no user marker, so `Router` can match `password` rules even though no `AuthenticationClient` user exists.
If the matching local object has `username`, that username is also stored on the line for `Router` username rules.

In user-database mode, `TrojanServer` asks the configured `AuthenticationClient` for the matching user through its
SHA-224 lookup API. For user database configuration:

- store the user's plaintext Trojan password in the user object's `password` field
- `AuthenticationClient` computes and stores the hash locally
- `TrojanServer` does not use the user object's `name` as the Trojan username

After successful database-backed authentication:

- the resulting `user_handle_t` is cached in this tunnel's line state
- the handle is added to the `line_t` with `lineAddUser()` after the full Trojan request is parsed
- the internal `UserController` enforces live user limits before the line reaches the configured outbound `next`

The complete 56-byte password hash must be present in the first upstream payload callback. If the first payload does not
contain the full hash, `TrojanServer` sends the unauthenticated bytes to fallback when fallback is configured; otherwise
it rejects the line. This path logs a warning even when `verbose` is disabled. Bytes after the password hash, including
the CRLF, command, address, and any early payload, may still arrive buffered across later payload callbacks. After the
hash is accepted, the result is reused while those remaining request bytes arrive.

## Usage and troubleshooting

### Configuration Example

Minimal local-password `TrojanServer` node:

```json
{
  "name": "trojan-server",
  "type": "TrojanServer",
  "settings": {
    "password": "secret-password",
    "connect": true,
    "udp": true,
    "verbose": false
  },
  "next": "outbound"
}
```

Multiple local allowlist users:

```json
{
  "name": "trojan-server",
  "type": "TrojanServer",
  "settings": {
    "users": [
      "secret-password",
      {
        "username": "alice",
        "password": "another-secret"
      }
    ],
    "connect": true,
    "udp": true
  },
  "next": "outbound"
}
```

Database-backed `TrojanServer` node:

```json
{
  "name": "trojan-server",
  "type": "TrojanServer",
  "settings": {
    "auth-client-node-name": "auth-client",
    "connect": true,
    "udp": true,
    "verbose": false
  },
  "next": "outbound"
}
```

Example with fallback:

```json
{
  "name": "trojan-server",
  "type": "TrojanServer",
  "settings": {
    "auth-client-node-name": "auth-client",
    "fallback-node-name": "fallback-service",
    "fallback-intentional-delay-ms": 7,
    "fallback-intentional-delay-jitter-ms": 1,
    "connect": true,
    "udp": true,
    "sweep-interval-ms": 1000,
    "verbose": false
  },
  "next": "outbound"
}
```

Example chain sketch:

```json
{
  "name": "listener",
  "type": "TcpListener",
  "settings": {
    "address": "0.0.0.0",
    "port": 443
  },
  "next": "tls-server"
}
```

```json
{
  "name": "tls-server",
  "type": "TlsServer",
  "settings": {
    "cert-file": "server.crt",
    "key-file": "server.key"
  },
  "next": "trojan-server"
}
```

```json
{
  "name": "trojan-server",
  "type": "TrojanServer",
  "settings": {
    "auth-client-node-name": "auth-client",
    "fallback-node-name": "fallback-service",
    "fallback-intentional-delay-ms": 7,
    "fallback-intentional-delay-jitter-ms": 1,
    "connect": true,
    "udp": true
  },
  "next": "outbound"
}
```

```json
{
  "name": "outbound",
  "type": "TcpUdpConnector",
  "settings": {
    "address": "dest_context->address",
    "port": "dest_context->port"
  }
}
```

The exact listener, TLS, connector, and fallback node settings depend on those node types. The important part is that
`TrojanServer` sits after TLS termination and before the outbound connector.

### Notes And Caveats

- A production Trojan deployment should place `TlsServer` before `TrojanServer`.
- `TrojanServer` does not support HTTP/3, QUIC-based Trojan variants, or non-standard Trojan extensions.
- `CONNECT` and `UDP ASSOCIATE` can be independently disabled, but at least one must remain enabled.
- Invalid probes may go to fallback before credential admission. Later protocol errors close the line.
- `AuthenticationClient` must permit cached admission for password lookup. If unavailable and fallback is configured, the original
  unauthenticated bytes are sent to fallback. Those bytes may include the presented Trojan password hash, so choose the
  fallback service accordingly.
- `required_padding_left` is set for UDP wrapping; do not reduce it unless the Trojan UDP header calculation changes.

## Advanced behavior

### What It Does

- Parses the Trojan request header.
- Authenticates Trojan passwords by local raw-password allowlist or by `AuthenticationClient`, or accepts any well-formed hash in no-auth mode.
- Creates an internal `UserController` for authenticated user enforcement in database mode.
- Supports Trojan TCP `CONNECT`.
- Supports Trojan UDP `ASSOCIATE` over the Trojan TCP stream.
- Creates internal backend UDP lines per requested UDP destination.
- Wraps UDP replies back into Trojan UDP packet framing.
- Optionally forwards unauthenticated invalid probes to a fallback branch.

### Fallback Behavior

Raw fallback replays on the borrowed input line. It preserves the source
identity and the established destination choice. A handoff with an unset,
unpinned destination transport uses TCP before the fallback branch's `Init`.

Fallback is intended for active-probing resistance.

When fallback is configured, unauthenticated traffic that does not look like a valid Trojan request is forwarded to the
fallback branch with the original buffered bytes preserved. `TrojanServer` does not send a Trojan-specific error before
doing this.

The fallback branch receives `Init` immediately. During normal live operation, nonzero delay uses the configured delay
and jitter. At delay zero, accepted payload forwards synchronously, including completion under Pause. Branch Init and reentry preserve
FIFO before newer input. The delayed FIFO is bounded to 2 MiB of logical bytes and 8 MiB of queue charge
per line. Before refusing ordinary input on charge pressure, it coalesces the batch into
best-fit storage when that fits the limits, preserving byte order and the scheduled delay. Downstream responses from
fallback are not intentionally delayed.

Pause/Resume are forwarded transparently on the selected fallback path, including repeats. A due delayed batch does not
wait for Resume. An upstream `Finish` flushes accepted queued bytes synchronously in FIFO order before fallback `Finish`,
including when the branch has requested Pause; a branch still inside Init discards the batch instead. Delay and jitter are
only mitigations; they do not prove timing indistinguishability. Measure the deployment path and choose values that match
the service being impersonated.

Fallback may be selected for:

- invalid password prefix bytes
- incomplete password hash in the first upstream payload
- invalid password CRLF available before credential admission
- invalid password hex
- failed password lookup in an authenticated mode
- cached authentication unavailable in database mode (unloaded, stopping, rejected or terminal continuity failure)

Once the password hash is accepted in any mode, malformed Trojan command,
address, CRLF, or UDP framing closes the Trojan line.

Operational notes:

- The fallback target must be a real configured node.
- It must not be `TrojanServer` itself.
- It must not be the internal `UserController`.
- It should be something that plausibly speaks the public-facing protocol exposed by the same TLS endpoint.
- Fallback health is part of the public fingerprint. A down fallback, immediate close, generic proxy error, mismatched
  response content or headers, or mismatched timeout/timing behavior can identify the deployment.
- If no fallback is configured, unauthenticated invalid probes are closed.

### TCP CONNECT Behavior

For Trojan TCP `CONNECT`:

- the requested destination is parsed from the Trojan request
- the destination is copied into `lineGetDestinationAddressContext(line)`
- the transport protocol is set to TCP
- upstream `Init` is sent to the configured outbound path, through the internal `UserController` in database mode
- any payload bytes received after the Trojan header are forwarded upstream

The previous/downstream side is established only when the outbound side reports establishment through the normal
Waterwall `Est` path.

### UDP ASSOCIATE Behavior

Trojan UDP uses the Trojan TCP stream as the carrier. After a valid UDP associate request:

- the associate request address is treated as associate metadata
- each Trojan UDP packet carries its own real remote destination
- `TrojanServer` parses every Trojan UDP packet header
- one internal backend UDP line is created or reused per remote destination
- the UDP payload body is sent upstream through that backend line

Each new backend inherits the client's source address, peer source port, local
listener port and all already published credentials. A `Router` rule can
therefore match a user authenticated by an earlier node and any credentials
published by TrojanServer.

When a UDP reply comes back:

- the backend line's destination is used as the source address in the Trojan UDP response header
- the payload is wrapped as a Trojan UDP packet
- the wrapped bytes are sent back over the original Trojan stream

This is different from treating the whole UDP associate stream as one fixed destination. A single Trojan UDP associate
session may talk to multiple remote UDP endpoints.

## Implementation details

### Cached Account Admission

With AuthenticationClient, admission uses its last valid RAM table and clock basis during ordinary network outages
and re-authentication. Cached enabled status, expiry, traffic quota and local connection/IP reservations still apply.
No initial cache, stopping, terminal accounting-continuity failure or explicit client credential rejection blocks new
admission. Only validated authorization clears that rejection; existing authorized traffic keeps cached enforcement and
accounting. Offline administrative changes apply after refresh. Local allowances can overshoot aggregate limits across
multiple disconnected clients; they are not global reservations.

### Internal Lines And Lifecycle

`TrojanServer` uses normal Waterwall line rules:

- the client-facing Trojan stream line is created by the previous adapter, usually `TcpListener`
- `TrojanServer` does not destroy that client line
- internal UDP backend lines are created by `TrojanServer`
- because `TrojanServer` creates those backend lines, it is responsible for finishing and destroying them
- local line state is destroyed before propagating real Waterwall finish callbacks
- pause/resume callbacks are not reflected toward a side that has already finished

The tunnel is not a packet tunnel and does not use packet-line semantics.

### Buffer And Padding Notes

`TrojanServer` advertises enough `required_padding_left` for the largest Trojan UDP response header:

```text
ATYP + DOMAIN_LEN + DOMAIN + PORT + LEN + CRLF
```

When enough left padding is available, UDP responses are wrapped by prepending into the existing buffer. If a buffer does
not have enough left capacity, the tunnel allocates a new buffer and recycles the old one.

### Splice, buffering and backpressure

TrojanServer accepts ordinary buffers, private-pipe splice buffers and mixed
input in authentication, CONNECT, ASSOCIATE and fallback. The initial parser
consumes only the required header bytes: 68 for IPv4, 80 for IPv6, or 65 plus
the domain length, at most 320. The first callback must still contain all 56
hash bytes. Available password CRLF bytes are checked before credential
admission. A cached hash acceptance survives the receipt of a later CRLF
without another credential lookup. Invalid bytes arriving after credential
admission close the main flow. In authenticated modes, credentials and database
handles are recorded before main branch Init.

TCP bodies remain opaque after the request. Initial parsing, branch Init and
reentrant input retain an authoritative FIFO so older accepted bytes cannot be
overtaken. Valid input forwards after onward Init without waiting for transport
Est or Resume. Once normal TCP branch Init has returned, retained input has drained
and any pre-Init Pause has been relayed, TrojanServer destroys and zeros its
line state, then permanently bypasses itself for that line. Later callbacks,
including Finish, follow the normal next/prev path directly. Authentication
credentials remain on `line_t`; bypass does not wait for Est. TCP and fallback
Est notifications forward promptly, including repeats and callbacks from inside Init.
Pause/Resume also forward every notification on initialized TCP and fallback paths.
Before branch selection, only the latest upstream pause state is retained for the
selected branch's Init; a Resume cancels that deferred Pause.

UDP associations and fallback keep TrojanServer active: they still need its
framing, owned backend cleanup, branch selection or delayed replay.

Fallback replays the inspected resident prefix and untouched input tail exactly
once before newer input. Init remains immediate, with the configured payload
delay and jitter. A delayed batch is one buffer and one Payload callback; mixed
or pipe-backed assembly uses exact movement, with complete ordinary fallback on
pipe pressure. Due delayed batches do not wait for Resume. On source Finish, an
initialized branch receives at most one final batch synchronously, even after Pause.
A branch still inside Init discards the pending replay. No final callback reflects
toward the finished side.

A fallback may generate a local response without outbound `Est`, including a
response immediately followed by `Finish` inside its Init or Payload callback.
Replies are forwarded synchronously even if Pause was received, so an admitted
response reaches the client before Finish. Source-Finish cleanup still absorbs
replies from the final fallback batch instead of reflecting them.

UDP reads only each 11-byte IPv4, 23-byte IPv6 or `8 + domain_length` header, then
extracts exactly one body, including empty datagrams. Every backend is an owned
normal line on the client worker. It inherits the client's available identity
and is initialized only after its association membership and destination are ready.
TrojanServer borrows the client line and destroys only its own backends.

UDP input pressure is association-wide: each paused backend contributes once to
stopping new carrier-source work. Resume occurs only after all contributions clear.
The currently admitted input still completes every complete datagram in FIFO order,
including more than 1,024 tiny or empty datagrams. Nested input is serialized behind
older bytes; only an incomplete suffix remains after the dispatch. Client reply
Pause propagates to every initialized backend source, including newly created
backends. Callback-driven close stops processing and releases local ownership.

Backend replies are framed and forwarded inline, before or after backend Est and
under Pause, with no decoded-output queue or Est waiter. The first backend transport
Est maps once to the client association; later backend Est does not repeat it.
Receivers own finite in-flight headroom and their hard-limit close policy. If a
selected backend closes during Init, permission notification or current delivery,
the carrier association closes so an admitted datagram is not silently discarded.
Backend-local errors outside decoding retain their local scope.

| Retained work | Fixed limit |
| --- | --- |
| Initial/UDP wire input, including active head and cached headers | 2,162,950 bytes (2 MiB plus a 65,798-byte maximum frame) |
| Temporary TCP Init/reentry ordering | 2 MiB logical bytes and 8 MiB queue charge |
| Delayed fallback backlog | 2 MiB logical bytes and 8 MiB queue charge |
| Zero-delay temporary replay ordering | 2 MiB logical bytes and 8 MiB queue charge |
| Initial header cache | 320 actual bytes |
| Incoming UDP body | 65,535 bytes |
| Backend reply body | 65,535 bytes |

Initial assembly permits a partial request followed by a full 2 MiB delivery.
Consumed headers are removed before applying the selected path's body budget.
Input fragmentation and synchronously consumed output have no 1,024-record cap.
Incomplete UDP bodies and nested UDP input compact when retained buffer charge
exceeds 8 MiB, including the active head. This
preserves legal fragmented datagrams and byte order without changing the body
limit. Complete datagrams continue through the existing extraction path.
Equality passes; retained-state overflow closes the affected association. Direct
opaque paths have no queue merely to impose a byte limit. These logical limits
are independent of RAM profile, buffer geometry and pipe capacity.

Both incoming datagrams and backend replies accept 0 through 65,535 payload bytes,
matching the two-byte length field. Empty datagrams remain valid. The frame adds
at most 263 header bytes outside the body. This framing range does not override
the downstream UDP socket, network path or remote peer limits; ordinary IPv4 UDP,
for example, permits at most 65,507 payload bytes without IP options. Each accepted
body stays one datagram, even when the TCP carrier delivers its frame in several
reads. Trojan does not truncate or split a body into separate UDP datagrams.

UDP prepend stays within the advertised 263-byte headroom and preserves resident
prefix bytes as payload. Insufficient padding and private-pipe resource refusal
use the shared exact-movement helpers and complete ordinary fallback. Source-owner
shutdown releases dependent backends, queues and private bodies before chains
and pools disappear; delayed fallback tasks hold only physical line lifetime.

Splice eligibility includes the internal UserController, connector helpers and
all reachable fallback branches after chain finalization. The AuthenticationClient
lookup dependency is not a payload hop. TlsServer and TlsClient still block splice
for any chain containing them. Keep TLS in ordinary Trojan deployment guidance.
Eligibility promises safe buffer handling, not universal zero-copy or measured
speed improvements.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4` |
| `required_padding_left` | `263` bytes |
