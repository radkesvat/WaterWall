<!--
Documentation version: 159
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/VlessServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/VlessServer.mdx, and all files must keep the same documentation version.
-->

# VlessServer Node

## Overview

`VlessServer` is a server-side VLESS v0 protocol middle tunnel for Waterwall.

It accepts a base VLESS byte stream from the previous node, checks the request header under the configured admission
mode, parses the requested TCP or UDP destination, and forwards accepted traffic to the configured `next` node.

Choose one admission mode.

- With local UUIDs configured, `VlessServer` checks the local allowlist.
- With `auth-client-node-name`, `VlessServer` authenticates through `AuthenticationClient`, records the resulting
  `user_handle_t` on the line, and internally inserts a `UserController` before the configured outbound node.
- With `"no-auth": true`, `VlessServer` accepts every UUID value in a valid VLESS request.

This node implements plain VLESS protocol handling only. It does not create TLS, REALITY, XTLS Vision, mux, reverse, or
transport-specific wrapping.

The wire side requires a byte stream. Enabled CONNECT commands originate
stream lines and enabled UDP commands originate datagram lines on the service
side. A dual-command service needs a compatible dual backend or a protocol
route. The fallback branch carries a byte stream.

## Typical placement

For TCP and UDP egress, enable both `"connect": true` and `"udp": true` on
`VlessServer`.

```text
TcpListener -> TlsServer -> VlessServer -> TcpUdpConnector
```

The listener receives both VLESS commands over TCP/TLS. `TcpUdpConnector` uses
the requested destination and opens the appropriate TCP or UDP socket.

For TCP-only egress, set `"connect": true` and `"udp": false`.

```text
TcpListener -> TlsServer -> VlessServer -> TcpConnector
```

For UDP-only egress, set `"connect": false` and `"udp": true`.

```text
TcpListener -> TlsServer -> VlessServer -> UdpConnector
```

See the [complete TCP and UDP proxy configurations](https://radkesvat.github.io/WaterWall-Docs/docs/examples/proxies/protocol-proxies)
for a matching client and server.

Important:

- `VlessServer` does not create or manage TLS.
- Operators should place `TlsServer` before `VlessServer` for normal VLESS deployments.
- Without TLS, the UUID and destination metadata are visible on the wire.
- In authenticated modes, a configured UUID is a bearer credential. Anyone who knows it can authenticate.
- In user-database mode, put the user's UUID string in the user's `password` field.


The protocol node supplies no transport encryption. Configure the TLS nodes
shown above and the matching peer credentials before exposing the service.

## Minimal practical example

This is a **node-array fragment**, not a complete config file. Add the entry listener
and the neighboring nodes shown above, and replace the sample credentials and
server addresses. Certificate/key paths must name your server files.

### Minimal Example

```json
[
  {
    "name": "tls-in",
    "type": "TlsServer",
    "settings": {
      "cert-file": "/etc/waterwall/fullchain.pem",
      "key-file": "/etc/waterwall/privkey.pem"
    },
    "next": "vless-server"
  },
  {
    "name": "vless-server",
    "type": "VlessServer",
    "settings": {
      "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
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
  Must be exactly `"VlessServer"`.

- `next` `(string)`
  Required. Accepted VLESS traffic is forwarded to this node.

#### `settings`

Choose exactly one admission mode.

For local allowlist mode, omit `auth-client-node-name` and configure at least one UUID using one or more of:

- `uuid` `(string)`
  A single RFC4122 UUID string.

- `id` `(string)`
  Alias for `uuid`. Use either `uuid` or `id`, not both.

- `uuids` `(array of strings)`
  Multiple UUID strings.

- `users` `(array)`
  Each entry may be a UUID string or an object containing exactly one of `uuid`, `id`, or `user-id`. Object entries may
  also include an optional `username` string, which is recorded on the line if that UUID authenticates.

- `clients` `(array)`
  Alias for `users`. Use either `users` or `clients`, not both.

Duplicate local UUIDs are a fatal configuration error, regardless of whether the duplicate entries use different
`username` values.

UUID strings may be dashed RFC4122 form or compact 32-character hex form. The wire comparison uses RFC4122 byte order:
hex bytes left-to-right, not Windows GUID memory order.

For user-database mode, configure:

- `auth-client-node-name` `(string)`
  Name of an existing `AuthenticationClient` node in the same config file.

In this mode, local UUID settings (`uuid`, `id`, `uuids`, `users`, `clients`) are rejected so the user database remains
the only authority. The 16-byte wire UUID is looked up directly against UUID credentials locally derived from each
user's `password`. For example, this password is accepted:

```text
5783a3e7-e373-51cd-8642-c83782b807c5
```

Dashed, uppercase, and compact 32-character UUID password forms derive the same credential key. Duplicate equivalent
UUID credentials are rejected because a VLESS request cannot distinguish them.

In local allowlist mode, the canonical lowercase dashed UUID string is stored as the line's raw password after the full
VLESS request is parsed, so `Router` can match `password` rules without a users database. If the matching local object
has `username`, that username is also stored on the line for `Router` username rules.

The complete VLESS credential, meaning the version byte plus the 16-byte raw UUID, must be present in the first upstream
payload callback. If the first payload does not contain the full UUID, `VlessServer` sends the unauthenticated bytes to
fallback when configured. Otherwise it rejects the line. Even with `verbose` disabled, each server instance
warns on the first short credential immediately and at most once per second across workers. The warning omits
the UUID. Fields after the UUID, including addons length, command, destination, and any early payload, may still arrive
buffered across later payload callbacks.

At least one of `connect` or `udp` must be enabled.

### Optional `settings` Fields

Defaults apply to omitted settings. Supply `no-auth`, `connect`, `udp` and `verbose` as
JSON booleans. Both fallback timing settings accept integer milliseconds from
0 through 4,294,967,295. Invalid types and out-of-range values cause a
configuration error. The scheduled delay including jitter is capped at
4,294,967,295 ms.

- `no-auth` `(boolean)`
  Defaults to `false`. Set `"no-auth": true` to admit any raw 16-byte UUID. Omit
  `auth-client-node-name`, `uuid`, `id`, `uuids`, `users` and `clients`.
  The client still sends a version byte and UUID. This mode admits connections
  anonymously, preserves earlier nodes' identities and skips per-account
  connection, IP and usage enforcement and accounting. Protocol validation,
  buffer limits and limits configured on other nodes still apply.

- `connect` `(boolean)`
  Enables VLESS TCP command `0x01`.
  Default: `true`

- `udp` `(boolean)`
  Enables VLESS UDP command `0x02`.
  Default: `true`

- `verbose` `(boolean)`
  Enables extra rejection logging.
  Default: `false`

- `fallback-node-name` `(string)`
  Name of an existing node used as fallback for unauthenticated invalid probes or failed authentication.

  Accepted aliases:

  - `fallback-node`
  - `fallback`

- `fallback-intentional-delay-ms` `(integer, milliseconds)`
  Delay applied to upstream payloads sent to the fallback branch.
  Default: `7`

  The fallback branch still receives `Init` immediately. Only payload is delayed. This small delay exists to reduce
  timing-based active-probe fingerprints where a detector compares how quickly an invalid probe is handed to fallback.
  Set to `0` to disable the intentional delay. At delay zero, an active fallback with no older queued bytes or
  scheduled drain receives payload inline. Bytes behind an older FIFO batch keep their order; the scheduled drain
  sends when due without waiting for Resume.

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
  `max(0, delay - jitter)` through `min(4294967295, delay + jitter)` milliseconds. If `fallback-intentional-delay-ms` is `0`, jitter is
  ignored because no intentional delay is applied.

## Usage and troubleshooting

### Configuration Example

Minimal server with one UUID:

```json
{
  "name": "vless-server",
  "type": "VlessServer",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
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
  "name": "vless-server",
  "type": "VlessServer",
  "settings": {
    "users": [
      "5783a3e7-e373-51cd-8642-c83782b807c5",
      {
        "username": "alice",
        "id": "11111111-2222-3333-4444-555555555555"
      }
    ],
    "connect": true,
    "udp": true
  },
  "next": "outbound"
}
```

Database-backed authentication:

```json
{
  "name": "vless-server",
  "type": "VlessServer",
  "settings": {
    "auth-client-node-name": "auth-client",
    "connect": true,
    "udp": true
  },
  "next": "outbound"
}
```

Example with fallback:

```json
{
  "name": "vless-server",
  "type": "VlessServer",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "fallback-node-name": "fallback-service",
    "fallback-intentional-delay-ms": 7,
    "fallback-intentional-delay-jitter-ms": 1,
    "connect": true,
    "udp": true
  },
  "next": "outbound"
}
```

The matching user database entry should use the UUID string as the password:

```json
{
  "id": 2001,
  "name": "vless-user",
  "password": "5783a3e7-e373-51cd-8642-c83782b807c5",
  "enabled": true
}
```

Typical outbound connector:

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

## Advanced behavior

### What It Does

- Parses VLESS v0 request headers.
- Checks UUIDs against a local allowlist or `AuthenticationClient`, or accepts any UUID in no-auth mode.
- Optionally forwards unauthenticated invalid probes to a fallback branch.
- Supports VLESS TCP command `0x01`.
- Supports VLESS UDP command `0x02`.
- Rejects non-empty addons, including Vision flow addons.
- Rejects mux, reverse, unknown commands, malformed destinations, empty domain names, and zero ports.
- Relays transport Est promptly and combines `00 00` with the first nonempty TCP reply or first framed UDP reply, including an empty datagram or a valid pre-Est reply.
- Preserves any TCP body bytes that arrive in the same payload as the request header.
- Uses VLESS UDP length framing: `uint16_be length` followed by one UDP payload.
- Creates one internal backend UDP line for the UDP destination carried by the initial VLESS request.

### Protocol Behavior

Accepted request format:

```text
version:      1 byte, must be 00
user id:      16 raw UUID bytes
addons len:   1 byte, must be 00
command:      01 TCP or 02 UDP
destination:  port first, then address
body:         TCP raw stream or UDP length-prefixed packets
```

Destination format:

```text
port:         2 bytes big-endian
address type: 01 IPv4, 02 domain, 03 IPv6
address body: IPv4 4 bytes, domain length + bytes, or IPv6 16 bytes
```

Response format:

```text
00 00
```

Every same-line TCP and fallback Est is forwarded, including repeats, independently of the response header and output
Pause. Owned UDP backend Est maps to its client association once. The `00 00` header is sent exactly once, together with
the complete first nonempty TCP reply or first framed UDP reply in one ordinary buffer, including a valid reply received
before Est. An empty UDP reply is valid: its first combined response is `00 00 00 00`, containing the response header
and the datagram's zero length.
Est, Resume and empty TCP replies never send a standalone header; there is no header-only timer. A connection that closes
without a backend reply sends no VLESS response bytes. Later replies keep the normal splice-capable forwarding path.
This avoids a deliberate header-only write, but does not guarantee TCP packet or TLS record boundaries.

TCP on the normal branch permanently bypasses this node after the first response header/body
handoff, once initialization and retained input/replies have settled. Local line state is destroyed before bypass.
UDP and fallback remain active for framing, owned-line cleanup and branch routing.

TCP and fallback relay every Pause/Resume, including duplicates. TCP replies and due fallback
replay drain without waiting for Resume. A UDP reply already being delivered can finish during Pause.
Replies queued during its callback wait for Resume and keep their original order.
A Pause received before backend Init reaches the selected branch once unless a newer signal supersedes it.
Each new or recreated UDP backend inherits the observed peer and listener ports separately, along with
current receiver pressure. Nested input waits behind the original bytes during Init and replay.
Each ordering queue permits 2 MiB of logical bytes and 8 MiB of queue charge. Overflow closes the affected association.

Partial two-byte UDP length prefixes and datagram bodies wait for later input.

UDP packets after the request header use:

```text
length:  2 bytes big-endian
payload: length bytes
```

The UDP destination is fixed by the initial VLESS request. Individual UDP frames do not carry per-packet addresses.

A received length of `0` consumes its two-byte prefix and delivers exactly one empty UDP datagram. The association
stays open and parsing continues with the next frame in order. Empty backend replies emit a `00 00` length prefix;
oversized local replies are dropped without closing the backend.
This differs from [Xray's base VLESS implementation](https://github.com/XTLS/Xray-core/blob/0888beb38a9ba45440557175e71ce21cf8ba3b13/proxy/vless/encoding/addons.go), whose writers drop empty datagrams and whose reader skips zero-length frames.
Empty-datagram delivery requires a peer that supports it; nonempty framing is unchanged.
Empty datagrams are valid at the [UDP layer (RFC 8085 §5)](https://datatracker.ietf.org/doc/html/rfc8085#section-5).

### Fallback Behavior

Raw fallback replays on the borrowed input line. It preserves the source
identity and the established destination choice. A handoff with an unset,
unpinned destination transport uses TCP before the fallback branch's `Init`.

Fallback is intended for active-probing resistance.

When fallback is configured, unauthenticated traffic that does not look like a valid VLESS request is forwarded to the
fallback branch with the original buffered bytes preserved. `VlessServer` does not send a VLESS response header before
doing this.

The fallback branch receives `Init` immediately. During normal live operation, nonzero delay uses the configured delay
and jitter. At delay zero, an active fallback with no older FIFO batch or scheduled drain completes admitted payload
inline, including through Pause; independently retained bytes remain FIFO and their scheduled drain runs when due
without requiring Resume. The delayed FIFO permits 2 MiB of logical bytes and 8 MiB of buffer allocation charge.
Before refusing ordinary input on charge pressure, it coalesces the batch into best-fit
storage when that fits the limits, preserving byte order and the scheduled delay. Downstream responses from fallback
are not intentionally delayed.

An upstream `Finish` does not keep the remaining intentional delay alive. Outside branch Init, accepted queued bytes
are synchronously flushed in one FIFO batch before fallback `Finish`, including during advisory Pause. During branch
Init, the still-local delayed batch is discarded and fallback is closed. The finished source receives no reflected
callbacks. Delay and jitter are only mitigations; they do not prove timing indistinguishability. Measure the deployment
path and choose values that match the service being impersonated.

Fallback may be selected for:

- invalid version byte
- incomplete UUID in the first upstream payload
- failed UUID lookup in an authenticated mode
- cached authentication unavailable in database mode (unloaded, stopping, rejected or terminal continuity failure)

Once the UUID is accepted in any mode, malformed VLESS addons, command,
destination, or UDP framing closes the VLESS line.

Operational notes:

- The fallback target must be a real configured node.
- It must not be `VlessServer` itself.
- It must not be the internal `UserController`.
- It should be something that plausibly speaks the public-facing protocol exposed by the same endpoint.
- Fallback health is part of the public fingerprint. A down fallback, immediate close, generic proxy error, mismatched
  response content or headers, or mismatched timeout/timing behavior can identify the deployment.
- If no fallback is configured, unauthenticated invalid probes are closed.

### Unsupported Features

The current implementation intentionally rejects:

- nonzero addons length
- XTLS Vision flow addons
- mux command `0x03`
- reverse command `0x04`
- unknown commands
- VLESS over non-stream transports
- XUDP and advanced UDP/mux behavior

Invalid probes may go to fallback before credential admission. Malformed protocol data after credential admission
closes the line without writing another VLESS response header.

## Implementation details

### Cached Account Admission

With AuthenticationClient, admission uses its last valid RAM table and clock basis during ordinary network outages
and re-authentication. Cached enabled status, expiry, traffic quota and local connection/IP reservations still apply.
No initial cache, stopping, terminal accounting-continuity failure or explicit client credential rejection blocks new
admission. Only validated authorization clears that rejection; existing authorized traffic keeps cached enforcement and
accounting. Offline administrative changes apply after refresh. Local allowances can overshoot aggregate limits across
multiple disconnected clients; they are not global reservations.

### Splice and retention

VlessServer supports ordinary and splice payloads in both directions. Splice runs only on supported Linux builds with
`misc.splice` enabled and every node in the expanded chain capable, including UserController, connector/DomainResolver
helpers and merged fallback branches. TLS and ordinary-only fallback nodes still block the whole chain.

Request parsing reads only the required metadata into a cache of at most 278 bytes. The first Payload callback must
contain the version and all 16 UUID bytes in its **logical** length, including bytes in a private pipe; fewer than 17
bytes, including an empty callback, takes fallback/rejection. Credential admission is cached. Unsupported addons
and other malformed requests close the flow after that point. Accepted metadata is removed before body budgeting.
The first nonempty TCP reply or first framed UDP reply, including an empty datagram, shares one ordinary buffer with
the `00 00` response header. Ordinary input with
enough headroom is reused in place; splice-backed input or insufficient headroom uses a best-fit ordinary buffer.
Later opaque TCP replies retain their representation where possible. UDP uses one fixed request destination and exact two-byte
length framing, with bodies of 0..65,535 bytes. Pipe allocation or transfer pressure uses complete ordinary fallback;
not every frame is guaranteed zero-copy.

| Retained obligation | Inclusive limit |
| --- | --- |
| Upstream Init/reentry and zero-delay fallback backlog | 2,097,152 logical bytes and 8 MiB queue charge |
| Delayed fallback backlog | 2,097,152 logical bytes and 8 MiB buffer charge |
| Downstream response-header/reentry backlog | 2,097,152 logical bytes and 8 MiB queue charge |
| Request/UDP parser, including cached metadata and active input | 2,162,689 logical bytes (2 MiB + 65,537) |

Empty retained output buffers consume charge. Equality is
accepted; overflow or queue refusal closes the affected association and releases locally owned data. These are retention
limits, not RSS/kernel-pipe-memory limits or size limits on an already-ready synchronous TCP handoff.

Incomplete UDP bodies and nested UDP input compact when retained buffer charge exceeds 8 MiB,
including the active head. Compaction preserves byte order and legal fragmented datagrams; it does not
cap the number of fragments in a datagram. Complete datagrams keep their existing extraction path and body limit.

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
| `required_padding_left` | `4` bytes: response header plus UDP length prefix |
