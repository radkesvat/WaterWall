<!--
Documentation version: 165
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/VlessClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/VlessClient.mdx, and all files must keep the same documentation version.
-->

# VlessClient Node

## Overview

`VlessClient` is a client-side plain VLESS v0 middle tunnel for Waterwall.

It sends a VLESS request header with a configured UUID and final target destination, forwards upstream application payload
without waiting for the VLESS response header, and validates the response header before delivering downstream body bytes.
It supports TCP command `0x01` and UDP command `0x02` with the base VLESS UDP length framing.

This node implements plain VLESS only. It does not create TLS, REALITY, XTLS Vision, flow addons, mux, XUDP, WebSocket,
gRPC, or other transport wrappers.

## Typical placement

For one local entry that forwards TCP and UDP to a fixed destination, use this chain.

```text
TcpUdpListener -> VlessClient -> TlsClient -> TcpConnector
```

Set `"protocol": "dest_context->protocol"` on `VlessClient` so each line selects
the VLESS command for its incoming transport. Both commands travel over TCP/TLS.
`VlessClient` frames UDP datagrams before sending them over that stream.
Set a fixed `address` and `port` for a service that accepts both TCP and UDP.

- For TCP-only forwarding, use `TcpListener` and set `"protocol": "tcp"`.
- For UDP-only forwarding, use `UdpListener` and set `"protocol": "udp"`.

To let applications choose each destination, put `Socks5Server` with `"udp": true`
between `TcpUdpListener` and `VlessClient`. Read the address, port, and protocol
from destination context as shown in the [complete TCP and UDP proxy configurations](https://radkesvat.github.io/WaterWall-Docs/docs/examples/proxies/protocol-proxies).

Important:

- `VlessClient` does not create or manage TLS.
- A normal VLESS deployment should place `TlsClient` after `VlessClient`.
- The connector after `TlsClient` should connect to the VLESS server, usually with a constant server address and port.
- The final target destination is encoded inside the VLESS request header.
- `VlessClient` can use fixed JSON target values or the incoming `line->dest_ctx`.


The protocol node supplies no transport encryption. Configure the TLS nodes
shown above and the matching peer credentials before exposing the service.

## Minimal practical example

This is a **node fragment**, not a complete config file. Add the entry listener
and the neighboring nodes shown above, and replace the sample credentials and
server addresses.

### TCP Example

```json
{
  "name": "vless-client",
  "type": "VlessClient",
  "next": "tls-client",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "example.com",
    "port": 443,
    "protocol": "tcp",
    "dns-behaviour": {"resolve": false},
    "verbose": false
  }
}
```

The next nodes should carry the byte stream to the VLESS server, for example:

```text
VlessClient -> TlsClient -> TcpConnector
```


## Configuration

### Required JSON Fields

- `settings.uuid`
  Authentication UUID for the VLESS request.

  Accepted aliases: `uuid`, `id`, and `user-id`.

  The value may be a dashed RFC4122 UUID string or compact 32-character hexadecimal UUID. It is sent as 16 raw bytes in
  RFC4122 text order, not as ASCII and not as a platform GUID structure.

- `settings.address`
  The final target host or IP to encode in the VLESS request. Accepted aliases are `target-address`, `address`, and
  `target`. It may be a literal host/IP or `"dest_context->address"`.

- `settings.port`
  The final target port to encode in the VLESS request. It may be a number or `"dest_context->port"`.

### Optional JSON Fields

Defaults apply to omitted settings. Supply `protocol` (or `proto`) as a string
and `verbose` as a JSON boolean. Invalid types cause a configuration error.

For a TCP service that sends a greeting first, set `first-payload-timeout-ms` to
`0` to send the request as soon as the client submits the next Init. With the default
`400`, an earlier application payload sends the request immediately in the same buffer.

- `settings.first-payload-timeout-ms`
  Integer milliseconds from 0 through 4,294,967,295; default 400. Zero disables deliberate waiting.

- `settings.protocol`
  Selects the VLESS command and the protocol placed in `line->dest_ctx`.

  Supported values:

  - `"tcp"` or `"connect"`
    Send VLESS TCP command `0x01`.
  - `"udp"` or `"udp-associate"`
    Send VLESS UDP command `0x02` and carry UDP datagrams over the internal TCP carrier.
  - `"dest_context->protocol"` or `"line->dest_ctx->protocol"`
    Use the incoming destination context protocol. Exact TCP selects command `0x01`; exact UDP selects command `0x02`.

  A fixed protocol must be in the unpinned destination offer.
  With `dest_context->protocol`, the client follows an exact offer and prefers TCP
  when the line offers both. Missing or invalid offers close the line. A pinned
  DNS or SOCKS relay endpoint supplies its own exact address, port and protocol
  even when the client is configured for a different protocol.

  Default: `"tcp"`

- `settings.verbose`
  Enables extra tunnel logging.

- `settings.dns-behaviour`
  Controls local target lookup, address selection and DNS transport. See DNS behaviour below.

### DNS behaviour

Resolving a hostname means looking up its IP address. `VlessClient` can send
the final target's hostname in the VLESS request, or resolve it locally and
send the selected IP instead. Local resolution runs only for an unresolved
hostname when enabled. If the destination already contains both a hostname
and a resolved IP, enabling local resolution sends that IP without another lookup.

This setting concerns the final target reached through the proxy. The following
connector selects the proxy server's address and has its own DNS settings.
Without `dns-behaviour`, local resolution is disabled.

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

In `chain` mode, omitting `dns-next` sends DNS requests through this proxy client
and its following transport. To use another path, set `dns-next` to a separate
DNS branch that does not already belong to another node. Leave the field omitted
to use this node; do not set it to this node's own name.

The disabled form is exactly `"dns-behaviour": {"resolve": false}`. It rejects `mode`, `strategy`, `servers` and `dns-next`. Empty/null/non-object policies, unknown fields and numeric strategies are rejected. Strategy names use the canonical lowercase strings above. `core-settings` chooses address preference only and never changes DNS transport.

`resolve: false` keeps the hostname in requests that support it. The following connector still selects the independent proxy/VPN endpoint and has its own DNS policy. Use a numeric outer endpoint or an independent bootstrap path.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Destination-Context Example

```json
{
  "name": "vless-client",
  "type": "VlessClient",
  "next": "tls-client",
  "settings": {
    "id": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "dest_context->address",
    "port": "dest_context->port",
    "protocol": "dest_context->protocol"
  }
}
```

`id` and `user-id` are accepted aliases for `uuid`.

### UDP Example

```json
{
  "name": "vless-client-udp",
  "type": "VlessClient",
  "next": "tls-client",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "dest_context->address",
    "port": "dest_context->port",
    "protocol": "udp"
  }
}
```

In UDP mode:

- the application line remains UDP-facing toward the previous node
- `VlessClient` creates one internal TCP carrier line for that UDP application line
- the carrier sends a VLESS UDP request header containing the fixed final target
- each upstream UDP payload is wrapped as `uint16_be length + payload`
- each downstream VLESS UDP frame is length-decoded and forwarded back as raw UDP payload

### Domain Resolution Example

```json
{
  "name": "vless-client",
  "type": "VlessClient",
  "next": "tls-client",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "example.com",
    "port": 443,
    "protocol": "tcp",
    "dns-behaviour": {"resolve": true, "strategy": "prefer-ipv4"}
  }
}
```

With this setting, `VlessClient` resolves `example.com` before sending the VLESS request. If an IPv4 answer is
available, the request encodes that IPv4 address instead of the domain name. If no IPv4 answer is available, it falls
back to IPv6.

### Notes And Caveats

- `TlsClient` is required for ordinary VLESS deployments, but it is not inserted automatically.
- This implementation sends empty request addons. It accepts a non-empty response addons section (logging a warning and skipping the addons bytes) for interoperability, but it does not act on any addon.
- Unsupported VLESS features include flow, XTLS Vision, mux, reverse, XUDP, and transport-specific wrappers.
- UDP payloads greater than `65535` bytes are dropped locally; empty datagrams are preserved.
- Malformed downstream response headers or UDP frames close the affected line safely.
- `required_padding_left` is `280`, covering the largest initial request plus a UDP length prefix.

## Advanced behavior

### Protocol Behavior

Request format:

```text
version:      00
uuid:         16 raw bytes
addons len:   00
command:      01 TCP or 02 UDP
destination:  port first, then address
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

## Implementation details

### First payload and transport establishment

`Init` prepares the destination and initializes the next node.
The first eligible application payload may arrive before transport `Est`, during its
callback, or after Pause. It is sent immediately with the complete request
in one ordinary buffer, including one UDP frame header when applicable. Ordinary input
is reused in place when its headroom fits all headers. Otherwise a best-fit ordinary
buffer is allocated; any resident prefix and private-pipe body are copied in order.
Empty TCP input does not trigger a request. An empty UDP datagram emits a `00 00` length prefix and triggers the
initial request when it is the first application payload.

Every direct TCP transport `Est` reaches the live application, including repeats,
independently of protocol data and Pause. UDP carrier Est maps to its application
once. The client starts the deadline on the sending line as soon as it
submits `Init` to the next node. In UDP mode, the carrier's `Init` may still
be queued. A zero deadline submits the request immediately after `Init`.
Data generated later by `Est` follows in order.

`settings.first-payload-timeout-ms` defaults to **400**, accepts integers from **0** to
**4,294,967,295**, and rejects other types and ranges. Zero disables deliberate waiting.
Paused time counts. On direct TCP, expiry sends one header-only request even after
Pause; all Pause/Resume notifications pass through, including duplicates, without
retaining consumer-pause state. On an owned UDP carrier, the client is the exact-line
head and retains producer control: an idle header due during carrier Pause waits for
Resume. An eligible payload arriving first cancels the timer and sends the combined
output. Duplicate Est/Resume cannot repeat the request or reset its deadline. Finish
cancels the timer.
One ordinary output does not promise one syscall, TCP packet, or TLS record.

Direct TCP and per-datagram upstream forwarding do not wait for Est or Resume and do
not keep application output queues. VLESS downstream parsing validates version 0 and consumes exactly the response header and its addons, at most 257 bytes. Nonempty addons are skipped with a warning. Outbound input never waits for this response.

After submitting the TCP request, consuming the complete response header
and draining earlier input, the client releases its protocol state.
The node remains in the line and forwards subsequent events transparently
until Finish. Completing only the request or response is insufficient.

UDP application lines remain borrowed UDP-facing lines. The client creates one dependent,
owned TCP carrier on the application's worker and maps Est, Pause/Resume and Finish to
that association. The request carries the fixed target; each frame has a two-byte big-endian length.
The decoder submits up to 64 datagrams per pass. It keeps any remaining
wire bytes in the bounded reader and resumes on the same worker after
earlier deliveries settle. Later input follows those bytes in FIFO order.
Pause does not interrupt an admitted batch. Finish, malformed input or
a parser storage failure stops delivery and closes the association. Queued data for a
retired receiver is discarded. The application owner drains its line
during shutdown.

### Splice and retention

The first request plus payload is ordinary; the request itself is at most 278 bytes.
Later opaque TCP preserves its original ordinary or splice representation. UDP sends
prepend two bytes within the advertised 280-byte padding budget. Header parsing and exact body
movement preserve boundaries and use complete ordinary fallback when padding or pipe
capacity requires it. Receive extraction preserves full onward padding.

| Retained parser input | Inclusive limit |
| --- | --- |
| TCP response assembly, including active head and cached metadata | 2,097,409 bytes (2 MiB plus 257 bytes) |
| UDP wire assembly, including active head and cached headers | 2,162,689 bytes (2 MiB plus 65,537 bytes) |
| UDP body | 0 through 65,535 bytes |

Equality passes. Overflow or parser queue refusal closes the association.
The parser submits complete datagrams in order, even when a batch spans
several worker turns.
Logical byte limits are independent of buffer-pool size, RAM profile and pipe capacity. Oversized local datagrams are
dropped; malformed received frames close the association. A received length of `0` consumes its two-byte prefix and
delivers exactly one empty UDP datagram. The association stays open and parsing continues with the next frame in order.
This differs from [Xray's base VLESS implementation](https://github.com/XTLS/Xray-core/blob/0888beb38a9ba45440557175e71ce21cf8ba3b13/proxy/vless/encoding/addons.go), whose writers drop empty datagrams and whose reader skips zero-length frames.
Empty-datagram delivery requires a peer that supports it; nonempty framing is unchanged.
Empty datagrams are valid at the [UDP layer (RFC 8085 §5)](https://datatracker.ietf.org/doc/html/rfc8085#section-5).

UDP receive storage is compacted when the active head and queued input exceed
8 MiB of queue-capacity charge. Before yielding, waiting for more bytes
or storing input while a wakeup is pending, the decoder checks this limit on the
entire unread suffix. Compaction preserves byte order and cached headers.
A valid datagram may span any number of fragments. If compact storage
cannot fit the charge allowance, the association closes and releases its
retained input.

Splice requires `misc.splice`, a supported build and support from every node in the
final chain, including internal helpers. `DomainResolver` supports splice. `TlsClient`
still blocks splice for its entire chain. Keep TLS in ordinary deployment configurations;
splice capability does not guarantee zero-copy or a measured speed increase.

### Finish Behavior

On TCP, WaterWall forwards orderly Finish away from its sender.
On UDP, loss of the application line or the owned carrier detaches both
links before closing the other line. An orderly close preserves earlier
submissions on that line. Abort cancels pending work on both lines.
Each line releases its own storage as its participants retire.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `280` bytes |
