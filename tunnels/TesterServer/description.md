<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TesterServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TesterServer.mdx, and all files must keep the same documentation version.
-->

# TesterServer Node

## Overview

`TesterServer` ends a test chain in both stream and packet mode. It verifies
requests arriving upstream from the previous node and sends deterministic
responses downstream to that node.

## Typical placement

These chains verify traffic in both directions.

- `TesterClient -> EncryptionClient -> EncryptionServer -> TesterServer`
- `TesterClient(packet-mode=true) -> ObfuscatorClient -> ObfuscatorServer -> TesterServer(packet-mode=true)`
- `TesterClient(packet-mode=true) -> PingClient -> PingServer -> TesterServer(packet-mode=true)`

For these packet chains, set `chunk-count=9` on both testers to leave
room for framing. Use the same XOR key, `skip=none` and
`tls_record_header=true` on both obfuscators. For the Ping chain,
configure matching `packet-ipv4` settings on both testers.
If a Bridge pair sends requests downstream, a second pair must restore
the upstream direction before `TesterServer`.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

Stream mode:

```json
{
  "name": "tester-server",
  "type": "TesterServer"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TesterServer"`.

Omit `next` in both modes. The previous node must deliver upstream `Init`
before the first request.

### Optional `settings`

- `packet-mode` `(boolean)`
  When `false` or omitted, `TesterServer` behaves like a normal stream chain end and expects the upstream side to close
  after the full response has been sent.
  Default: `false`

  When `true`, `TesterServer` runs on the worker packet line. In this mode:

  - the previous node must supply a layer 3 packet path
  - each verified request packet produces one deterministic response packet
  - the worker packet line remains alive for the lifetime of the chain
  - receiving normal runtime `Finish` on that packet line is treated as a bug

- `streaming-response` `(boolean)`
  Only meaningful in normal stream mode.
  When `false`, the full deterministic response sequence is held back until the full request sequence has been
  verified.
  Default: `false`

  When `true`, response chunks become eligible to send as soon as the matching request chunks are verified. This is
  useful for validating bidirectional transports where the response must overlap the request.

- `packet-stateless` `(boolean)`
  Only meaningful when `packet-mode=true`.
  When `true`, packet-mode requests may arrive out of order or as a subset of the full sequence. The server identifies
  the request chunk by packet size, verifies the deterministic payload, and sends the matching response packet.
  `chunk-count` selects the allowed chunk sizes. Each worker can queue up to
  **254 × `chunk-count` replies** at once. That allows a full sequence from
  each supported TesterClient flow. Exceeding the limit fails the test.
  Sending replies frees space for more requests, with no limit on the total
  number answered over time.
  Default: `false`

- `chunk-count` `(integer)`
  Limits the request and response sequence to the first N documented chunks for the selected mode.
  Default: `11`

- `max-payload-size` `(integer)`
  When greater than `0` in stream mode, caps each generated downstream response payload buffer to this many bytes while
  still sending the full logical response sequence. This should match the client's cap when a stream-mode tester pair is
  intentionally placed over a datagram tunnel.

  In packet mode, this caps the generated packet chunk size instead of splitting packets. The cap must still leave room
  for the configured packet headers. This option is not supported with `packet-stateless=true` because stateless packet
  verification identifies chunks by packet size.
  Default: `0` (use the large buffer size)

- `split-payload-delay-ms` `(integer)`
  Non-negative delay between stream-mode split response payload buffers when `max-payload-size` is active.
  Use `0` for immediate queued scheduling only with transports that can tolerate the resulting burst.
  Default: `1`

- `split-payload-burst` `(integer)`
  Number of stream-mode split response payload buffers to send before applying `split-payload-delay-ms`.
  Default: `1`

- `packet-ipv4` `(object)`
  Optional synthetic IPv4 envelope mode for `packet-mode`.
  When present, each packet-mode request and response chunk is treated as a complete IPv4 packet instead of opaque
  packet payload bytes.

  Required child fields:
  - `source-ip` `(string)`
    Required IPv4 source address for request packets arriving from upstream. Response packets use the reverse direction
    automatically.
  - `dest-ip` `(string)`
    Required IPv4 destination address for request packets arriving from upstream. Response packets use the reverse
    direction automatically.

  Optional child fields:
  - `transport` `(string)`
    Optional transport header to generate and verify inside the IPv4 packet.
    Supported values: `tcp`, `udp`, `icmp`, `raw`, `none`.
    When set to `tcp`, `udp`, or `icmp`, the IPv4 protocol number is derived from the transport. If `protocol` is also
    present, it must match that transport.
    Default: `none`
  - `protocol` `(integer)`
    IPv4 protocol number written into synthetic response headers and required again during request verification.
    Default: `253`
  - `ttl` `(integer)`
    IPv4 TTL written into synthetic response headers.
    Default: `64`
  - `worker-affine-flow` `(boolean)`
    Derives the per-worker request source port the same way `TesterClient` does and dispatches received packets
    to that flow worker before verification. Carrier delivery on another worker does not select verification state. Both nodes must
    set it, and both must use the same `source-ip`, `dest-ip` and `transport`. Requires `transport` to be `tcp` or
    `udp`.
    Default: `false`

## Usage and troubleshooting

### Alternative examples

Packet mode:

```json
{
  "name": "tester-server",
  "type": "TesterServer",
  "settings": {
    "packet-mode": true
  }
}
```

Packet mode with synthetic IPv4 packets:

```json
{
  "name": "tester-server",
  "type": "TesterServer",
  "settings": {
    "packet-mode": true,
    "packet-ipv4": {
      "source-ip": "198.51.100.10",
      "dest-ip": "203.0.113.20",
      "transport": "udp",
      "ttl": 64
    }
  }
}
```

### Notes And Caveats

- only upstream callbacks can deliver requests to `TesterServer`
- the response pattern differs from the request pattern so each direction is checked independently
- in `packet-ipv4` mode the documented chunk sizes include packet headers, so the verified synthetic payload body is
  `chunk-size - IPv4 header length` in raw mode, or `chunk-size - IPv4 header length - transport header length` when
  `transport` is enabled
- in packet mode, `max-payload-size` reduces the effective chunk size before packet generation; it does not split one
  logical packet into multiple packets

## Implementation details

### What It Does

- acts as a chain end and receives the synthetic test flow from the previous node
- initializes its borrowed normal-line state during upstream `Init`
- immediately reports downstream `Est`
- verifies the fixed `11`-chunk request sequence coming from upstream by default
- sends the fixed `11`-chunk response sequence back downstream by default
- requests process shutdown with a failure status on a verification error
- in `packet-mode`, uses the worker packet line and never expects normal runtime `Finish`
- optionally wraps packet-mode request and response chunks in a synthetic IPv4 packet with configured source,
  destination, protocol, and TTL
- optionally builds deterministic TCP, UDP, or ICMP headers inside the synthetic IPv4 packet

### Request And Response Pattern

`TesterServer` uses the same deterministic chunk sizes and direction-specific byte pattern as `TesterClient`.
The pattern is keyed by the client-selected per-flow id carried in the first request byte, not by the server's local
worker id.

The flow marker does not exempt the remaining bytes of the first chunk from verification. This matters for UDP and
ICMP packets, whose first chunk contains additional payload bytes. Stateless packet matching rejects invalid checksums
without repairing the packet between candidate flow ids.

Current stream-mode chunk sizes are:

- `1`
- `2`
- `4`
- `32`
- `512`
- `1024`
- `4096`
- `32768`
- `32769`
- `1048576`
- `2097152`

Current packet-mode chunk sizes are:

- `1`
- `2`
- `4`
- `32`
- `64`
- `128`
- `256`
- `512`
- `1024`
- `1499`
- `1500`

Current `packet-ipv4` chunk sizes are:

- `21`
- `22`
- `24`
- `52`
- `84`
- `148`
- `276`
- `532`
- `1044`
- `1499`
- `1500`

When `packet-ipv4.transport` is `tcp`, `udp`, or `icmp`, the packet chunks include IPv4 plus transport headers and use
these sizes:

- `41`
- `42`
- `44`
- `52`
- `84`
- `148`
- `276`
- `532`
- `1044`
- `1499`
- `1500`

`chunk-count` can limit the active sequence to a prefix of these tables. When omitted, all `11` chunks are used.

### Detailed Behavior

#### Init and establishment flow

On upstream `Init`, `TesterServer` sends downstream `Est` to the previous
tunnel. It borrows each incoming normal line and initializes its state
before sending `Est`. In packet mode, the chain owns a shared packet line
for each worker. A repeated `Init` preserves verification progress, queued
replies and any active pause.

Downstream `Est` reports readiness on normal lines. In packet mode, it starts request sending for
`TesterClient` when `packet-start-immediately=false`.

#### Request verification

Upstream payload is treated as the request side of the integrity test.

In stream mode:

- each request byte is checked as it arrives, using the current chunk number and byte offset
- a mismatch fails the test immediately, even in a partial chunk
- trailing bytes after the full expected request sequence are treated as failure
- once the full request is verified, the response side becomes ready to send

In packet mode:

- each packet payload must match exactly one expected request chunk
- when `packet-ipv4` is enabled, that packet must be a complete non-fragmented IPv4 packet with the configured
  protocol and the expected source and destination addresses for that direction
- after a request packet is verified, a response packet for the same chunk index is queued
- the worker schedules the reply after verifying the request packet

#### Response send and backpressure

Both modes send responses with `tunnelPrevDownstreamPayload()`.

In stream mode:

- with `streaming-response=false`, all response chunks are sent only after the full request sequence is verified
- with `streaming-response=true`, response chunks are sent in order as request verification advances
- the server checks current output pressure before sending each response

By default, each task sends at most one response buffer, capped at the pool's large buffer size.
The next task runs on a later loop turn without an added delay. With a positive `max-payload-size`,
`split-payload-burst` and `split-payload-delay-ms` control pacing.
The delay between bursts still applies when an intermediate relay
queues the next request or releases a hold during response delivery.

In packet mode:

- one deterministic response packet is created per verified request packet
- each worker queues replies in request arrival order
- upstream `Pause` holds downstream replies until upstream `Resume`
- ordered mode rejects requests beyond the configured sequence. Stateless mode keeps answering valid requests

#### Finish behavior

A local verification or scheduling failure closes the normal stream.
An `Abort` during the exchange fails the test and cancels pending responses.
After the server verifies the request and submits the full response, the
client can finish the test while the transport is still closing. An `Abort`
at that point preserves an accepted shutdown result. If it arrives before
shutdown, the test still fails.

In packet mode, a verification failure, a full reply queue on a new request
or a scheduling failure stops response production. Worker Stop releases
pending replies. Only chain teardown releases the packet line.

After a successful stream exchange, an upstream `Finish` releases local
state. The receiver can close during the final response callback.
An earlier `Finish` fails the test. On a shared packet line, `Finish`
is always a runtime error.

### Node Metadata

The node template accepts either input layer. At construction, the instance
selects layer 4 for stream mode or layer 3 for packet mode.

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerAnything` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |
