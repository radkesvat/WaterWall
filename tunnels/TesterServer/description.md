<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TesterServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TesterServer.mdx, and all files must keep the same documentation version.
-->

# TesterServer Node

## Overview

`TesterServer` is the synthetic chain-end peer for `TesterClient`. It verifies the deterministic request sequence that
arrives from upstream, then sends the deterministic response sequence back downstream on the same Waterwall line.

It is meant for validating tunnel correctness and data integrity, not for serving real application traffic.

## Typical placement

`TesterServer` belongs at the end of a synthetic validation chain, for example:

- `TesterClient -> EncryptionClient -> EncryptionServer -> TesterServer`
- `TesterClient(packet-mode=true) -> PingClient -> PingServer -> TesterServer(packet-mode=true)`

`TesterServer` is normally the chain end. In the direct Ping chain, it receives
requests upstream and returns responses downstream after the normal packet-line
`Init`/`Est` handshake. In `packet-mode`, it can also sit before another packet
tunnel and receive request packets through downstream callbacks for other
topologies.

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

### Optional `settings`

- `packet-mode` `(boolean)`
  When `false` or omitted, `TesterServer` behaves like a normal stream chain end and expects the upstream side to close
  after the full response has been sent.
  Default: `false`

  When `true`, `TesterServer` runs on the worker packet line. In this mode:

  - the chain must already contain a packet-layer node so packet lines exist
  - each verified request packet produces one deterministic response packet
  - the worker packet line remains alive for the lifetime of the chain
  - receiving normal runtime `Finish` on that packet line is treated as a bug

- `packet-init-on-start` `(boolean)`
  Only meaningful when `packet-mode=true`.
  Enable this when a packet-side `Init` may never reach `TesterServer`.
  During preparation, the server queues setup on each worker before any reader can post a request.
  An earlier `Init` in either direction keeps its existing state. If any worker refuses setup, startup fails.
  Default: `false`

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
    "packet-init-on-start": true,
    "packet-ipv4": {
      "source-ip": "198.51.100.10",
      "dest-ip": "203.0.113.20",
      "protocol": 253,
      "ttl": 64
    }
  }
}
```

### Notes And Caveats

- `TesterServer` is a synthetic validation tunnel, not a listener or transport connector
- downstream callbacks remain disabled in normal stream mode
- in packet mode, downstream `Init`/`Payload`/`Pause`/`Resume` are supported so a bridged packet path can feed
  requests into `TesterServer` from the next side and receive responses back upstream
- in packet mode, `TesterServer` now generates the deterministic response pattern instead of merely reflecting request
  bytes, so both directions are validated consistently
- in `packet-ipv4` mode the documented chunk sizes include packet headers, so the verified synthetic payload body is
  `chunk-size - IPv4 header length` in raw mode, or `chunk-size - IPv4 header length - transport header length` when
  `transport` is enabled
- in packet mode, `max-payload-size` reduces the effective chunk size before packet generation; it does not split one
  logical packet into multiple packets

## Implementation details

### What It Does

- acts as a chain end and receives the synthetic test flow from the previous node
- initializes per-line state during upstream `Init`
- immediately reports downstream `Est`
- verifies the fixed `11`-chunk request sequence coming from upstream by default
- sends the fixed `11`-chunk response sequence back downstream by default
- aborts the process on any size, order, byte-pattern, or lifecycle mismatch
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

On upstream `Init`, `TesterServer`:

- initializes its per-line state immediately
- sends downstream `Est` toward the previous tunnel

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

Stream responses travel downstream with `tunnelPrevDownstreamPayload()`.
Packet responses follow the opposite direction to the incoming request.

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
- queued response packets are drained while not paused
- completion is reached only after all expected request packets were verified and all queued responses were sent

#### Finish behavior

A local verification or scheduling failure closes the normal stream.
An `Abort` during the exchange fails the test and cancels any pending
response, even if the peer never sends `Finish`.
On a packet line it stops response production and leaves cleanup to worker Stop.

After a successful stream exchange, an upstream `Finish` releases local
state. The receiver can close during the final response callback.
An earlier `Finish` fails the test. On a shared packet line, `Finish`
is always a runtime error.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagChainEnd` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerAnything` |
| `layer_group_next_node` | `kNodeLayerAnything` |
| `required_padding_left` | `0` bytes |
