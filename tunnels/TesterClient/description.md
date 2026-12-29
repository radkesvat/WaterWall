<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TesterClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TesterClient.mdx, and all files must keep the same documentation version.
-->

# TesterClient Node

## Overview

`TesterClient` is a synthetic chain-head test tunnel. It creates one test flow per worker, sends a deterministic
request sequence into the chain, verifies the deterministic response sequence that comes back, and requests shutdown with a
failure status on a mismatch or timeout.

It is meant for validating tunnel composition and payload integrity, not for production traffic.

## Typical placement

Stream mode is usually placed at the start of a synthetic end-to-end test chain, for example:

- `TesterClient -> EncryptionClient -> EncryptionServer -> TesterServer`
- `TesterClient -> TlsClient -> TcpConnector -> ... -> TesterServer`

Packet mode is for packet-layer test chains where worker packet lines already exist, for example:

- `TesterClient(packet-mode=true) -> PingClient -> PingServer -> TesterServer(packet-mode=true)`

In that direct Ping chain, the normal packet-line `Init`/`Est` handshake starts
the test; `packet-start-immediately` is not a Bridge workaround.

`TesterClient` must be the chain head.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

Stream mode:

```json
{
  "name": "tester-client",
  "type": "TesterClient",
  "next": "next-node-name"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TesterClient"`.

- `next` `(string)`
  The next node that should receive the synthetic test line or packet line.

### Optional `settings`

- `packet-mode` `(boolean)`
  When `false` or omitted, `TesterClient` owns a normal `line_t` on each worker for testing TCP or UDP routes.
  Default: `false`

  When `true`, `TesterClient` uses the chain worker packet line instead of creating a stream line. In this mode:

  - the chain must already contain a packet-layer node so packet lines exist
  - the worker packet line is initialized once at startup
  - no normal runtime `Finish` is expected on that packet line
  - the small buffer pool must provide at least `1500` bytes of writable payload capacity

- `packet-start-immediately` `(boolean)`
  Only meaningful when `packet-mode=true`.
  When `true`, `TesterClient` does not wait for downstream `Est` and starts request scheduling directly from startup on
  each worker packet line.
  Default: `false`

- `packet-start-delay-ms` `(integer)`
  Only meaningful when `packet-mode=true`.
  Non-negative startup delay used only by the immediate-start packet path.
  When `packet-start-immediately=true` and this value is greater than `0`, request sending is delayed by this many
  milliseconds after the worker packet line is initialized.
  An `Est` or `Resume` received during upstream `Init` does not bypass this delay or schedule a second request sender.
  Default: `0`

- `allow-early-response` `(boolean)`
  Only meaningful in normal stream mode.
  When `false`, any downstream payload that arrives before the full request sequence is sent is treated as a failure.
  Default: `false`

  When `true`, early downstream payload is accepted and verified normally. This is useful for validating genuinely
  bidirectional transports where response bytes may arrive while the request side is still active.

- `packet-stateless` `(boolean)`
  Only meaningful when `packet-mode=true`.
  When `true`, packet-mode responses may arrive out of order. The client identifies response chunks by their packet size
  and completes once each expected chunk has arrived exactly once.
  Default: `false`

- `chunk-count` `(integer)`
  Limits the request and response sequence to the first N documented chunks for the selected mode.
  Default: `11`

- `max-payload-size` `(integer)`
  When greater than `0` in stream mode, caps each generated upstream payload buffer to this many bytes while still
  sending the full logical chunk sequence. This is useful when a stream-mode tester is intentionally placed over a
  datagram tunnel that must not receive oversized datagrams.

  In packet mode, this caps the generated packet chunk size instead of splitting packets. The cap must still leave room
  for the configured packet headers. This option is not supported with `packet-stateless=true` because stateless packet
  verification identifies chunks by packet size.
  Default: `0` (use the large buffer size)

- `split-payload-delay-ms` `(integer)`
  Non-negative delay between request bursts. In stream mode it applies when
  `max-payload-size` is active and defaults to `1`. In packet mode it defaults
  to `0` for unpaced sending. Set a positive delay to space out whole packets
  when checking integrity across a UDP bridge.

- `split-payload-burst` `(integer)`
  Number of split stream buffers or whole packets to send before applying
  `split-payload-delay-ms`. A pause preserves the current burst count.
  Default: `1`

- `dest-context` `(object)`
  `dest-context` seeds `lineGetDestinationAddressContext(line)` once
  before upstream `Init`. This is setup metadata. In packet mode any
  packet-specific addresses come from the packet bytes.

  Supported child fields:
  - `address` `(string)`
    Optional IP address or domain.
  - `port` `(integer)`
    Optional destination port.
  - `protocol` `(string)`
    Accepts `tcp` or `udp`. A normal line offers both when this field is omitted.
    The configured address and port accompany the offer. Synthetic IPv4 packet
    headers use the separate `packet-ipv4` settings.

- `packet-ipv4` `(object)`
  Optional synthetic IPv4 envelope mode for `packet-mode`.
  When present, each packet-mode request and response chunk is sent as a complete IPv4 packet instead of opaque packet
  payload bytes.

  Required child fields:
  - `source-ip` `(string)`
    Required IPv4 source address for request packets. Response packets use the reverse direction automatically.
  - `dest-ip` `(string)`
    Required IPv4 destination address for request packets. Response packets use the reverse direction automatically.

  Optional child fields:
  - `transport` `(string)`
    Optional transport header to generate and verify inside the IPv4 packet.
    Supported values: `tcp`, `udp`, `icmp`, `raw`, `none`.
    When set to `tcp`, `udp`, or `icmp`, the IPv4 protocol number is derived from the transport. If `protocol` is also
    present, it must match that transport.
    Default: `none`
  - `protocol` `(integer)`
    IPv4 protocol number written into the synthetic header and required again during verification.
    Default: `253`
  - `ttl` `(integer)`
    IPv4 TTL written into the synthetic header.
    Default: `64`
  - `worker-affine-flow` `(boolean)`
    Makes each worker use a request source port whose inner flow selects that same worker under the shared
    flow-affinity hash, instead of every worker emitting one byte-identical flow. Received responses are dispatched
    to that flow worker before verification, so carrier delivery on another worker does not change which request
    state is checked. Requires
    `transport` to be `tcp` or `udp`, since only those carry the ports the hash reads.
    Default: `false`

## Usage and troubleshooting

### Alternative examples

Packet mode:

```json
{
  "name": "tester-client",
  "type": "TesterClient",
  "settings": {
    "packet-mode": true
  },
  "next": "packet-node"
}
```

Packet mode with synthetic IPv4 packets:

```json
{
  "name": "tester-client",
  "type": "TesterClient",
  "settings": {
    "packet-mode": true,
    "packet-ipv4": {
      "source-ip": "198.51.100.10",
      "dest-ip": "203.0.113.20",
      "protocol": 253,
      "ttl": 64
    }
  },
  "next": "packet-node"
}
```

### Notes And Caveats

- `TesterClient` is a synthetic validation tunnel, not a transport adapter.
- the watchdog requests shutdown with a failure status if a worker exchange remains incomplete after `30000 ms`
- `TesterClient` keeps one completion slot per worker and currently supports at most `254` chain workers
- in `packet-ipv4` mode the documented chunk sizes include packet headers, so the verified synthetic payload body is
  `chunk-size - IPv4 header length` in raw mode, or `chunk-size - IPv4 header length - transport header length` when
  `transport` is enabled
- in packet mode, `max-payload-size` reduces the effective chunk size before packet generation; it does not split one
  logical packet into multiple packets
- packet mode accepts upstream `Init` from NodeManager on the worker packet line
- upstream `Est`, `Payload`, and `Finish` are
  disabled on this chain head

## Implementation details

### What It Does

- in normal mode, schedules creation of one test line per worker with a `100 ms` startup delay
- initializes per-line state before sending `Init` to the next tunnel
- sends `11` fixed-size request chunks upstream by default
- verifies `11` fixed-size response chunks coming back downstream by default
- fails fast on any size, order, byte-pattern, or timeout mismatch
- in stream mode, requests shutdown with exit code `0` after all workers verify their responses and all streams close
- in `packet-mode`, reuses the worker packet line and never expects normal runtime `Finish`
- optionally wraps packet-mode payloads in a synthetic IPv4 packet with configured source, destination, protocol, and TTL
- optionally builds deterministic TCP, UDP, or ICMP headers inside the synthetic IPv4 packet
- can optionally seed `lineGetDestinationAddressContext(line)` before sending `Init` into the tested chain

### Request And Response Pattern

The tunnel uses deterministic payload sizes and deterministic byte patterns derived from:

- chunk index
- byte offset inside the chunk
- per-flow test id
- direction (`request` versus `response`)

The first request byte carries that per-flow id so a real transport hop can remap the connection onto a different
worker without breaking verification.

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

#### Startup and line creation

In packet mode, NodeManager delivers startup `Init` to `TesterClient` on each worker's packet line.
In normal mode, the client's timed startup task creates a line on each worker after `100 ms`.
In both modes the client initializes its line state and applies the configured destination context
before sending one upstream `Init` to the next tunnel. It arms a `30000 ms` watchdog for that flow.

#### Establishment and request send

On normal lines, request sending starts after the next tunnel's `Init` returns on a live line and flow control
permits sending. Downstream `Est` reports transport readiness.

By default, each task sends at most one request buffer, capped at the pool's large buffer size.
The next task runs on a later loop turn without an added delay. With a positive `max-payload-size`,
`split-payload-burst` and `split-payload-delay-ms` control pacing.

On worker packet lines, the first downstream `Est` starts sending by default. Set `packet-start-immediately=true`
to start after `Init` with the configured `packet-start-delay-ms`. The delay applies even if the next node sends
`Est` or `Resume` during `Init`. The worker schedules a single request sender.

On normal lines the client checks current pressure before sending and
requests a retry if blocked. Packet lines use `Pause` and `Resume`.

#### Response verification

Downstream payload is treated as the response side of the integrity test.

In stream mode:

- each response byte is checked as it arrives, using the current chunk number and byte offset
- a mismatch fails the test immediately, even in a partial chunk
- with `allow-early-response=false`, any response payload before request completion is treated as failure
- trailing bytes after the expected sequence are treated as failure
- the worker records verification immediately and counts success when its stream closes normally

In packet mode:

- each incoming packet payload must match exactly one expected response chunk
- when `packet-ipv4` is enabled, that packet must be a complete non-fragmented IPv4 packet with the configured
  protocol and the expected source and destination addresses for that direction
- each reply can arrive as soon as its request packet is submitted, including during a `Pause` on later requests
- a reply for an unsent packet fails verification
- extra packets and wrong-size packets fail verification
- successful completion marks the worker packet line test as done without closing the packet line

#### Finish behavior

The client marks the request complete before handing off the final bytes,
so a response to that delivery can arrive immediately. With
`allow-early-response=true`, the client can verify a complete stream
response while it still has request bytes to send. After all workers
verify their responses, each worker waits for delivery of its last
request buffer before closing. A peer `Finish` after verification also
completes that stream, even if some request bytes remain unsent.
An `Abort` during the exchange fails the test, including while a worker
waits for its last request buffer to reach the next node. Closing the
worker during shutdown releases the stream without declaring success.

The original `30000 ms` watchdog still applies while a request waits for
output to reopen or while its final buffer waits for delivery. An early response
does not extend the deadline. A failed packet test stops sending and
leaves the worker packet line available for cleanup at worker Stop.

If downstream `Finish` does arrive before full response verification, it is treated as a failure. In packet mode,
downstream `Finish` is also considered a bug because worker packet lines are runtime-persistent helper lines, not
closable connection lines.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagSingleton`, plus `kNodeFlagHandlesPacketHeadInit` in packet mode |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayerAnything` |
| `required_padding_left` | `0` bytes |
