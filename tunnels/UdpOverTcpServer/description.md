<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UdpOverTcpServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UdpOverTcpServer.mdx, and all files must keep the same documentation version.
-->

# UdpOverTcpServer Node

## Overview

`UdpOverTcpServer` is the server-side peer of `UdpOverTcpClient`. It accepts a framed byte stream from the previous node, reconstructs UDP datagrams, and forwards those packets to the next node.

In practice, this node is used together with `UdpOverTcpClient` on the other side of the stream transport.

## Typical placement

### Typical Placement

A common layout is:

- a stream-facing transport before `UdpOverTcpServer`
- `UdpOverTcpServer`
- UDP-facing nodes after it

It should usually sit opposite `UdpOverTcpClient`.

### Flow Example

```mermaid
flowchart LR
    subgraph ClientSide["Client side"]
      direction LR
      UL[UdpListener] --> UOTC[UdpOverTcpClient] --> TC[TcpConnector]
    end

    subgraph ServerSide["Server side"]
      direction LR
      TL[TcpListener] --> UOTS[UdpOverTcpServer] --> UC[UdpConnector]
    end

    TC == "TCP stream" ==> TL
```

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

```json
{
  "name": "udp-over-tcp-server",
  "type": "UdpOverTcpServer",
  "settings": {},
  "next": "packet-side-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"UdpOverTcpServer"`.

- `next` `(string)`
  The next node that should receive the reconstructed packets.

#### `settings`

There are no required tunnel-specific settings in the current implementation.

### Optional `settings` Fields

There are no tunnel-specific optional settings in the current implementation.

## Usage and troubleshooting

### Notes And Caveats

- `UdpOverTcpServer` is intended to be paired with `UdpOverTcpClient`.
- There are no tunnel-specific JSON settings today.
- Each datagram-facing payload callback must contain exactly one UDP datagram.
- Exhausted parser storage closes the carrier through its owner.
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation.

## Implementation details

### What It Does

- Accepts framed bytes from the previous node.
- Reconstructs packet boundaries using a 2-byte length prefix.
- Forwards each recovered packet to the next node.
- Accepts packet replies from the next node.
- Prefixes each reply with a 2-byte length field and sends it back through the previous node.

This node expects the previous side of the chain to provide a stream transport.

### Detailed Behavior

#### Framing model

`UdpOverTcpServer` expects each packet on the stream side to be encoded as:

- a 2-byte unsigned big-endian length field
- followed by the raw packet payload

Incoming bytes are buffered until a complete frame is available. Then the 2-byte header is removed and the recovered packet is forwarded to the next node.

Replies from the next node are handled in the opposite direction: each packet gets a 2-byte big-endian length prefix before being written back to the previous side.

Each payload callback on the datagram-facing side represents one UDP datagram. These nodes always carry
UDP payloads; the source protocol metadata does not change their framing. Mixed listeners must route TCP
traffic through a separate path before the client.

#### Packet size limits

The maximum outbound UDP datagram size is `65535 - 20 - 8 - 2 = 65505` bytes.
In either direction, an empty UDP datagram travels as just the two length bytes
`00 00`. The receiver consumes those bytes, delivers exactly one empty datagram,
and keeps the line open for the next frame. The encoder drops an oversized
outbound datagram whole.

Use peers that both support empty datagrams before sending one. The nodes do
not negotiate this feature. The previous decoder closes the carrier on the
first zero-length frame it receives.

#### Data flow direction

- Stream side to packet side: previous node -> `UdpOverTcpServer` -> next node
- Packet replies back to stream side: next node -> `UdpOverTcpServer` -> previous node

#### Stream buffering behavior

Incoming stream bytes wait in a read stream until complete datagrams can be extracted.
After complete frames drain, the 16-bit wire length leaves at most 65,536 bytes
of incomplete input, including the two-byte header. The decoder accepts wire lengths
from 0 through 65,535 bytes. The outbound datagram limit is 65,505 bytes.

Retained buffer charge is capped at 4 MiB, with beneficial compaction attempted after complete frames drain.
The worker queues later input in order and transfers each buffer to the decoder
on its turn. The decoder aborts the line if it cannot retain an incomplete frame. The parser never discards arbitrary stream bytes to continue.

#### Lifecycle behavior

Upstream `Init` requires TCP in the destination transport offer. An incompatible
offer closes the line before the next hop opens. On acceptance the node
initializes its framing state, publishes UDP and forwards `Init`. Data can flow
before `Est`. The node forwards repeated `Est` notifications. WaterWall tracks backpressure independently in each direction. A hold stops new production while already admitted data continues in order.

The node borrows its normal line. An upstream `Finish` with a partial
header or datagram aborts that line. WaterWall propagates clean `Finish`
in the incoming direction. Registered cleanup releases framing state once.

### Splice Support

Both nodes accept ordinary buffers and private-pipe bodies. A short prefix
reservation triggers buffer replacement that preserves every byte.
Each outbound UDP datagram keeps its body,
gains a resident two-byte length prefix, and is forwarded in one callback. Oversized datagrams are dropped
intact. The decoder caches only the two-byte length header and extracts each complete datagram as one owned
buffer, with ordinary fallback when pipe resources are unavailable.

UDP datagram boundaries remain intact, and the TCP carrier remains eligible for splice. Any UDP socket
materialization fallback belongs to the UDP sender. The decoder finishes complete frames from
already accepted input even when the producer is paused. Finish or an admission refusal stops processing.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `2` bytes |
