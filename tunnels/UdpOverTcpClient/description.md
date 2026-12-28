<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UdpOverTcpClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UdpOverTcpClient.mdx, and all files must keep the same documentation version.
-->

# UdpOverTcpClient Node

## Overview

`UdpOverTcpClient` carries UDP datagrams over a TCP byte stream. It adds a 2-byte length prefix to each outbound packet and reconstructs packet boundaries again when data comes back from the stream side.

In practice, this node is used together with `UdpOverTcpServer` on the remote side.

## Typical placement

### Typical Placement

A common layout is:

- a UDP-producing node before `UdpOverTcpClient`
- `UdpOverTcpClient`
- a TCP-like transport chain after it
- `UdpOverTcpServer` on the remote side
- UDP-facing nodes after `UdpOverTcpServer`

This pair is useful when you need to tunnel packet-preserving traffic through a stream transport.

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
  "name": "udp-over-tcp-client",
  "type": "UdpOverTcpClient",
  "settings": {},
  "next": "stream-transport"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"UdpOverTcpClient"`.

- `next` `(string)`
  The next node that should carry the framed stream bytes.

#### `settings`

There are no required tunnel-specific settings in the current implementation.

### Optional `settings` Fields

There are no tunnel-specific optional settings in the current implementation.

## Usage and troubleshooting

### Notes And Caveats

- `UdpOverTcpClient` is intended to be paired with `UdpOverTcpServer`.
- There are no tunnel-specific JSON settings today.
- Each datagram-facing payload callback must contain exactly one UDP datagram.
- Exhausted parser storage closes the carrier through its owner.
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation.

## Implementation details

### What It Does

- Accepts packet payload from the previous node.
- Prefixes each packet with a 2-byte packet length.
- Sends the framed bytes through the next node.
- Reads bytes coming back from the next node and reconstructs complete packets.
- Forwards reconstructed packets back to the previous node.

This node does not create transport by itself. It relies on the next node to provide a stream-oriented path.

### Detailed Behavior

#### Framing model

Each outbound packet is turned into:

- a 2-byte unsigned big-endian length field
- followed by the raw packet payload

When data comes back from the stream side, `UdpOverTcpClient` buffers bytes until it has at least one complete length-prefixed packet, then strips the 2-byte header and forwards the original packet to the previous node.

Each payload callback on the datagram-facing side represents one UDP datagram. These nodes always carry
UDP payloads; the source protocol metadata does not change their framing. Mixed listeners must route TCP
traffic through a separate path before the client.

During Init, the client sets the destination protocol to TCP before forwarding
to the stream path. It preserves the source protocol and destination address and
port; subsequent connectors or proxies select their destination through their
normal settings.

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

- Packet side to stream side: previous node -> `UdpOverTcpClient` -> next node
- Stream side back to packet side: next node -> `UdpOverTcpClient` -> previous node

This means the previous node should treat this tunnel as packet-preserving, while the next node sees only a byte stream.

#### Stream buffering behavior

Incoming stream bytes wait in a read stream until complete datagrams can be extracted.
After complete frames drain, the 16-bit wire length leaves at most 65,536 bytes
of incomplete input, including the two-byte header. The decoder accepts wire lengths
from 0 through 65,535 bytes. The outbound datagram limit is 65,505 bytes.

Retained buffer charge is capped at 4 MiB, with beneficial compaction attempted after complete frames drain.
The worker queues later input in order and transfers each buffer to the decoder
on its turn. The decoder aborts the line if it cannot retain an incomplete frame. The parser never discards arbitrary stream bytes to continue.

#### Lifecycle behavior

Upstream `Init` requires UDP in the destination transport offer. An incompatible
offer closes the line before the next hop opens. On acceptance the node
initializes its framing state, publishes TCP and forwards `Init`. Data can flow
before `Est`. The node forwards repeated `Est` notifications. WaterWall tracks backpressure independently in each direction. A hold stops new production while already admitted data continues in order.

The node borrows its normal line. A downstream `Finish` with a partial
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
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `2` bytes |
