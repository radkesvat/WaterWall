# EnetServer

## Overview

`EnetServer` accepts native ENet connections that arrive over a UDP path and
gives each one its own stream toward the next node. It is the remote side of
`EnetClient`. The wire format is unmodified ENet 1.3.18: reliable, ordered
packets on one channel.

ENet provides neither encryption nor authentication. Use security nodes on the
stream side, before `EnetClient` and after `EnetServer`, when those properties
are needed.

The server selects UDP from the incoming carrier offer before initializing
the association. Its separate application line offers TCP.

## Typical placement

```text
Client: TcpListener -> EnetClient -> UdpConnector
                                  == one ENet connection per stream, over UDP ==>
Server: UdpListener -> EnetServer -> TcpConnector
```

Both nodes operate on layer-4 lines. `EnetServer` receives ENet datagrams from
the previous node and sends a reliable byte stream to the next node. Payload
boundaries are not preserved: the next node receives the same bytes in the same
order.

### Transport placement

- Before `EnetServer`: a path that keeps datagram boundaries and gives every
  remote peer its own line. In practice that is `UdpListener`, directly or
  behind tunnels that pass datagrams unchanged.
- After `EnetServer`: any node that consumes a byte stream, such as
  `TcpConnector` or a proxy protocol node.
- Every carrier line holds at most one ENet connection. The stream line toward
  `next` is created when ENet has accepted the connection, not when the first
  datagram arrives. It carries the carrier's source and destination addresses
  and is marked as a stream. Once the service reports `Est`, the server
  passes readiness downstream on the carrier once. The server can send
  stream bytes after service Init as flow control permits, before Est.
- The remote side is `EnetClient`, or any ENet 1.3 application that uses the
  library defaults (no checksum, no compression) and exchanges reliable packets
  on channel 0.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

```json
{
  "name": "enet-server",
  "type": "EnetServer",
  "next": "destination",
  "settings": {
    "send-mtu": 1400
  }
}
```

## Configuration

### Top-level fields

| Field | Requirement |
| --- | --- |
| `name` | Required node name, unique within the configuration. |
| `type` | Exactly `"EnetServer"`. |
| `next` | Required name of the node that receives the streams. |
| `settings` | Omit this field or supply a JSON object. An empty object selects all defaults. |

### Settings

Settings are integers. A value of another type, a fraction, null, or a number
outside the range rejects startup with a message that names the setting.

| Setting | Default | Meaning |
| --- | --- | --- |
| `send-mtu` | core `misc.mtu` | IPv4 packet budget for outgoing datagrams, from `604` to `65535`. See [Sending MTU](#sending-mtu). |
| `no-recv-timeout-ms` | `30000` | Maximum unanswered-command duration `T`, from `1` to `43200000` (12 hours). Expiration is checked on protocol service passes, independently of retry timing. A carrier without an accepted connection is finished after `T`. |
| `ping-interval-ms` | `10000` | Silence after which ENet sends a ping, from `1`. It must be smaller than `no-recv-timeout-ms`. |
| `send-buffer-limit` | `524288` | Outstanding stream bytes above which the next node is paused, from `4096` to `134217728`. |
| `receive-buffer-limit` | `1048576` | Admission threshold for queued ENet receive allocations, including payload and bookkeeping, from `131072` to `268435456`. The largest accepted packet payload is half of it. |
| `carrier-queue-limit` | `256` | Datagrams that can wait for carrier delivery, from `1` to `65535`. |
| `close-drain-timeout-ms` | `30000` | How long a closing connection may wait for the peer to acknowledge the remaining bytes, from `1` to `2147483647`. |
| `incoming-bandwidth` | `0` | ENet's incoming bandwidth in bytes per second, from `0` to `4294967295`. `0` means unlimited. |
| `outgoing-bandwidth` | `0` | ENet's outgoing bandwidth in bytes per second, from `0` to `4294967295`. `0` means unlimited. |

Each side applies its own values; nothing but the datagram size and the reliable
window is negotiated. A `no-recv-timeout-ms` of `10000` or less also needs a
smaller `ping-interval-ms`.

The bandwidth settings are passed to ENet unchanged. ENet uses them to size its
reliable window and its packet throttle; they are not an exact rate limit. A
nonzero value below `1048576` lowers the window: 4,096 bytes for each 65,536
bytes per second, and never less than 4,096 bytes.

## Usage and troubleshooting

### Sending MTU

`send-mtu` is an IPv4 packet budget, with the same meaning as in `KcpServer`.
ENet's datagram limit is:

```text
ENet MTU = min(send-mtu - 28, 4096)
```

The 28 bytes are the IPv4 and UDP headers, and 4096 is ENet's protocol maximum.
With the core default of `1500` the limit is 1472 bytes. A budget above `4124` is
valid and uses 4096. A budget below `604` rejects startup, whether it is written
in the node or inherited from core `misc.mtu`, because ENet's smallest MTU is
576 bytes.

ENet negotiates the smaller of the two peers' limits during connect, so each
side's budget bounds both directions. Receiving does not depend on the local
budget: a datagram of up to 4096 bytes is accepted.

This is not path-MTU discovery. An IPv6 header needs 20 more bytes than the
fixed IPv4 allowance, and tunnels before this node add their own bytes. Lower
`send-mtu` to leave room for them.

### Throughput and other native limits

These limits come from the ENet protocol. They cannot be removed without giving
up native compatibility.

- **One connection carries about 64 KiB per round trip.** ENet keeps at most
  65,536 bytes of reliable data in flight on a connection, and both peers clamp
  that window. One stream therefore carries at most `65536 * 8 / RTT` bits per
  second: about 26 Mbit/s at 20 ms, 10.5 Mbit/s at 50 ms, 5.2 Mbit/s at 100 ms
  and 2.6 Mbit/s at 200 ms. On a simulated link the node reaches that bound
  without loss, 97% of it at 100 ms with 1% loss, and 76% at 100 ms with 5% loss.
  Between two hosts with round trips of 38 to 45 ms, single streams carried 11.6
  to 13.6 Mbit/s. The limit is per connection: four parallel streams carried
  four times as much, and one stream that `ConnectionStripeServer` joined from
  eight ENet connections carried 76 to 83 Mbit/s on the same path.
- **A dead peer is found through missing acknowledgements.** An idle connection
  sends a ping after `ping-interval-ms`. Each unanswered reliable command has
  a deadline of `no-recv-timeout-ms` from its first transmission. The first
  service pass at or after the oldest such deadline closes the connection, even
  if ENet retried the command or received ACKs for later commands. Active work
  is serviced every 10 ms, subject to event-loop scheduling delay. On an idle connection,
  allow the ping interval before that unanswered-command timer starts.
  Timeout and ping settings above 12 hours are rejected; the separate
  `close-drain-timeout-ms` setting retains its documented range.
- **A connection is bound to its carrier.** If the client's UDP source address
  changes, the previous node opens a new carrier, and the old connection times
  out.
- **No encryption and no authentication.** ENet sends every byte in clear text
  and accepts any peer, without an address-validation exchange. Before a
  connection is accepted, each carrier costs one small ENet host for at most
  `no-recv-timeout-ms`. Use security nodes on the stream side, before
  `EnetClient` and after `EnetServer`, when those properties are needed.

### Flow control and memory

- Local send pressure stops new stream input at this node. WaterWall queues
  in-flight writes until the local hold clears. Datagram processing can
  continue to receive acknowledgements. If the application closes while a
  write is queued, its read hold can clear before that write drains.
  A paused reader keeps its pending replies. Once the reader closes,
  the node discards obsolete replies so later acknowledgements can
  release the final write.
- `EnetServer` pauses the next node when outstanding stream bytes exceed
  `send-buffer-limit`. This includes writes waiting for startup or a callback
  to return, plus bytes already handed to ENet and awaiting acknowledgement.
  This pause clears at half the limit or less. A pause from the previous node
  also pauses the next node. Both reasons must clear before it resumes.
- The ENet driver checks its own outstanding bytes before each write. If it
  already holds more than twice `send-buffer-limit`, it refuses the write and
  the connection closes. A single accepted write can cross that threshold.
- When the next node pauses the upstream direction, `EnetServer` pauses the
  previous node, which stops datagram intake. That also stops acknowledgements:
  a pause longer than the liveness timeout can end the connection.
- An immediately processed write follows the native send limits. The
  session shares one queue for accepted writes and carrier datagrams
  waiting for startup, a callback or an earlier receive batch. Exceeding
  2 MiB of payload or 8 MiB of buffer allocation charge in that queue
  closes the connection. Later writes waiting for WaterWall to deliver
  them stay in the application line's own budget.
- At `receive-buffer-limit` ENet stops admitting new queued messages. Refused
  reliable data is not acknowledged, so the peer can send it again later.
  To make room for loss recovery, the driver doubles the threshold for a datagram
  carrying the next missing reliable command. The native receive queue stays
  below twice the limit plus one admitted packet's payload and bookkeeping.
  The charge includes packet and command structures and fragment bitmaps, even
  for empty messages. It excludes allocator overhead, other ENet allocations and
  buffers already delivered to WaterWall. A packet payload larger than half the
  limit is never acknowledged, so that connection ends by the peer's timeout.
- At `carrier-queue-limit` staged datagrams, the node drops further
  datagrams until a handoff makes room. ENet retries reliable data after
  its timeout. The connection stays open.

### Close and timeouts

- When the next node finishes the stream, `EnetServer` accepts no more bytes,
  lets ENet deliver every byte it already accepted, and then disconnects
  natively. The carrier remains open for this drain.
  If the stream paused carrier reads, Finish releases the hold so acknowledgements
  can arrive during the drain. The node discards incoming stream bytes after Finish.
- `close-drain-timeout-ms` after that Finish the node stops waiting, sends one
  disconnect and closes. It logs a warning with the number of unacknowledged
  bytes. A close that finished earlier is not proof of delivery either: ENet
  reports the end of a close in the same way when the peer times out.
- When the peer disconnects, ENet discards bytes still unsent locally.
  ENet has no half-close. The node requests closure of the carrier if it
  is still attached. On orderly peer close, `EnetServer` submits
  ready decoded bytes to the attached service in order.
- An ordinary carrier `Finish` from the previous node stops the outgoing
  drain. The node sends and receives no new datagrams.
  ENet still processes datagrams already accepted from the carrier.
  If the service remains open, ENet can defer `Finish` to deliver
  contiguous decoded bytes in order.
  Delivery beyond a gap is not guaranteed.
- If the receiver pauses or blocks, delivery can continue when the receiver
  is ready again, until WaterWall's line close deadline. Bytes already handed to
  WaterWall stay ahead of `Finish`. Forced Abort and shutdown skip this
  final pass. If the session ends while it still holds decoded bytes
  owed to the service, WaterWall aborts the stream.
- The server waits up to `no-recv-timeout-ms` from carrier setup for the
  handshake to finish, including the final acknowledgement. Retries do not
  extend the deadline. On timeout, the server finishes the carrier without
  creating a stream line.
- At shutdown every connection ends without waiting for a drain.

### Troubleshooting

| Symptom | Checks |
| --- | --- |
| Datagrams arrive, but the next node never sees a stream | The stream is created only after ENet's connect exchange. Check that the answers reach the client, that the peer speaks ENet with the library defaults, and that no hop drops datagrams of `send-mtu` size. |
| One transfer is slow on a long path, while the link has capacity | This is ENet's window of 64 KiB per round trip. Parallel streams each get their own window, and `ConnectionStripeServer` after this node joins several connections into one stream. |
| Startup fails and names `send-mtu`, although the node does not set it | Core `misc.mtu` is below `604`. Set `send-mtu` in the node. |
| Log line `the send limit refused a payload` | The next node kept sending while paused. Check the nodes after `EnetServer`, or raise `send-buffer-limit`. |
| Log line `close delivery unconfirmed at the fixed deadline` | The peer did not acknowledge the last bytes within `close-drain-timeout-ms`. Check loss on the path, or raise the timeout for slow paths. |

## Implementation details

### Node Metadata

Source-backed values from `instance/node.c`:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |

Splice is disabled for chains that contain this node. Every datagram is built
in a new buffer, so no left padding is reserved.

Runnable configurations are in
[../EnetClient/examples/udp](../EnetClient/examples/udp) for the plain pair and
in [../EnetClient/examples/stripe](../EnetClient/examples/stripe) for one stream
over several ENet connections.
