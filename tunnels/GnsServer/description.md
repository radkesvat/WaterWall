# GnsServer

`GnsServer` accepts native GameNetworkingSockets connections that arrive over a
UDP path and gives each one its own stream toward the next node. It is the
remote side of `GnsClient`. The wire format is the unmodified UDP protocol of
Valve's open-source GameNetworkingSockets library: reliable messages on one
connection.

```text
Client: TcpListener -> GnsClient -> UdpConnector
                                 == one GNS connection per stream, over UDP ==>
Server: UdpListener -> GnsServer -> TcpConnector
```

Both nodes operate on layer-4 lines. `GnsServer` receives GNS datagrams from
the previous node and sends a reliable byte stream to the next node. Payload
boundaries are not preserved: the next node receives the same bytes in the same
order.

GameNetworkingSockets sends at a configured rate and has no congestion control.
Set `send-rate` for the path. The default is about 2 Mbit/s per stream in
each direction.

The server selects UDP from the incoming carrier offer before initializing
the association. Its separate application line offers TCP.

## Transport placement

- Before `GnsServer`: a path that keeps datagram boundaries and gives every
  remote peer its own line. In practice that is `UdpListener`, directly or
  behind tunnels that pass datagrams unchanged.
- After `GnsServer`: any node that consumes a byte stream, such as
  `TcpConnector` or a proxy protocol node.
- Every carrier line holds at most one GNS connection. The stream line toward
  `next` is created when GNS has accepted the connection, not when the first
  datagram arrives. It carries the carrier's source and destination addresses
  and is marked as a stream. The first service `Est` reports readiness
  downstream on the carrier. A writable service can receive stream bytes
  after Init and before Est.
- The remote side is `GnsClient`, or any GameNetworkingSockets application that
  connects with `ConnectByIPAddress`, uses the library's defaults and exchanges
  reliable messages.

## Configuration

```json
{
  "name": "gns-server",
  "type": "GnsServer",
  "next": "destination",
  "settings": {
    "send-mtu": 1400,
    "send-rate": 4194304,
    "send-buffer-limit": 1048576,
    "receive-buffer-limit": 2097152
  }
}
```

### Top-level fields

| Field | Requirement |
| --- | --- |
| `name` | Required node name, unique within the configuration. |
| `type` | Exactly `"GnsServer"`. |
| `next` | Required name of the node that receives the streams. |
| `settings` | Optional object. Every setting has a default. |

### Settings

`settings` can be omitted or supplied as an object. Each setting value must
be an integer in its documented range.

| Setting | Default | Meaning |
| --- | --- | --- |
| `send-mtu` | core `misc.mtu` | IPv4 packet budget for outgoing data datagrams, from `228` to `65535`. See [Sending MTU](#sending-mtu). |
| `send-rate` | `262144` | Bytes per second that one connection sends, from `1024` to `104857600`. See [Send rate](#send-rate). |
| `nagle-time-us` | `5000` | How long GNS may batch small writes, from `0` to `20000` microseconds. Zero disables this delay. |
| `no-recv-timeout-ms` | `30000` | Liveness timeout `T`, from `1` to `2147483647`. Sets the native receive timeout and the maximum wait for acknowledgement progress on outstanding data. |
| `timeout-initial-ms` | `10000` | How long a carrier may wait for an accepted connection, from `1` to `2147483647`. A carrier without one is finished after that. |
| `send-buffer-limit` | `524288` | Accepted but unacknowledged bytes above which the next node is paused, from `4096` to `134217728`. If the value exceeds half the [send budget](#flow-control-and-memory), WaterWall warns and lowers it to that threshold. The threshold is 9,600,000 bytes when `send-mtu` is at least `1328`. |
| `receive-buffer-limit` | `1048576` | Byte limit applied separately to reliable reassembly and to the queue of complete messages, from `131072` to `268435456`. The largest accepted GNS message is half this size. |
| `carrier-queue-limit` | `256` | Datagrams that may wait in the native port queue, from `1` to `65535`. |
| `close-drain-timeout-ms` | `30000` | How long a closing connection may wait for the peer to acknowledge the remaining bytes, from `1` to `2147483647`. |

Each side applies its own values; nothing is negotiated. `send-rate` is the
rate of this side's own sending, so the two directions of a connection can have
different rates.

## Sending MTU

`send-mtu` is an IPv4 packet budget for outgoing GNS data datagrams. The
data datagram limit is

```text
GNS packet size = min(send-mtu - 28, 1300)
```

The 28 bytes are the IPv4 and UDP headers, and 1300 is GNS's protocol maximum.
With the core default of `1500` the limit is 1300 bytes. A budget above `1328` is
valid and uses 1300. A budget below `228` rejects startup, whether it is written
in the node or inherited from core `misc.mtu`, because GNS's smallest packet
size is 200 bytes.

Each endpoint applies its own setting to outgoing data. The carrier must pass
native control datagrams in both directions. Handshake packets can exceed the
data budget, including the 512-byte initial client packet. Either endpoint can
send a CLOSE datagram padded to at least 512 bytes.

This is not path-MTU discovery. An IPv6 header needs 20 more bytes than the
fixed IPv4 allowance, and tunnels before this node add their own bytes. Lower
`send-mtu` to leave room for them.

## Send rate

Choose a rate that the path can sustain across all active streams. GNS uses
a fixed rate per direction, even when packets are lost.

The example above budgets 4 MiB/s per direction. Its 1 MiB send threshold
holds a quarter second of data at that rate. The peer allows 2 MiB for
reordering. Use these as starting points. Check throughput and memory per
connection before raising either limit, especially on high-latency paths.

- **Below the path's capacity the connection carries the rate.** Between two
  hosts with a round trip of 44 ms, one connection carried 2.0 Mbit/s at the
  default rate, 8.0 Mbit/s at `1048576`, 30.8 Mbit/s at `4194304` and, with
  larger buffers, 129.5 Mbit/s at `16777216`. That is 92 to 97% of the
  configured rate; packet headers take the rest. At `33554432` the same
  connection carried 209 to 228 Mbit/s, about 80% of the rate.
- **Raise the buffer limits with the rate.** Multiply `send-rate` by the
  round-trip time in seconds to estimate bytes in flight.
  Leave room for those bytes in `send-buffer-limit`. On the same path,
  `8388608` carried 41 Mbit/s with the default limits, 62 Mbit/s with
  a `send-buffer-limit` of 1 MiB and 65 Mbit/s with 2 MiB.
  At `16777216` the rates were 47, 123 and 130 Mbit/s with the default,
  2 MiB and 4 MiB, respectively.
  A quarter of a second of `send-rate` was enough there.
- **GNS does not slow down for a full path.** What does not fit is dropped on
  the way and sent again at the same rate. Through a bottleneck of 20 Mbit/s, a
  connection set to 16.8 Mbit/s carried 16.2 Mbit/s, and connections set to
  33.6 and 67.1 Mbit/s carried 14.8 and 17.3 Mbit/s while the bottleneck dropped
  the excess. A rate above the capacity gains nothing and takes the path from
  other traffic. Set the rate at or below what the path carries.
- **Loss costs more than on a protocol that adapts.** After a lost packet GNS
  can hold only `receive-buffer-limit` bytes beyond the gap, and the sender
  repeats what did not fit. On a simulated link with a round trip of 100 ms and
  1% loss, a rate of 10 MB/s carried 3.7 to 4.7 MB/s with the default
  `receive-buffer-limit` and 8.8 MB/s with 16 MiB.
- **The rate is per connection.** Four parallel streams at `4194304` carried
  123 Mbit/s together, and one stream that `ConnectionStripeServer` joined from
  eight connections at `2097152` each carried 129 Mbit/s.

For comparison, on the same path one `EnetServer` connection carried 13 Mbit/s
and one `KcpServer` connection 51 to 67 Mbit/s.

## Small writes

GNS can wait up to `nagle-time-us` to combine small writes into one datagram.
A full packet can go out immediately if the rate allows. TCP `nodelay` on
another node has no effect on GNS batching.

For interactive traffic, try `1000` (1 ms) or `0` on the sending side.
Shorter waits can increase packet count and CPU use. Keep the 5 ms default
when efficient batching matters more than isolated write latency.

## Other native limits

- **The client's first packet is mostly zeros.** A connection attempt starts
  with a 512-byte datagram that holds about twenty bytes of content and zeros
  after them. Some networks drop such datagrams; on the path of the
  measurements above they never arrived, and no connection opened. A node that
  changes the bytes on the wire gets through: with `ObfuscatorClient` after
  `GnsClient` and `ObfuscatorServer` before `GnsServer` the same path carried
  every number given here. See
  [../GnsClient/examples/obfuscated](../GnsClient/examples/obfuscated).
- **Data is encrypted, peers are not authenticated.** GNS encrypts every data
  packet with AES-256-GCM, with keys from a Curve25519 exchange. The open-source
  library has no certificate authority, so this hides the content from an
  observer but does not prove who the peer is, and `GnsServer` accepts any peer.
  GNS answers a first packet with a challenge and creates a connection only for
  a peer that returns it. Until then each carrier costs one GNS listen socket,
  for at most `timeout-initial-ms`. Use security nodes on the stream side,
  before `GnsClient` and after `GnsServer`, when more is needed.
- **One lock for the whole process.** GNS processes every datagram of every
  connection under one lock and keeps one service thread. All GNS connections of
  a process share that capacity, on any number of workers. One connection that
  received 265 Mbit/s used a little more than one core.
- **A process holds about 65,000 GNS connections,** counting those that closed
  within the last five seconds.
- **The sender limits new data using current packet and segment counts.**
  It waits when the next packet number is at least 12,000 ahead of the
  latest packet number the peer has acknowledged or when GNS retains
  at least 32,000 reliable segments. Acknowledgements and retransmissions
  can continue while new data waits. If the distance reaches 16,000 before
  acknowledgements advance, GNS closes the connection to keep packet
  numbers unambiguous. Check for lost or delayed acknowledgements.
- **The close notice is sent once.** A peer that misses it, and sends nothing
  itself, sees the end of the connection only by its liveness timeout.
- **Liveness checks track traffic and acknowledgement progress.** GNS
  detects an unresponsive peer through its own receive timeout. WaterWall
  also starts a `no-recv-timeout-ms` deadline when a connected session has
  outstanding data, including data queued during connection setup.
  Acknowledgement progress refreshes the deadline. It clears when the
  outstanding bytes reach zero, giving the first write after an idle period
  a fresh interval.
- **A connection is bound to its carrier.** If the client's UDP source address
  changes, the previous node opens a new carrier, and the old connection times
  out.

## Flow control and memory

- Each connection has a send budget of `16000 × (GNS packet size - 100)`
  bytes, including one to three framing bytes per message. That gives
  1,600,000 bytes at `send-mtu=228` and 19,200,000 at `send-mtu=1328` or
  higher. The budget limits memory independently of the packet count.
- The session shares one budget for accepted stream writes and carrier
  datagrams waiting for startup or a running callback. Exceeding 2 MiB of
  payload or 8 MiB of buffer charge there closes the connection. Writes
  waiting at the WaterWall input gate use the line's own budget.
- Local send pressure stops new stream input at this node. WaterWall queues
  in-flight writes until the local hold clears. The node keeps receiving
  acknowledgements, including those needed for the last write if the
  reader closes. It discards replies once the reader is gone.
- `GnsServer` pauses the next node when outstanding bytes exceed
  `send-buffer-limit` or outstanding messages reach 4,096. This includes
  queued data and data awaiting acknowledgement. It releases that hold once
  bytes fall to half the limit or less and at most 2,048 messages remain.
  Pressure from the previous node keeps the producer paused independently.
- A write that would exceed the send budget or the hard limit of 8,192
  outstanding messages closes the connection before GNS receives any part
  of that write. Within these bounds, one write can cross twice
  `send-buffer-limit`. A further write while above that threshold closes
  the connection.
- When the next node pauses the upstream direction, `GnsServer` waits
  to deliver more stream bytes. It keeps processing UDP datagrams so
  acknowledgements and control messages can still pass in both directions.
  While the carrier is active, WaterWall can hold the remainder of one
  batch of up to 16 messages. Later messages wait in GNS.
- GNS applies `receive-buffer-limit` separately to the reassembly buffer
  of each lane and to the queue of complete messages. WaterWall sends on
  one lane. The queue holds at most `max(1000, receive-buffer-limit / 256)`
  messages. The peer can retry unacknowledged packets when a buffer fills.
  A long pause can still trigger the sender's `no-recv-timeout-ms` if
  acknowledgement of outstanding data stalls. A message larger than half
  the receive limit ends the connection.
- When `carrier-queue-limit` datagrams are waiting for the worker, the
  queue refuses additional datagrams. GNS can retry reliable data.
  While the carrier is blocked, the worker can hold the remainder of one
  previously collected batch of up to `carrier-queue-limit` datagrams.

## Close and timeouts

- On a full Finish from the next node, `GnsServer` detaches the
  service line. The separate carrier keeps receiving acknowledgements
  for bytes already accepted by GNS. The carrier can stay open up to
  one second after native close, within the original close-drain deadline.
  This gives the close notice and answers to late packets time to pass.
  Incoming application bytes are discarded after Finish.
- If delivery remains unconfirmed at `close-drain-timeout-ms`, the node
  logs a warning and ends the session. Include time for headers, retries
  and acknowledgements when setting this deadline. At `send-rate=1024`,
  64 KiB of data alone takes about 64 seconds, longer than the default
  30-second deadline.
- On orderly peer close, GNS discards bytes still unsent locally and
  `GnsServer` starts closing the carrier. GNS has no half-close.
  An ordinary carrier `Finish` also stops outgoing traffic.
  In both cases the node can defer `Finish` to deliver complete messages
  in order to the open service line, including messages it can still
  assemble from contiguous bytes. At close, WaterWall takes all such
  messages from the bounded native buffers before releasing them, even
  if they span several batches. Delivery beyond a gap is not guaranteed.
- If the receiver pauses or blocks, delivery can continue when the receiver
  is ready again, until WaterWall's line close deadline. Bytes already handed to
  WaterWall stay ahead of `Finish`. Forced Abort and shutdown skip this
  final pass. If the session ends while it still holds decoded bytes
  owed to the service, WaterWall aborts the stream.
- A carrier on which no GNS connection is accepted within `timeout-initial-ms`
  is finished. No stream line is created for it.
- At shutdown every connection ends without waiting for a drain.

## Troubleshooting

| Symptom | Checks |
| --- | --- |
| Datagrams arrive, but the next node never sees a stream | The stream is created only after GNS's connection exchange. Check that the answers reach the client and that the peer speaks GameNetworkingSockets with the library defaults. If small datagrams arrive and the client's first GNS packet does not, the path drops datagrams that are mostly zeros: put `ObfuscatorClient` and `ObfuscatorServer` around the UDP path. |
| Transfers are slow, while the link has capacity | `send-rate` is the limit. The default is 262144 bytes per second. Raise it on the side that sends, and raise `send-buffer-limit` there and `receive-buffer-limit` on the other side with it. |
| Raising `send-rate` does not make transfers faster | Either `send-buffer-limit` holds the sender back, or the rate is above what the path carries and GNS repeats the dropped packets. Raise the limits with the rate, and keep the rate at or below the path's capacity. |
| Startup fails and names `send-mtu`, although the node does not set it | Core `misc.mtu` is below `228`. Set `send-mtu` in the node. |
| Log line `the send limit refused a payload` | A write exceeded the send budget or message limit, or the next node offered data after the refusal threshold was crossed. Check write sizes and whether the application producer respects backpressure. |
| Debug log shows `refused_datagrams` at session end | This count appears only if the carrier queue filled. Check worker load and burst size before raising `carrier-queue-limit`. A larger queue can use more memory per connection. |
| Startup warns about `send-rate` and `close-drain-timeout-ms` | At this rate, even one 64 KiB message takes longer than the configured deadline. Allow enough time to send the expected backlog and receive acknowledgements. WaterWall keeps the configured deadline. |
| Log line `close delivery unconfirmed at the fixed deadline` | The peer did not acknowledge the last bytes within `close-drain-timeout-ms`. Check loss on the path, or raise the timeout for slow paths. |
| Debug log line `the peer acknowledged nothing for no-recv-timeout-ms` | The peer's packets arrive, but it confirms none of this side's. Check for loss on the way to the peer or a full receive queue behind a slow reader. |

## Node Metadata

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
[../GnsClient/examples/udp](../GnsClient/examples/udp) for the plain pair, in
[../GnsClient/examples/obfuscated](../GnsClient/examples/obfuscated) for a path
that drops GNS's first packet, and in
[../GnsClient/examples/stripe](../GnsClient/examples/stripe) for one stream over
several GNS connections.
