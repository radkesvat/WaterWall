<!--
Documentation version: 159
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/KcpClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/KcpClient.mdx, and all files must keep the same documentation version.
-->

# KcpClient Node

## Overview

`KcpClient` carries a TCP-like byte stream over a UDP path by running KCP internally. It accepts stream data from the previous node, feeds it into KCP, and sends the resulting packets through the next node.

In practice, this node is used together with `KcpServer` on the remote side.

The client selects TCP from the incoming application offer before opening
its independent UDP carrier. An incompatible application line closes before
carrier creation.

## Typical placement

A common layout is:

- a stream-producing node before `KcpClient`
- `KcpClient`
- a UDP-capable tunnel or transport after it
- `KcpServer` on the remote side
- service-facing stream nodes after `KcpServer`

This pair is useful when you want stream semantics on top of a datagram path.

## Minimal practical example

Define the neighboring nodes referenced by this fragment in the surrounding configuration.

### Configuration Example

```json
{
  "name": "kcp-client",
  "type": "KcpClient",
  "settings": {
    "fec": false
  },
  "next": "udp-path-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"KcpClient"`.

- `next` `(string)`
  The next node that should carry the UDP-style packet traffic.

#### `settings`

`settings` is optional. If it is absent or not an object, the node uses defaults.

### Optional `settings` Fields

Use plain JSON integers for numeric settings and `true` or `false` for booleans.
A value such as `10.0`, `1e1` or `"10"` fails integer validation. FEC shard counts
apply only when `fec` is enabled. Both peers must then agree on the counts.

| Field | Default | Valid values | Purpose |
| --- | --- | --- | --- |
| `send-mtu` | Core `misc.mtu` (normally `1500`) | `118..65535` without FEC, `126..65535` with FEC | Outgoing IPv4 packet budget in bytes. Receive limits are independent. |
| `fec` | `false` | Boolean | Enable Reed-Solomon error correction. |
| `fec-data-shards` | `10` | `1..254` | Data packets per FEC block. |
| `fec-parity-shards` | `3` | `1..254`, total shards at most `255` | Repair packets per complete block. |
| `kcp-nodelay` | `true` | Boolean | Enable KCP's low-delay retransmission mode. |
| `kcp-interval-ms` | `10` | `10..5000` | Regular update interval while KCP has work. |
| `kcp-resend` | `2` | `0..2147483647` | Fast retransmit threshold. `0` disables fast retransmit. |
| `kcp-ack-batch` | `16` at 10 ms when the negotiated drain exceeds 10 ms, otherwise `1` | `0..kcp-recv-window` | Pending ACKs that trigger a flush. The default is capped at the configured receive window. |
| `kcp-no-congestion-control` | `true` | Boolean | Set to `false` to enable KCP congestion control. |
| `kcp-send-window` | Up to `1024` | `1..2147483647` | Local limit on segments in flight. |
| `kcp-recv-window` | `1024` | `1..2147483647` | Values below `128` log a warning and use `128` segments. KCP advertises at most `65535` free segments. |
| `kcp-initial-cwnd` | `min(32, kcp-send-window)` | `1..min(65535, kcp-send-window)` | Initial sending limit in segments when congestion control is enabled. |
| `kcp-rx-minrto-ms` | `30` | `1..60000` | Minimum retransmission timeout, including the first timeout. Fast retransmit can occur sooner. |
| `kcp-send-buffer-limit` | `0` | `0..2147483647` | Soft backpressure threshold in segments. `0` uses the send window plus the peer's advertised window plus `10`, capped at `2147483647`. |
| `ping-interval-ms` | `10000` | `1..2147483646` | Time after the last valid receive before sending a keepalive. |
| `no-recv-timeout-ms` | `30000` | Above `ping-interval-ms`, at most `2147483647` | Receive-idle timeout and handshake deadline. |
| `close-drain-timeout-ms` | `30000` | `1..2147483647` | Both peers use the smaller value for draining and ACK retention. |

### Choosing windows and ACK timing

By default, the sender budgets up to 1024 datagrams or 1.5 MiB per flight,
whichever is smaller. Divide `1572864` by `send-mtu`, round down and cap at
1024. With FEC, multiply by the data fraction of a complete block, round down
again and keep at least one segment. At MTU 1500 the default is 1024 without
FEC, 787 with 10+3 and 682 with 4+2. Explicit `kcp-send-window` values
override this estimate. Large bursts can increase memory use while datagrams
wait for delivery. Once the worker delivers input, KCP closes the affected
line if its internal queue exceeds 2 MiB of payload or 8 MiB of buffer charge.

Estimate the window in each direction from the target payload rate and the
round-trip time (RTT). At 100 Mbit/s and 50 ms, the sender needs about
625,000 bytes in flight. With `send-mtu` of 1500 and FEC off, a full segment
carries 1407 application bytes. Round `625000 / 1407` up to **445 segments**.
Allow extra room for smaller writes and delayed ACKs. Check both the sender's
`kcp-send-window` and the receiver's `kcp-recv-window`. Larger windows permit
bigger bursts and can increase memory use per active session.

On a shared path, set `kcp-no-congestion-control` to `false` on each sender so
KCP can reduce its sending window after loss. Leaving it `true` bypasses
`kcp-initial-cwnd` and suits a path where you already control the sending rate.

Each receiver chooses its own `kcp-ack-batch`. Batching reduces reverse traffic
on bulk transfers. A partial batch can wait one update interval, adding to the
RTT measured when the ACK arrives. KCP counts fast retransmit evidence at most
once per incoming KCP packet, so grouping ACKs can delay recovery.

- Choose `1` for sparse requests or short drain deadlines. Every valid input datagram triggers a flush.
- Choose a larger value to flush when that many ACKs are pending. The next update can send a smaller batch.
- Choose `0` to leave ordinary data ACKs to the next update or control flush.

With batching, newly available send capacity can wait until the next update.
The receiver immediately acknowledges PING and CLOSE, including duplicates.
It fixes the drain deadline before acknowledging the first CLOSE. Every
valid input triggers a flush during ACK-only retention.

## Usage and troubleshooting

### Notes And Caveats

- `KcpClient` is intended to be paired with `KcpServer`.
- FEC must be enabled on both peers with matching shard settings.
- The next node should preserve datagram boundaries.
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation.

## Implementation details

### What It Does

- Accepts stream payload from the previous node.
- Encodes that stream into KCP segments.
- Adds a 1-byte internal frame flag to KCP payloads.
- Sends the resulting datagrams through the next node.
- Receives datagrams back from the next node, feeds them into KCP, and reconstructs the stream.
- Uses periodic ping frames and an idle timeout to detect dead peers.

This node expects the next side of the chain to preserve packet boundaries. In practice that means a UDP-capable transport path.

### Detailed Behavior

#### KCP transport model

During application Init, the client borrows the application line and creates a separate owned UDP transport line on the same worker. It copies routing contexts, listener/source ports, credentials and read policy before transport Init. The carrier clears the destination pin and resolver-DNS marker so a connector can select its configured KCP peer. Copied addresses and ports remain available for dynamic routing. Both carrier protocols are set to UDP, and the application context is preserved. The client submits HELLO after carrier Init, even if Init is queued. It relays the first carrier Est downstream to the attached application independently of handshake readiness.

The peers establish a fresh session through HELLO, CHALLENGE, CONFIRM and READY. Independent 128-bit client/server nonces identify every KCP/FEC datagram before decoding. Handshake messages carry the close interval and exact FEC settings. The client retries its current request every 250 ms within the original `no-recv-timeout-ms` deadline. The server initializes a distinct service line only after fresh confirmation. Delayed traffic cannot reset an established session or recreate an old service. These identifiers provide no authentication or encryption.

Accepted application data enters KCP's ordered send queue before readiness; ordinary wire output waits for matching READY. KCP processes any input held in its internal queue in order.

Stream payload arriving from the previous node is split into chunks small enough to fit into the configured KCP write MTU and then sent through KCP.

The remote `KcpServer` performs the reverse operation and exposes the reconstructed stream again.

#### Internal frame flags

Inside the KCP payload, this tunnel uses a 1-byte flag:

- `0x00`: data
- `0xF0`: ping
- `0xFF`: close

Data frames carry real stream bytes after the first byte.

Ping frames are only used as keepalive markers. Close frames request shutdown of the paired line.

Data frames containing only the flag are discarded. An empty KCP message has no
flag and closes the affected connection, as does an unknown flag or a completed
KCP message larger than the local receive buffer. Incomplete KCP messages wait
for their remaining fragments.

#### Default KCP settings

See the [settings table](#optional-settings-fields) for defaults and how they depend on other options.

#### Sending MTU

Optional integer `send-mtu` inherits core `misc.mtu` at construction (the core fallback
is 1500). The supported range is **118..65535 without FEC**, or **126..65535 with
FEC**. It is an IPv4-based outgoing packet budget in bytes. Invalid explicit or inherited
values reject construction; an explicit supported override can replace an
unsupported core default. Null, wrong types, fractions, zero, negatives and
out-of-range numbers are errors. Each instance keeps its validated sending MTU unchanged.

With `F = 0` without FEC or `F = 8` with FEC:

```text
KCP MTU = min(send-mtu - 20 - 8 - 40 - F, 64000)
application chunk = KCP MTU - 24 - 1
```

The 20-byte IPv4 and 8-byte UDP allowances are fixed. Every packet also carries a 40-byte session envelope outside KCP/FEC. The 64,000-byte decimal cap
covers the complete KCP packet, including its 24-byte header. The one-byte frame
flag occupies KCP payload space; `required_padding_left = 1` provides room for it.
The effective KCP MTU governs data and aggregated acknowledgement/control output.
FEC adds at most 8 bytes to that output, including parity packets.

Receiving uses independent protocol limits: at most 64000 bytes for a KCP packet,
or 64008 bytes for an FEC shard, excluding the 40-byte session envelope. Peers
may use different `send-mtu` values. An incoming packet is not rejected merely
because it exceeds the receiver's own sending budget; framing, session identity,
and FEC validation still apply. There is no MTU negotiation.

At `send-mtu: 1500`, KCP MTU/application chunk are **1432/1407** without FEC and
**1424/1399** with FEC. Budgets of 64068 without FEC or 64076 with FEC reach the
cap; larger valid settings, including 65535, retain KCP MTU 64000 and application
chunk 63975. The configured budget itself is not capped to 64000.

This is not path-MTU discovery or negotiation. An ordinary IPv6 header needs 20
more bytes than the fixed IPv4 allowance, so a 1500 budget can permit a 1520-byte
IPv6 packet. IPv4 options, IPv6 extension headers and later wrappers need extra
operator headroom. No family-dependent adjustment occurs.

#### Optional FEC layer

The sender emits data immediately and generates parity only when a block fills.
A short final block may never get parity. With ten data packets and three repair
packets of similar size, parity adds about 30% to a full block, plus FEC headers.
The decoder remembers recently completed blocks so late parity cannot reconstruct
their data again. Direct duplicate packets still reach KCP for acknowledgment.

On receive, it:

- accepts FEC-wrapped KCP datagrams
- feeds normal data packets into KCP immediately
- tries to recover missing KCP datagrams from parity packets
- drops invalid FEC packets conservatively

When `fec` is disabled, the session envelope directly contains one KCP datagram.

#### Data flow direction

- Stream to UDP/KCP side: previous node -> `KcpClient` -> next node
- UDP/KCP side back to stream: next node -> `KcpClient` -> previous node

On the send side, `KcpClient` breaks the stream into KCP-friendly chunks and forwards the resulting packet traffic to the next node.

On the receive side, it feeds incoming packet payloads into KCP, drains completed KCP data, strips the 1-byte flag, and forwards reconstructed stream payload downstream to the previous node.

#### Close and timeout behavior

A local Finish requests an immediate flush of accepted data as soon as the
session is ready and the send window permits. The fixed deadline still applies
during the handshake. Allow time for data ACKs, any retransmissions and the
CLOSE exchange. An idle session with no KCP work sleeps until a keepalive,
receive timeout or new input.

On application Finish, the client detaches the application and clears its state. The runtime releases the line when all participants and lifetime holds have retired. The owned transport and stable session continue draining previously accepted KCP output for the negotiated interval `D = min(client setting, server setting)`.

The fixed send deadline starts at the first local Finish or peer CLOSE. Once preceding data is acknowledged, the sender queues CLOSE exactly once and waits for its KCP acknowledgment. A flush alone never confirms delivery. At the deadline, unacknowledged sending stops and is reported unconfirmed. Received traffic and handshake progress never extend that deadline. Finish before negotiation uses the local interval initially and can only shorten it after negotiation.

Peer CLOSE ends an open application after preceding inbound data. It cancels
writes still waiting to enter KCP. If the application has already closed,
its final queued writes still enter KCP before its own CLOSE. In either
case the driver fixes the drain deadline before acknowledging peer CLOSE.
It can acknowledge a duplicate without reopening the application or
extending retention.

A peer-only responder remains until first CLOSE receipt plus D. A locally acknowledged CLOSE at A retains an ACK-capable responder until A + D, including simultaneous close. Expired local sending preserves an earlier peer-ACK obligation. Retention is at most 2D from the first closing event: with defaults, at most 30 seconds to send and 60 seconds total. ACK-only retention uses a deadline timer and input-triggered ACK flushes, with expired PUSH output filtered before FEC.

Carrier Finish stops KCP immediately. A TCP adapter that has seen read EOF
can still write a reply already queued in WaterWall if the client received
the peer's ordered CLOSE and no outgoing application data remains. An
outstanding PING is harmless. Missing CLOSE, lost outgoing data or forced
carrier Abort causes the attached application to abort.

During ordinary operation, ping and receive-idle deadlines run from the
last valid session packet independently of the KCP update interval. Expiry
takes precedence if both are due. Fixed close deadlines govern closing.
Fatal protocol failure and process shutdown abort immediately. Worker
quiescence detaches timers. Worker Stop drains all owned transports without
waiting for graceful close. A KCP acknowledgment confirms transport receipt.
The remote application can still be waiting to read or store those bytes.
This protocol does not provide TCP half-close.

#### Backpressure behavior

Local KCP pressure stops new application writes at this node. WaterWall
queues in-flight writes until the backlog falls below the threshold.
Acknowledgements can reopen that input even while the carrier still
asks the producer to pause. If a closing application left writes in this
queue, its read hold can also clear early so ACKs can reach KCP.
KCP keeps pending replies for a paused reader. When the reader closes,
KCP discards replies still inside the protocol so ACKs can release the last
write. Earlier bytes queued at the TCP adapter can still drain.

The client combines its local KCP backlog pressure with carrier pressure before
notifying the previous application stream. The application remains paused while
either reason is active. Carrier Pause/Resume notifications, including repeats,
are relayed only when the local KCP hold is absent. Local pressure transitions
notify the application only while the carrier is not paused; neither reason can
release the other's hold. Application-side Pause/Resume controls reads on the
carrier. After local Finish or peer CLOSE starts closing and detaches the
application, the client releases that application's hold so the live carrier
can receive ACKs during the drain.

After admitting the complete input and settling KCP packet output, the node
compares queued and unacknowledged KCP segments with `kcp-send-buffer-limit`.
Crossing above the threshold sets the local hold; falling below it clears that
hold, and equality preserves its state. When the setting is `0`, the threshold
is derived from the current KCP windows. ACK-only input can clear the local hold
without another outgoing packet. The client records pressure before sending the
notification and stops sending notifications after application Finish.

The setting remains a soft segment-count threshold, not a hard memory or
admission limit. Ready KCP data, acknowledgements, retransmissions and due pings
continue while the application is paused. KCP windows, timers and the receive
timeout remain in force. Every payload still needs KCP/FEC processing, so the
node cannot bypass itself.

### Node Metadata

Source-backed metadata:

This node explicitly disables splice for the entire chain through
`kNodeFlagBlocksSplice`, even if `kNodeFlagSupportsSplice` is also set.

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `1` byte |
