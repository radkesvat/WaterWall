<!--
Documentation version: 158
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/KcpServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/KcpServer.mdx, and all files must keep the same documentation version.
-->

# KcpServer Node

## Overview

`KcpServer` is the server-side peer of `KcpClient`. It receives UDP-style packet traffic carrying KCP data, reconstructs the original byte stream, and forwards that stream to the next node.

In practice, this node is used together with `KcpClient` on the other side of the packet path.

The server selects UDP from the incoming carrier offer before initializing
the association. Its separate application line offers TCP.

## Typical placement

A common layout is:

- a UDP-capable tunnel or transport before `KcpServer`
- `KcpServer`
- one or more stream-facing service nodes after it

It should usually sit opposite `KcpClient`.

## Minimal practical example

Define the neighboring nodes referenced by this fragment in the surrounding configuration.

### Configuration Example

```json
{
  "name": "kcp-server",
  "type": "KcpServer",
  "settings": {
    "fec": false
  },
  "next": "service-stream-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"KcpServer"`.

- `next` `(string)`
  The next node that should receive the reconstructed stream.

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

- `KcpServer` is intended to be paired with `KcpClient`.
- FEC must be enabled on both peers with matching shard settings.
- The previous node should preserve packet boundaries.
- Service Init travels upstream after a matching CONFIRM and local READY admission. Each service reports readiness downstream to its carrier.
- Worker shutdown cancels timers and drains every owned service/session immediately.

## Implementation details

### What It Does

- Accepts packet payload from the previous node.
- Feeds those packets into KCP.
- Reconstructs a TCP-like stream from the KCP session.
- Forwards the reconstructed stream to the next node.
- Accepts downstream stream replies, re-encodes them into KCP, and sends them back as packets.
- Uses internal ping and close frames to maintain the session.

This node expects the previous side of the chain to provide packet-preserving transport.

### Detailed Behavior

#### KCP transport model

Incoming Init initializes the borrowed UDP carrier only. A HELLO, CHALLENGE,
CONFIRM, READY exchange with independent 128-bit nonces establishes each session.
After a matching CONFIRM, the server submits READY on the carrier.
Local acceptance, including queueing, allows one service Init. If the
server cannot build or submit READY, no service opens. Each
session owns a distinct service line while its KCP/FEC state survives separately
from that line.

Every datagram has a 40-byte explicitly serialized session envelope: magic
`WWKC`, kind, zero reserved byte, two-byte network-order body length, 16-byte
client nonce and 16-byte server nonce. Kinds are HELLO `1`, CHALLENGE `2`, CONFIRM
`3`, READY `4`, KCP `5`, and FEC `6`. Handshake bodies contain the four-byte
network-order close interval, data/parity shard counts and two zero reserved
bytes. Both nonces are validated before KCP or FEC input; unknown sessions cannot
open a service. These nonces identify sessions; they add no encryption or authentication.

The client retries its current handshake request every 250 ms until its original
`no-recv-timeout-ms` deadline. A carrier admits one pending challenge with a fixed
expiry and at most 64 established sessions, including draining and ACK-retention
sessions. At capacity, new admission is refused without truncating existing retention;
client retries remain bounded by their original deadline. Reusing a UDP endpoint creates fresh
session/service identities while old sessions can continue acknowledging retries.
This per-carrier cap is not a process-wide KCP/FEC heap budget.

Incoming KCP records carry a one-byte internal frame flag. Replies are chunked,
framed and sent through KCP toward the previous side. Each service
reports its first Est downstream to the carrier. Service data can follow a
queued Init and does not wait for Est. KCP/FEC callbacks stage
output before neighboring tunnels run. KCP processes any input held in its
internal queue in order.

#### Internal frame flags

Inside the KCP payload, this tunnel uses:

- `0x00`: data
- `0xF0`: ping
- `0xFF`: close

Data frames carry stream bytes after the flag byte.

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

The 20-byte IPv4, 8-byte UDP and 40-byte session-envelope allowances are fixed. The 64,000-byte decimal cap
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

When `fec` is enabled, the server expects the previous side to carry FEC-wrapped KCP packets that match the configured shard counts.

On receive, it:

- feeds direct data shards into KCP immediately
- tries to reconstruct missing KCP datagrams from parity shards
- ignores invalid FEC packets conservatively

The sender emits data immediately and generates parity only when a block fills.
A short final block may never get parity. With ten data packets and three repair
packets of similar size, parity adds about 30% to a full block, plus FEC headers.
The decoder remembers recently completed blocks so late parity cannot reconstruct
their data again. Direct duplicate packets still reach KCP for acknowledgment.

When `fec` is disabled, each session envelope carries one KCP packet directly.

#### Data flow direction

- Packet side to stream side: previous node -> `KcpServer` -> next node
- Stream replies back to packet side: next node -> `KcpServer` -> previous node

Incoming KCP data frames are decoded and forwarded to the next node as stream payload.

Outgoing stream payload is split into KCP-friendly chunks, tagged as data frames, and sent back through the previous side.

#### Close and timeout behavior

A local Finish requests an immediate flush of accepted data as soon as the
session is ready and the send window permits. The fixed deadline still applies
during the handshake. Allow time for data ACKs, any retransmissions and the
CLOSE exchange. An idle session with no KCP work sleeps until a keepalive,
receive timeout or new input.

On service Finish, the server detaches the service and clears its state.
The independent session keeps accepted output. From that first closing event,
the session has one fixed negotiated interval D to acknowledge earlier data,
then enqueue CLOSE once and wait for KCP acknowledgment of CLOSE itself. A flush
alone never confirms close. Timeout settles sending as unconfirmed.

Peer CLOSE ends an open service after preceding inbound data. It cancels
writes still waiting to enter KCP. If the service has already closed, its
final queued writes still enter KCP before its own CLOSE. In either case
the driver fixes the drain deadline before acknowledging peer CLOSE.
Receive state remains available for duplicate CLOSE acknowledgments after application
EOF. A peer-only responder remains for D after first CLOSE receipt. When our
CLOSE is acknowledged at A, receive state remains until A + D; a later peer CLOSE
does not extend it. An expired local sender preserves any earlier peer-ACK
obligation while suppressing further application/CLOSE PUSH output.

With the default, sending gets at most 30 seconds and ACK-capable state can
remain for up to 60 seconds from the first closing event. A KCP acknowledgment
confirms transport receipt. The remote application can still be waiting to
read or store those bytes. This protocol does not provide TCP half-close.

Carrier Finish stops every KCP session on that carrier immediately. A TCP
adapter that has seen read EOF can still write data already queued in
WaterWall if its session received the peer's ordered CLOSE and no outgoing
service data remains. An outstanding PING is harmless. Missing CLOSE or lost
outgoing data causes that service to abort. Forced carrier Abort stops all
attached services. Fatal protocol failure and shutdown abort immediately.
Shutdown never waits for graceful-close deadlines.

Normal sessions schedule ping and receive expiry from the last valid reception,
independently of the KCP update interval. Expiry takes precedence if both are
due. Closing sessions use their fixed close deadlines. Invalid or unrelated
packets refresh no session deadline. Once no session or pending challenge needs
a carrier, local state is cleared and the UDP owner receives Finish. Closing one
session preserves a carrier still needed by another.

#### Backpressure behavior

Local KCP pressure stops new service writes at this node. WaterWall
queues in-flight writes until the backlog falls below the threshold.
Acknowledgements can reopen that input even while the carrier still
asks the producer to pause. If a closing application left writes in this
queue, its read hold can also clear early so ACKs can reach KCP.
KCP keeps pending replies for a paused reader. When the reader closes,
KCP discards replies still inside the protocol so ACKs can release the last
write. Earlier bytes queued at the TCP adapter can still drain.

The server combines each session's local KCP backlog pressure with the shared
carrier's pressure before notifying that session's next-side service stream.
The service remains paused while either reason is active. During ordinary
operation, carrier Pause/Resume notifications, including repeats, are relayed to
a service only when its local KCP hold is absent. Local pressure transitions
notify that service only while the carrier is not paused; neither reason can
release the other's hold.
If either hold is active when the server submits service Init, it submits
the missing Pause next. Each service receives the shared signals in order.
A Resume submitted during Init follows any earlier Pause.

In the other direction, each service's latest Pause/Resume controls its own
hold on carrier reads. Repeated Pause leaves a single hold for that service,
and the carrier receives Resume only when every service hold is clear. On
service Finish or peer CLOSE, the session enters closing, retires its service
and releases that service's hold so the live carrier can receive ACKs for the
drain. A session that terminates independently also releases its hold if the
carrier survives.

After an admitted stream payload is encoded and KCP output settles, queued and
unacknowledged KCP segments above `kcp-send-buffer-limit` set that session's local
hold. Falling below the threshold clears the hold, and equality preserves its
state. ACK-only input can clear the local hold without producing another packet.
When the setting is `0`, the threshold comes from the current KCP windows. State
is recorded before notification, and no notification targets a finished service.

The setting remains a soft segment-count threshold, not a hard memory or
admission limit. Ready KCP data, acknowledgements, retransmissions and due pings
continue while a service is paused. KCP windows, timers and the receive timeout
remain in force. Every payload still needs KCP and optional FEC processing, so
the node cannot bypass itself after setup.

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
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `1` byte |
