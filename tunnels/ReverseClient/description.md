<!--
Documentation version: 157
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ReverseClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ReverseClient.mdx, and all files must keep the same documentation version.
-->

# ReverseClient Node

## Overview

`ReverseClient` opens spare outbound connections to `ReverseServer`.
When the server assigns a user to a spare, the client initializes the
local destination through Bridge and forwards data in both directions.

Each spare uses one outbound line. The client creates the local line on
activation. It selects TCP on each line before starting that branch.

## Typical placement

A common setup is:

- `ReverseClient` on the machine that cannot accept direct inbound traffic
- a `Bridge` immediately before `ReverseClient` to attach the reverse side to another local chain segment
- some outbound transport after it, such as TCP/TLS/HTTP tunnels, leading to the remote side
- `ReverseServer` on the reachable side of that transport
- a paired `Bridge` immediately after `ReverseServer` to attach the reverse side to the service-facing chain

`ReverseClient` expects the next side of the chain to be able to create and carry outbound connections to the remote `ReverseServer`. The local-facing side connects through the directly adjacent `Bridge` and its pair.


### Required Chain Adjacency

Place `Bridge` immediately before `ReverseClient`: `Bridge -> ReverseClient`.
Do not put any node between them. On the server side, place `Bridge` immediately
after `ReverseServer`: `ReverseServer -> Bridge`, also with no intervening nodes.

Each reverse node checks its adjacent Bridge and the usable branch on
the paired Bridge at startup. Put transport or processing nodes outside
these two gaps. The outbound path after `ReverseClient` can still contain
the transport nodes shown in its placement diagram.


## Minimal practical example

The JSON below is a **node fragment**, not a complete config file.
Configure the paired Bridges and matching remote reverse node as shown above;
replace `shared-secret` and the named transport/service nodes for your deployment.

### Configuration Example

```json
{
  "name": "reverse-client",
  "type": "ReverseClient",
  "settings": {
    "minimum-unused": 4,
    "unused-timeout-ms": 30000,
    "reverse-secret-length": 640,
    "reverse-secret": "shared-secret"
  },
  "next": "outbound-chain-node"
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"ReverseClient"`.

- `next` `(string)`
  The next node used to create the outbound reverse connections.

#### `settings`

The implementation works with an empty `settings` object. Optional fields tune
the spare connection pool and the reverse-link handshake signature.

### Optional `settings` Fields

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `minimum-unused` | integer | `4` | Target number of spare links **per worker**, including links still connecting. |
| `unused-timeout-ms` | integer | `30000` | Base lifetime of a spare in milliseconds, measured from opening. Each lifetime varies by up to 15% in either direction. |
| `reverse-secret-length` | integer | `640` | Length of the reverse-link handshake. Must be in `1..1024`. |
| `reverse-secret` | ASCII string | unset | XORs the default handshake bytes with this secret, repeated over the handshake length. Must be non-empty ASCII when set. |

`minimum-unused` and `unused-timeout-ms` accept JSON integers from `1`
through `2147483647`. Omit a setting to use its default. For example, `4`
is valid. Values such as `"4"`, `4.5`, `4e0` and `true` fail validation.

`ReverseClient`, `ReverseServer`, and any `SniffRouter` reverse detector in
front of them must use the same `reverse-secret-length` and `reverse-secret`.

## Usage and troubleshooting

### Notes And Caveats

- `reverse-secret-length` and `reverse-secret` must match the peer
  `ReverseServer` and any `SniffRouter` reverse detector in front of it.
- With eight workers, the default target is 32 spare streams in total.
  Without Mux each normally uses its own transport connection. With Mux
  several streams can share a parent. Allow capacity for active users too.
- A higher target helps absorb bursts while replacement links open. It
  also increases idle resource use and the number of links to replace.
- Set `unused-timeout-ms` long enough for connection setup and activation.
  A short deadline can cause repeated failures before a link becomes usable.

## Implementation details

### What It Does

- Pre-creates outbound reverse connections through the next node.
- Tracks connecting and unused links against each worker's target.
- Sends an internal handshake on each spare connection.
- Waits for `ReverseServer` to assign a link with an activation prefix.
- Once assigned, opens a line at the paired service Bridge and forwards payload in both directions.
- Replenishes the spare pool on activation and healthy expiry, with backoff after failures.

After activation, `ReverseClient` owns both lines. Each starts upstream.
The client sends returning data upstream on the other line and holds the
corresponding source while its consumer is paused.

### Detailed Behavior

#### Startup behavior

At startup, each worker counts queued opens, connecting links and
established unused links toward its own `minimum-unused` target. During
normal refill, up to four opens can be queued or connecting per worker at
once. All four can start before the worker learns of a rejection. As they
complete, the worker can start more to reach its target.
Activation removes the link from the spare pool and triggers refill.

If an opening fails or a link closes before activation, the worker backs
off to avoid constant retries. After outstanding opens settle, it tries
one link at a time. The base delay starts at 500 ms and doubles after each
retry up to 30 seconds. Each delay varies by up to 25% around its base.
Successful activation or normal expiry of a healthy spare restores normal
refill. Est alone does not reset the delay.

#### How a reverse connection is created

`ReverseClient` opens a transport line through the next node for each spare.
The spare keeps only this line while connecting, waiting for assignment
or receiving a partial activation prefix.

After outbound `Init`, the client sends one handshake as soon as the
transport can accept it, without waiting for `Est`. The client checks
flow control first. A hold delays the handshake until the consumer is
ready. A blocked receiver must reopen its input. Closing the link
cancels the pending handshake. The client closes a link if it receives
nonempty input before handing the handshake to the next node.

The default handshake contains 640 bytes of `0xFF`. If `reverse-secret` is
configured, each byte is XORed with the corresponding byte of the repeated
secret. `ReverseServer` uses the same settings to recognize spare links.

#### When a spare connection becomes active

The client waits for the complete one-time activation prefix from
`ReverseServer`. Its four-byte big-endian length includes the header and
must be in `4..65536`. Only the server configures the size range.
WaterWall holds a split header until all four bytes arrive. The client
skips padding as it arrives. An invalid length or a connection ending
mid-prefix fails activation. Fragments share the original spare deadline.

Once the prefix is complete and any accompanying application bytes fit
the replay limits, the client removes the spare deadline and creates the
local line. It marks the link active, requests a replacement and initializes
the destination through the paired service Bridge. The destination can
send a greeting before the user writes anything. Only application bytes
reach the destination, including bytes received alongside the prefix.

During destination Init and initial replay, `ReverseClient` queues new input
behind the initial body. Together these buffers can retain 2 MiB of payload
and 8 MiB of queue charge. Across all turns of that replay, `ReverseClient`
also accepts at most 2 MiB and 1,024 deliveries of additional input, even
as earlier buffers leave its queue. Empty input consumes no entries.
Overflow closes the pair. Once replay ends, application data flows directly
without further activation headers or these backlog limits.

#### Data flow direction

After pairing:

- Local side to remote side: service Bridge → `ReverseClient` → peer transport
- Remote side to local side: peer transport → `ReverseClient` → service Bridge

When the destination opens, the client checks whether the transport can
accept replies. Replay sends a large body in ordered pieces, targeting
1 MiB plus framing. Each piece waits for a writable destination and the
previous delivery to settle. Additional queued input holds the
transport until the backlog empties and destination pressure clears.
The client continues to map both directions for the life of the pair.

#### Connection lifecycle and replenishment

An orderly close on one line starts closure of the other line. If the
transport finishes with application bytes still waiting for activation
replay, the worker keeps the pair registered until the destination receives
those bytes in order.
WaterWall propagates `Finish` after delivery. The drain has 30 seconds
from submission of the transport `Finish`. Destination loss or shutdown
cancels the remainder. If the deadline expires or the timer cannot start,
the client aborts the destination line.

Retiring the pair updates counters and clears any spare deadline.
Activation already requested a replacement, so closing an active pair
does not by itself create another spare. At shutdown each worker cancels
retries, settles queued opens and closes its remaining pairs.

#### Spare lifetime

The client starts the `unused-timeout-ms` clock when it opens a link.
It varies each deadline by up to 15% to spread out replacements. With the
default, the selected lifetime is 25.5 to 34.5 seconds. The idle sweep may
run later. The same deadline covers connection setup, a paused handshake
and an incomplete activation prefix. Active links have no spare deadline.

A spare expires normally when its write path is still open after Est
and handshake handoff and no activation bytes have arrived. A closed
write path, incomplete setup or a partial activation counts as a failure.

#### Establishment semantics

A connecting reverse link enters the unused pool when the next node reports Est.
Activation can also arrive during or after the handshake send, before Est.
Completing it moves the link directly from connecting to active.
An unused or active link ignores late or repeated Est. The counters stay
unchanged and the worker opens no additional spare.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |

### Splice support

The reverse handshake is generated in ordinary memory. Activation parsing consumes
only the prefix bytes through representation-aware helpers; an accompanying
application body can retain its private pipe. Ready application payloads pass
through unchanged in both directions. Nested startup input retains its ordinary
or private-pipe representation in FIFO order. Closing during destination Init settles
retained application bytes exactly once. Both reverse nodes support eligible
splice chains; keep the direct Bridge -> ReverseClient adjacency.

Ordinary fallback buffers remain accepted. Splice requires a supported Linux build, `misc.splice` enabled, no packet nodes, and support from every node in the finalized chain, including all branches and private helpers. The capability flag does not bypass these checks. No performance improvement is promised without measurement.
