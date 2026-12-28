<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/SpeedLimit.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/SpeedLimit.mdx, and all files must keep the same documentation version.
-->

# SpeedLimit Node

## Overview

`SpeedLimit` slows traffic down to a configured maximum rate.

It can be used in two broad styles:

- `pause` mode for stream-style chains such as TCP, where traffic should wait instead of being discarded
- `drop` mode for packet-style chains such as packet tunnels or UDP-style datagrams, where excess traffic may be thrown away

The node preserves the payload bytes, address and port. On a normal line, `pause` selects TCP and `drop` preserves the transport offer.

## Typical placement

### Work Mode

#### Stream shaping

Use `pause` mode when you want traffic to wait:

- `TcpListener <--> SpeedLimit <--> TcpConnector`
- `TcpListener <--> SpeedLimit <--> TlsClient <--> TcpConnector`

#### Packet dropping

Use `drop` mode when waiting is not the right behavior:

- `TunDevice <--> SpeedLimit <--> RawSocket`
- packet or UDP-datagram chains where dropping is acceptable

## Minimal practical example

The JSON below is a **node fragment**, not a complete config file.
`next-node` names the following configured stream node. This example uses
`pause` and gives each line its own bucket shared by upload and download.

### Configuration Example


#### Per connection stream limit

```json
{
  "name": "speed-limit",
  "type": "SpeedLimit",
  "settings": {
    "kilo-bytes-per-sec": 256,
    "limit-mode": "per-line",
    "work-mode": "pause"
  },
  "next": "next-node"
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen node name.

- `type` `(string)`
  Must be exactly `"SpeedLimit"`.

#### `settings`

`settings` must be a non-empty object.

### Required `settings` Fields

You must set exactly one speed field:

- `bytes-per-sec` `(number)`
- `kilo-bytes-per-sec` `(number)`
- `mega-bytes-per-sec` `(number)`

Only one of those three may appear at the same time.

You must also set:

- `limit-mode` `(string)`
- `work-mode` `(string)`

### `limit-mode`

- `per-connection`
- `per-line`

These mean the same thing.

Each Waterwall line gets its own token counter.

If you have two simultaneous lines and each line is limited to `1 MB/s`, together they may use about `2 MB/s`.

- `all-connections`
- `all-lines`

These also mean the same thing.

All lines through this tunnel instance share one token counter.

If the limit is `1 MB/s`, then all matching connections together share that `1 MB/s`.

- `per-worker`

Each worker thread gets its own shared counter.

If the limit is `1 MB/s` and Waterwall is running with `4` workers, the practical total cap can reach about `4 MB/s` overall, because each worker has its own `1 MB/s` bucket.

### `work-mode` Meanings

- `pause`

Use this for stream traffic where data should wait.

When a stream payload needs more credit, `SpeedLimit` retains it and
holds further input in that direction. WaterWall pauses the source and
queues in-flight input. A worker timer handles credit refill. WaterWall
wakes the writer when a blocked receiver becomes ready, even without
a new packet or a timer tick.

This is the right choice for TCP-style chains.

- `drop`

Use this for packet or datagram traffic where dropping is acceptable.

When the bucket is empty:

- the current payload chunk is discarded
- the tunnel does not queue it for later

This is the safer choice for packet tunnels and UDP-style traffic.

### Optional `settings` Fields

- `token-recharge-rate` `(integer)`
  Milliseconds between token recharges.

  Default: `10`

### How `token-recharge-rate` Works

This value is a time interval in milliseconds, not a bandwidth value.

Example:

- limit: `1000 bytes-per-sec`
- `token-recharge-rate`: `10`

Then the tunnel adds tokens every `10 ms`.

Smaller values:

- recharge more often
- usually feel smoother
- allow smaller bursts

Larger values:

- recharge less often
- can feel more bursty
- may release traffic in larger steps

## Usage and troubleshooting

### Additional rate examples

#### Global shared limit

```json
{
  "name": "global-speed-limit",
  "type": "SpeedLimit",
  "settings": {
    "mega-bytes-per-sec": 8,
    "limit-mode": "all-lines",
    "token-recharge-rate": 20,
    "work-mode": "pause"
  },
  "next": "next-node"
}
```

#### Packet drop limit

```json
{
  "name": "packet-speed-limit",
  "type": "SpeedLimit",
  "settings": {
    "bytes-per-sec": 500000,
    "limit-mode": "per-worker",
    "work-mode": "drop"
  },
  "next": "next-node"
}
```

### Notes And Caveats

- `pause` mode can temporarily hold extra data in memory while the sender waits.
- `drop` mode is usually the right choice for packet tunnels and UDP-style traffic.
- `per-worker` mode intentionally scales with worker count.
- `all-lines` mode is the best choice when you want one shared cap for the whole node.
- The limit is shared by both directions combined inside each selected bucket.
- In packet chains, Waterwall packet lines are worker-shared helper lines. Because of that, `per-line` on a packet line behaves like a worker-local shared bucket, not a separate limit for each packet flow.

## Implementation details

### What It Does

- Applies rate limit to payload crossing the tunnel
- Uses a token bucket, so traffic is released again as tokens refill over time
- Can keep a separate limit per line, one shared limit for the whole tunnel, or one shared limit per worker
- In `pause` work mode, buffers excess stream data and resumes later
- In `drop` work mode, discards whole payload chunks when there are not enough tokens

The configured limit applies to both directions combined for the selected bucket.

That means if one bucket is limited to `1 MB/s`, upload and download through that same bucket together share that `1 MB/s`.

### Detailed Behavior

#### In `pause` mode

For stream traffic, `SpeedLimit` may release only part of a large queued buffer, then keep the rest queued until later.

This helps preserve ordering while still shaping the average speed.

WaterWall combines the local stream hold with the consumer's hold
and releases the source once both have cleared.

#### In `drop` mode

For packet-style traffic, `SpeedLimit` makes a whole-payload decision.

If there are not enough tokens for that packet or datagram chunk, it drops that chunk instead of sending part of it.

#### Lifecycle behavior

- per-line state is created only during upstream `Init`
- downstream `Init` is forbidden and terminates the process through `abortProgramNow(1)`; downstream payload remains supported after upstream initialization
- `SpeedLimit` must not intervene between `Bridge` and `ReverseClient`; those nodes must be directly adjacent when connected in that topology
- `required_padding_left` is `0`, because this tunnel does not prepend protocol bytes

On normal lines, `pause` mode selects TCP from the destination offer at Init.
Use `drop` mode for UDP datagrams.

On worker packet lines, `pause` waits for enough tokens to send the whole packet.
The bucket holds one second of credit. A packet larger than that capacity is dropped
immediately, so later packets can progress. For this drop the sampled warning gives
the packet size (`sample_payload_bytes`) and maximum bucket credit (`max_credit_bytes`).
Waiting longer cannot make the packet fit. If the queue is full, only the arriving
packet is dropped. If its drain timer fails, the affected direction discards its
queue and releases its local pause. The worker packet line and the opposite queue
remain available. The retained charge includes the saved routing information
for each waiting packet. Packet Finish discards both queues, forwards in its
received direction and preserves the worker packet line.

In stream `pause` mode, orderly `Finish` submits accepted bytes to
the open receiver in FIFO order. This can release up to 16 MiB without
waiting for rate credit or for a consumer hold to clear. Blocked output stays ahead
of onward `Finish` in WaterWall even after this node releases its local
state. Loss of required stream output or expiry of the closing deadline
aborts the line.

After `UdpOverTcpClient` this rule applies to the framed TCP stream. After
`UdpOverTcpServer` the UDP output uses `drop` mode.

### Splice support and bounded retention

Each direction has a separate FIFO bounded by 16 MiB of logical payload, 32 MiB of
retained buffer capacity charge. Empty buffers still consume charge. Admission refusal closes the affected TCP connection
and releases both queues. Loss of required bytes for a live receiver aborts the line.

When a stream reader leaves permanently, SpeedLimit discards its pending
replies without waiting for more credit. It releases any hold caused by
those replies so earlier writes in the other direction can finish.

A normal stream can retain one accepted input per direction, including
any prepared slice and its suffix. Further arrivals wait in WaterWall's
separate line queue. The writer waits without polling while the consumer
is paused or the next receiver lacks capacity. The source resumes after
the final handoff, replay and release of consumer pressure. A capacity
stall during replay keeps the same source hold. Timer creation or reset failure aborts the stream and
releases both queues.

Rate credit uses elapsed monotonic time. Normal-line output reserves
credit before submission. Canceled delivery returns the reservation
to its bucket up to capacity, including a shared bucket whose sender
has already retired. Stream handoffs from the FIFO use at most 1 MiB.

The node advertises `kNodeFlagSupportsSplice`. Whole-buffer forwarding and queued
payloads preserve private pipes. In `pause` mode, partial grants use `sbufMoveRangeTo()`
to move exactly the granted bytes into an independent pipe, with ordinary fallback
if pipe allocation or transfer cannot complete. The older remainder stays ahead of
nested input. Token accounting includes resident prefixes and pipe bodies. `drop`
mode makes its whole-buffer decision without reading payload bytes.

Splice I/O still requires support throughout the finalized stream chain. Packet
chains and unsupported platforms use ordinary buffers.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerSameAsNext`, with `kNodeLayer3` and `kNodeLayer4Stream` in `pause` mode |
| `layer_group_next_node` | `kNodeLayerSameAsPrev`, with `kNodeLayer3` and `kNodeLayer4Stream` in `pause` mode |
| `required_padding_left` | `0` bytes |
