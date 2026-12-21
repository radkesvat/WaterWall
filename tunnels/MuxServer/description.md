<!--
Documentation version: 163
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/MuxServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/MuxServer.mdx, and all files must keep the same documentation version.
-->

# MuxServer Node

## Overview

`MuxServer` is the server-side peer of `MuxClient`. It receives one shared parent transport line carrying framed MUX traffic, creates child lines on demand when `Open` frames arrive, and forwards each child stream to the next node as if it were a normal independent line.

In practice, this node is used together with `MuxClient` on the other side of the transport.

### What It Does

- Accepts a parent transport line carrying MUX frames.
- Parses the internal MUX frame format.
- Creates one child line per logical stream requested by `MuxClient`.
- Forwards each child line to the next node.
- Wraps downstream replies from child lines back into MUX frames.
- Propagates per-child `pause`, `resume`, and `finish` events.

This node does not create a transport by itself. It expects its previous side to already provide the shared connection that carries MUX traffic.

The server selects TCP from the incoming parent line’s destination offer.
Each new child line offers TCP before its service branch starts.

## Typical placement

A common layout is:

- a transport-facing node before `MuxServer`
- `MuxServer`
- one or more service-facing nodes after it

`MuxServer` should usually sit opposite a `MuxClient` that is sending the framed traffic.

## Minimal practical example

This fragment uses Reactive Mux by default. Define its neighbors and
select the same [flow control](#flow-control) on the other endpoint.

Feed this fragment from the reliable byte stream coming from MuxClient and define `service-side-node` for each decoded child. Empty settings use the defaults; child limits and parent buffering can be selected below.

```json
{
  "name": "mux-server",
  "type": "MuxServer",
  "settings": {},
  "next": "service-side-node"
}
```

See [Configuration](#configuration) for defaults and conditional requirements,
[paired TCP examples](../MuxClient/description.md#paired-tcp-examples) for runnable configurations and
[Usage and troubleshooting](#usage-and-troubleshooting) for diagnostics.

## Configuration

### Flow control

Set `settings.flow-control` on both `MuxClient` and `MuxServer`. Use the exact
lowercase string `"reactive"` or `"credit"`. The default is **Reactive Mux**
when both selectors are absent. A different case, unknown name, number,
boolean or null is invalid. Supply each selector and `adaptive-window` at
most once.

**Both ends of each parent must select the same protocol.** A mismatch
closes that carrier. Mux never negotiates a protocol switch, falls back
automatically or replays a child. To test another protocol, use a separate
matched pair and move new connections there while existing parents drain.
The client's parent selection mode is independent of this choice.

#### Wire version

`wire-version` remains a compatible integer selector. Prefer `flow-control`
in new settings. Either field alone selects the protocol. When both are
present they must agree.

| Protocol | `flow-control` | Equivalent `wire-version` |
| --- | --- | --- |
| Reactive Mux | `"reactive"` | `1` |
| Credit Mux | `"credit"` | `2` |

For example, `"flow-control": "credit"` and `"wire-version": 2` agree.
Combining `"credit"` with `1` fails at startup. The strings `"1"` and `"2"`
and decimal spellings such as `2.0` are invalid for `wire-version`.

See the [protocol comparison](../MuxClient/description.md#choosing-a-protocol)
and [complete client and server configurations](../MuxClient/description.md#paired-tcp-examples).
Choose for the final consumers. Reactive Mux suits predictable, fast
destinations when measured buffer headroom covers the feedback delay.
Credit Mux adds accounting and control traffic to bound outstanding data
when destinations vary. Validate throughput and isolation on the intended
path before deploying either choice.

### RAM profile defaults

Both Mux protocols use the local `misc.ram-profile` for the defaults below.
Choose `minimal` or `ultralow` for S1, `client` for M1, `client-larger` for M2
or `server` for L2 (the default). Numeric profiles `2` and `5` select S2 and L1.
Each explicit node setting overrides only its own default.

The table shows buffer sizes in **MiB** and child counts as integers.
Enter sizes in JSON as whole bytes. For example, 0.25 MiB is `262144` bytes.

| Setting | S1 | S2 | M1 | M2 | L1 | L2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `max-children` | 128 | 512 | 1024 | 2048 | 4096 | 10000 |
| `child-buffer-limit` | 4 | 8 | 16 | 32 | 64 | 128 |
| `parent-buffer-limit` | 8 | 32 | 64 | 128 | 256 | 512 |
| `parent-write-buffer-limit` | 4 | 16 | 32 | 64 | 128 | 512 |
| `parent-write-buffer-pause-threshold` | 1 | 4 | 8 | 16 | 32 | 128 |
| `parent-write-buffer-resume-threshold` | 0.25 | 1 | 2 | 4 | 4 | 4 |
| `detached-buffer-limit` | 2 | 8 | 16 | 32 | 128 | 256 |
| `detached-child-limit` | 4096 | 5677 | 7258 | 8838 | 10419 | 12000 |

Each parent has its own receive and write budgets. Detached limits apply
per worker of this node. Storage is allocated on demand, so allow for all
active parents, detached queues and other nodes when sizing process memory.

Credit Mux derives its receive offer from the child and parent receive
budgets, `max-children` and buffer padding. The two endpoints can use
different profiles. A smaller receive budget limits the peer's sender
even when that sender enables `adaptive-window`.

### Node memory budget

Set `settings.memory-budget` to limit the buffer capacity reserved across
**all workers of this node**. Omit it to leave the limit disabled on any RAM
profile. The setting works independently on either end of Reactive Mux or
Credit Mux. It leaves the wire format and credit offer unchanged.

Supply the key once as a positive JSON integer in bytes, up to
`9223372036854775807`. Each parent reserves the sum of `parent-buffer-limit`
and `parent-write-buffer-limit` after profile defaults and overrides.
Startup fails if the receive limit is zero or the budget cannot cover one
parent.

With the `minimal` defaults, each parent reserves 8 MiB for incoming data
and 4 MiB for outgoing data.
Adding `"memory-budget": 16777216` allows one parent across the node and
leaves 4 MiB for queues retained from earlier parents. Two simultaneous
parents need at least 24 MiB.

If the remaining budget cannot cover another parent, MuxServer immediately
closes the incoming carrier. Existing parents keep their reservations through
cleanup. The separate child admission checks, including `memory-reserve` and
`max-live-children`, still apply to each new Open.

With this budget enabled, Reactive Mux closes a child if adding a buffer to
its queue would bring the total charge of all attached child queues on that
parent to `parent-buffer-limit` or higher. The combined check for those
queues and incoming data still runs after parsing.

After parent loss, paused queues and queues awaiting deferred delivery keep
their actual capacity charge until delivery or discard. This applies even
when both per-worker detached limits are disabled. Buffers are allocated on
demand. Budget separately for temporary processing, metadata, pools, other
nodes and the rest of the process when estimating peak memory.

### Credit Mux limits

Credit Mux exchanges a 24-byte preface before ordinary frames. Your receive
settings limit uploads. The peer's settings limit downloads. A small request can
use its protected 16 KiB even when other children have used all shared credit.
A larger first request waits for enough credit to send its first frame whole,
up to 1 MiB. A blocked destination leaves parent reads active.

- Both endpoints use the smaller `max-children`. If a client has attached
  more children during startup, it finishes excess unopened children.
  Closing sessions keep a slot until both peers confirm retirement. An idle
  slot reserves credit without allocating payload buffers.
- Use positive integers through `2147483647` for `child-buffer-limit`,
  `child-buffer-resume-threshold` and `parent-buffer-limit`. Startup checks
  the budgets with the actual padding. If they cannot cover the protected
  allowances and a full frame, lower `max-children` or increase the budgets.
  For example, increasing S1 to 256 slots without increasing its 8 MiB
  parent receive budget prevents Credit Mux from starting.
- Mux packs blocked input into ordinary buffers. Unsent output waits separately
  for each child before encoding. A paused carrier delays all children.
- A writer pauses as soon as it has unsent data. Each nonempty child payload
  must fit the staging limits of 8 MiB per child and 64 MiB per parent,
  measured by queue charge. A smaller `parent-write-buffer-limit` can
  reduce these limits after reserving space for encoding and controls.
  The minimum write budget is 2 MiB plus 2 KiB and three times the
  finalized padding. Excess input aborts that child.
- A Release (flag 7) reports cumulative bytes handed off or discarded. Reset
  (8) aborts one child. Done (9) confirms final retirement. The application
  line can finish while its independent session drains. After 30 seconds
  of closing, Mux aborts unfinished work. Missing confirmation after a
  further 10 seconds closes the parent.

Use bounded child-facing adapters such as `TcpListener` and `TcpConnector`.
A handoff to an adapter can precede the application's read. Account separately
for WIO write queues, kernel socket buffers and process memory.

### Adaptive sender window

To evaluate a smaller initial window for **downloads**, add
`"adaptive-window": true` to this node's Credit Mux settings. Only JSON
booleans are valid. The default `false` uses the peer's full per-child ceiling
in Credit Mux. Reactive Mux rejects `true`. Each sender chooses independently.
The preface and receive limits stay the same.

Each child starts at 4 MiB, bounded by the peer's protected allowance and
per-child ceiling. When outstanding data reaches half the target, the sender
marks the current byte offset. If the window fills, demand continues and
Release reaches that offset within one second, the target doubles up to the
ceiling. A peer FlowPause cancels the sample. Two distinct pauses without
a successful round halve the target, down to its starting value. After 30
seconds idle with all data released, the next burst starts over. Lower
targets affect future sends only.

To compare with the fixed window, enable `log-main-line-stats` on the sender.
The `pressure stats` field `peak-window-bytes` records the largest target used
when committing Data on this parent. It stays zero for Reactive Mux. Check queued
bytes and throughput separately, especially on high-delay paths.

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"MuxServer"`.

- `next` `(string)`
  The next node that should receive the logical child lines created by this tunnel.

#### `settings`

There are no required tunnel-specific settings in the current implementation.

#### Parent keepalive replies

`keepalive` is an optional boolean setting, default `true`. MuxServer answers
complete empty Pings with empty Pongs carrying the same 32-bit token in the CID
field. These parent controls never create or look up children, or refresh child
idle deadlines. MuxServer starts no probes or health timer. Set the probe interval
and tolerance on MuxClient (defaults: 15000 ms and 45000 ms).

`"keepalive": false` consumes these controls without sending replies. MuxClient
requires a matching Pong to confirm support before enforcing timeouts, so a
disabled responder does not cause repeated replacements. Pongs wait during parent
output Pause. In Reactive Mux they share the ordinary FIFO and its write limit.
Credit Mux reserves room for control traffic. A nonempty Ping closes its
parent through normal protocol-error cleanup.

#### Parent write buffering

In Reactive Mux, each parent has a lazy FIFO of encoded outgoing buffers shared by
its children. The pause and resume thresholds below apply to this encoded
FIFO. [Credit Mux](#credit-mux-limits) validates the same settings and uses the
hard limit to bound staging. It applies pressure to each writer individually.
Both protocols measure **queue-capacity charge in bytes** using
`sizeof(sbuf_t) + sbufGetTotalCapacity(buf) + kSbufAllocationAlignment`.
Ordinary capacity is resident allocation; splice capacity is logical geometry.
Padding is included once. Kernel pipe capacity and control storage are not added;
this is not a physical memory, descriptor, or RSS limit.

| Setting | Default | Meaning |
| --- | --- | --- |
| `parent-write-buffer-pause-threshold` | By `ram-profile` | Pause attached child producers when retained charge reaches this value. |
| `parent-write-buffer-resume-threshold` | By `ram-profile` | Release parent pressure at or below this charge while transport is writable. |
| `parent-write-buffer-limit` | By `ram-profile` | Maximum retained charge for each parent; equality is allowed. |

Pause and hard limits must be integers in `[1, INT_MAX]`; resume accepts
`[0, INT_MAX]`. The effective tuple must satisfy `0 <= resume < pause < hard`.
Overriding the hard limit leaves both thresholds at their profile defaults
unless you also set them. A resume threshold of `0` requires an empty
outgoing queue before release. Transport must be writable in every case. Booleans,
strings, null, fractions, negatives and out-of-range values reject startup. Invalid
combinations report all three effective values without clamping. For example,
inside `settings` (explicitly selects a 1.5 MiB resume threshold):

```json
{
  "parent-write-buffer-pause-threshold": 2097152,
  "parent-write-buffer-resume-threshold": 1572864,
  "parent-write-buffer-limit": 4194304
}
```

The Reactive Mux gate counts retained capacity, padding, the buffer header
and alignment. It waits for the last transport handoff and any queued Pause
before resuming writers or taking the next frame. Resumed output follows
existing frames and complete split batches. A new Pause stops this pass.
Writers keep their places for later release. The worker reconciles startup
holds after Init and Est feedback. Peer FlowPause and terminal close remain
independent reasons to stop a source.

One carrier read can contain many frames. Reactive Mux submits up to 64
fresh chunks and 4 MiB of buffer charge across lines. Each child also
needs room in its own delivery direction. Mux retains any remaining
bytes in that child's queue, allocated on first use. A local Pause requests `FlowPause`
immediately for an open stream. If startup or dispatch delays a writable
child, reaching `child-buffer-resume-threshold` in its decoded queue also
requests `FlowPause` for that `cid`. The worker drains that queue in order
and requests `FlowResume` once the child is writable, the previous
handoff has settled and queued payload falls below the threshold.
A blocked receiver can delay its own delivery while siblings keep
making progress. Credit Mux also waits for delivery and pressure
feedback before returning credit.

Reactive Mux releases local writer holds when the transport is writable
and the queue charge is at or below the resume threshold. Data already
admitted can still reach a paused child. If receive queues fill, Mux can
close individual children or the affected parent.

With `log-main-line-stats`, five-second samples include
`parent-output-queued-bytes`, `parent-output-queue-charge`,
`parent-output-queue-items`, `parent-transport-paused`,
`parent-sources-throttled`, `children-parent-write-paused`,
`children-peer-flow-paused`, `parent-output-throttle-ms`, and
`parent-output-last-throttle-ms`, plus the three effective settings.
`children-parent-write-paused` counts individual writer and aggregate holds.
It can be nonzero while `parent-sources-throttled` is false. That boolean and
its current/last throttle durations describe only the aggregate pause-all latch.
Throttle durations use the owner's 64-bit monotonic clock; current duration is
zero outside a throttle episode. `parent-child-queue-charge` and
`parent-input-queue-charge` describe incoming storage. Logging remains optional
and has no role in flow-control progress.

Use `wire-session-count` to see occupied slots. In Reactive Mux it matches
`children-count`. In Credit Mux it includes closing records, and
`childs-read-paused` includes writers waiting for wire credit.
`pressure stats` reports peak child and FIFO usage in bytes, charge and
entries. The `pending-controls` field counts queued control entries in
Reactive Mux and CIDs awaiting feedback in Credit Mux.

For Credit Mux, check `staged-bytes` and `staged-charge` for unsent output
even when the encoded FIFO is empty. `canceled-bytes` counts uncommitted
bytes discarded, and `credit-blocked-us` sums time across children, so
simultaneous waits can exceed elapsed time.

Debug logs include direction, parent generation, child ID and pause sequence.
Generations are local to each instance and worker. Identify the same carrier
at both ends before comparing byte offsets.

These settings apply independently to every parent of this node. They are separate
from `parent-buffer-limit`, which bounds incoming assembly plus attached child queues.

### Optional `settings` Fields

- [`flow-control`](#flow-control) (string, default `"reactive"`)
  Select `"reactive"` or `"credit"` on both ends.

- [`wire-version`](#wire-version) (integer, optional)
  Equivalent numeric selector. If supplied, it must agree with `flow-control`.

- [`adaptive-window`](#adaptive-sender-window) (boolean, default `false`)
  Enable adaptive downloads with Credit Mux.

- `child-buffer-limit` `(integer, bytes, optional)`
  Maximum queue-capacity charge per paused child line before `MuxServer` closes that child stream.
  Ordinary entries charge actual capacity (including padding), the buffer header, and alignment overhead.
  Splice entries charge logical sbuf capacity plus sbuf/alignment overhead, including reserved padding once.

  The default follows `misc.ram-profile`.

- `child-buffer-resume-threshold` `(integer, bytes, optional)`
  Logical queued-payload low-water mark for sending `FlowResume` after the local child becomes writable. The frame is
  sent once the sum of queued application payload bytes falls below this value, allowing the peer to restart before
  the queue is completely empty. It must be greater than `0`; its configured numeric value is capped to
  `child-buffer-limit`.

  Default: `524288` (`512 KiB`). Raising it resumes the peer earlier and may reduce high-RTT throughput gaps, at the
  cost of weaker hysteresis and potentially more pause/resume cycling.

  The resume threshold uses logical payload bytes. Queue-capacity charge is used by the hard retention budgets.

- [`memory-budget`](#node-memory-budget) (integer, bytes, disabled by default)
  Total buffer capacity reserved across this node's parents and workers,
  including queues retained after parent loss.

- `parent-buffer-limit` `(integer, bytes, optional)`
  Per-parent queue-capacity budget for incoming assembly plus all attached child queues.
  The default follows `misc.ram-profile`. In Reactive Mux, reaching the limit
  triggers compaction, then shedding of the largest queues, oldest first on
  ties. Unrelieved pressure closes that parent. Only Reactive Mux with
  `memory-budget` omitted permits `0` to disable this budget.
  Each child remains subject to `child-buffer-limit`.
  The aggregate limit can be lower than the per-child limit.

  Each parent has an independent retained-state limit, with transient delivered input excluded from an instantaneous ceiling.

- `max-children` `(integer, optional)`
  The default maximum concurrent child count per parent depends on `misc.ram-profile`.
  It includes closing sessions in Credit Mux.
  It must be positive and, when `max-live-children` is nonzero, no greater than that limit.

- `max-live-children` `(integer, optional)`
  Hard maximum reserved or initialized children across this MuxServer instance,
  all parents, and all workers. Default: `0`, which disables this aggregate count
  ceiling. Memory pressure, per-parent limits, and the memory-snapshot fallback
  ceiling remain active. Draining and detached children remain counted until
  their MuxServer line state is destroyed.

- `initial-child-idle-timeout-ms` / `active-child-idle-timeout-ms` `(integer, milliseconds, optional)`
  Two-phase child idle timeouts. Defaults: `10000` and `300000`. Both must be
  positive, and the active timeout must be at least the initial timeout.

- `memory-high-watermark-percent` / `memory-low-watermark-percent` `(integer, optional)`
  Memory admission hysteresis. Defaults: `85` and `80`. Both must be in
  `[1, 99]`, and low must be strictly below high.

- `memory-reserve` `(integer, bytes, optional)`
  Also stops new Opens when effective available memory reaches this reserve.
  The default follows the RAM-profile byte table below. It must be in
  `[0, INT_MAX]`; zero disables only the absolute reserve.

- `memory-fallback-max-live-children` `(integer, optional)`
  Aggregate ceiling used while the cached memory snapshot is unavailable,
  unsupported, or older than one second. The default follows the RAM-profile
  child table below. It must be positive and, when `max-live-children` is nonzero,
  no greater than that limit. This fallback ceiling also applies when
  `max-live-children` is `0`.

- `detached-buffer-limit` `(integer, bytes, optional)`
  Per-worker queue-capacity-charge limit for blocked child queues kept after parent loss. The default depends on the global
  `misc.ram-profile`. Reaching it aborts only the newly detached blocked child. Set to `0` to disable
  this aggregate bound.

- `detached-child-limit` `(integer, optional)`
  Per-worker count limit for blocked children retained after parent loss. The default depends on the global
  `misc.ram-profile`. Reaching it aborts only the newly detached blocked child. Set to `0` to disable
  this aggregate bound.

  Memory admission has separate defaults for `memory-reserve` and
  `memory-fallback-max-live-children`, shared across all parents and workers
  of one MuxServer instance. Explicit settings override these defaults independently:

  | RAM profile | Default memory reserve | Default fallback live children |
  | --- | ---: | ---: |
  | S1 (`minimal` / `ultralow`) | `16777216` (`16 MiB`) | `20480` |
  | S2 | `40370176` (`38.5 MiB`) | `28385` |
  | M1 (`client`) | `63963136` (`61 MiB`) | `36290` |
  | M2 (`client-larger`) | `87031808` (`83 MiB`) | `44190` |
  | L1 | `110624768` (`105.5 MiB`) | `52095` |
  | L2 (`server`, the global default) | `134217728` (`128 MiB`) | `60000` |

- `log-main-line-stats` `(boolean, optional)`
  When `true`, each active parent transport line logs best-effort mux diagnostics every `5` seconds. Parent logical
  death suppresses normal stats execution; when the queued or timed runner is reached, the task settles as `LineDead`.
  Worker quiescence actively cancels pending queued or timed stats work. Neither path rearms it.

  The `parent-child-queue-charge` and
  `parent-input-queue-charge` fields report the separate charges whose sum is limited by
  `parent-buffer-limit`, not logical payload bytes. It also reports
  `children-close-pending`, along with `wid`, parent-line write pause state, child count, child read-pause count, and
  child write-pause count.
  Default: `false`.

## Usage and troubleshooting

### Checking the active protocol

Check each node's INFO startup record in the network log. It reports the
effective child count limit, receive budgets, child resume threshold, write
limit, keepalive and statistics switch. The startup field `memory-budget=0`
means that the [node budget](#node-memory-budget) was omitted. A rate-limited
warning for failed reservations reports the budget, the amount already
reserved and the cost per parent in bytes. With `log-main-line-stats`
enabled, the periodic parent statistics repeat the protocol fields below.

| Field | What to check |
| --- | --- |
| `flow-control` and `wire-version` | `reactive` and `1`, or `credit` and `2`. These must match across the carrier. |
| `selector-source` | `default` means neither selector was supplied. `flow-control`, `wire-version` and `both` indicate explicit choices. The two endpoints may use different sources. |
| `adaptive-window` | `yes` or `no` for the local sender. Only Credit Mux can enable it. |

For Credit Mux, look for `Credit Mux: negotiated slots=` after the preface.
The `tx-` values reflect the peer's receive offer and `rx-` values describe
local limits. In each direction, `floor` is the protected allowance per
slot and `child` and `parent` are outstanding payload limits in bytes.
Check `initial-window` when comparing fixed and adaptive senders.
Use `role` and `node` to match this record to the correct endpoint.
Restricted configurations redact the node name.

A `conflicting selectors` error means the local fields disagree. Correct
the values or remove the redundant selector. If startup succeeds but the
carrier closes, compare the protocols and check that the connector reaches
the intended listener. A Credit Mux preface is invalid input to Reactive Mux.
A Credit Mux receiver expects that preface before any frames and closes a
parent that cannot complete startup within 10 seconds.

### Configuration Example

This Reactive Mux example explicitly sets limits for the `server` profile.
Omit those limits to follow the local profile. For both protocols see
the [paired TCP examples](../MuxClient/description.md#paired-tcp-examples).

```json
{
  "name": "mux-server",
  "type": "MuxServer",
  "settings": {
    "max-live-children": 0,
    "detached-buffer-limit": 268435456,
    "detached-child-limit": 12000
  },
  "next": "service-side-node"
}
```

### Notes And Caveats

- `MuxServer` is intended to be paired with `MuxClient`.
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation.
- A duplicate `Open` for an already indexed `cid` is a protocol violation that closes the parent.
- A service-side Finish or orderly worker shutdown may discard residual detached data. Worker shutdown forwards no
  queued Payload, even for a writable child, before closing every remaining owned child.

## Advanced behavior

The framing, queue and close details below describe Reactive Mux.
See [Credit Mux limits](#credit-mux-limits) for the corresponding credit
and session rules.

### Byte streams and UDP

Each child is an ordered byte stream. Neither the original Payload callback
boundary nor the MUX Data frame boundary is part of the child contract. A frame
may produce several nonempty child Payload callbacks as its body arrives. For
example, a frame declaring 64 KiB can deliver its first available 4 KiB without
waiting for the other 60 KiB. Later frames on the same parent still follow the
current frame's remaining bytes.

In both protocols the server waits for the entire first nonempty Data
frame on each child. This preserves the initial payload for `VlessServer`
and `TrojanServer`. Later frames can stream as their bytes arrive.

The parent receive accumulator caches the eight-byte header. It tracks the
remaining Data body length, extracts available chunks with independent ownership,
and gathers the next header only after the current body is consumed. For a paused
child, or one with queued Data, it keeps the incomplete body instead and queues the
rest of the frame as one FIFO entry under the existing queue budgets. When that
child resumes and drains its queue, the kept bytes are delivered without waiting
for more input.
A child that closes during delivery receives no more bytes; the parser discards
that frame's remaining body before interpreting another header. Already delivered
prefixes stay delivered if the parent fails. Accepted queued entries retain the
normal detached-drain behavior; a body still kept in the accumulator is discarded
with the parent's incoming stream.

Zero-length child payloads still encode as a Data header with no body. The
receiver consumes that frame without creating a child Payload callback or queue
entry; it means neither EOF nor Close and does not refresh child idle activity.

For UDP traffic, use explicit `UdpOverTcpClient`/`UdpOverTcpServer` framing on the
child sides of MUX:

```text
client: UdpListener -> UdpOverTcpClient -> MuxClient -> TcpConnector
server: TcpListener -> MuxServer -> UdpOverTcpServer -> UdpConnector
```

MUX carries the framed bytes in order. For an empty UDP datagram,
`UdpOverTcpClient` sends the two-byte length `00 00` through MUX and
`UdpOverTcpServer` delivers one empty datagram. Replies use the same framing.

#### Splice retention and large batches

See the developer guide for the [limits table](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part3-buffers-and-padding#queue-capacity-budgets),
[allocation and data-flow walkthrough](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part3-buffers-and-padding#mux-allocation-and-data-flow),
and [edge-case reference](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part3-buffers-and-padding#mux-buffer-edge-cases).

Mux uses one **queue-capacity charge** for every owned buffer:

```text
sizeof(sbuf_t) + sbufGetTotalCapacity(buf) + kSbufAllocationAlignment
```

Capacity includes reserved left padding. Ordinary entries therefore retain their
allocation-based charge; splice entries charge logical sbuf capacity, without
adding wrapper control storage or kernel pipe capacity. Unknown cached pipe
capacity does not force a valid retained source into ordinary storage.

`parent-buffer-limit` covers incoming frame assembly plus
all attached child queues. The stream counter remains separate from the child
aggregate, and their sum is checked at stable return boundaries. Available Data
chunks and complete controls in a coalesced delivery drain first, even if its
temporary charge exceeds the limit. A paused child, or one with queued Data, leaves
an incomplete body in incoming assembly and retains the rest of the frame as one
charged queue entry. Cached header bytes and such a body count toward the
independent 1,048,584-byte incomplete-input bound until the body ends, but the
header cache and stream/queue metadata carry no sbuf charge.
The declared body bytes still missing from the transport carry no retention charge.
Active splice-head body consumption reduces logical capacity and its charge;
prefix consumption and ordinary cursor movement do not reduce capacity.

Reaching a finite receive limit first attempts to combine incoming fragments
into one ordinary best-fit buffer, only if its predicted total charge is strictly
lower. Compaction preserves the cached header and exact byte order. It does not
run on every Push or rewrite child/output queues. Remaining pressure sheds the
largest queued child, preferring the oldest on ties, and rechecks after every
callback. Several victims may be needed. No victim or no progress closes only
that parent through normal parent-loss cleanup. A zero parent limit disables
this combined bound and requires omitting [`memory-budget`](#node-memory-budget).

A child queue must stay strictly below `child-buffer-limit`. A separate
outgoing parent queue can reach `parent-write-buffer-limit` exactly.
Detached queues retain their per-worker settings and zero/unlimited meanings.
The FlowResume threshold counts
logical payload bytes. Child Pause and delayed delivery can each trigger FlowPause. Ordinary
child candidates may still compact to a cheaper pooled tier; valid splice
candidates are not individually materialized for queue pressure.

There is no worker-wide pipe-count or pipe-capacity quota. Other parents cannot
force fallback through shared pipe reservations. These charges are not physical
memory, FD, kernel page-reference, socket-queue or RSS bounds, nor a strict
instantaneous memory ceiling. More retained splice data can use more descriptors
and nominal kernel capacity under the same logical budget. Pools may cache empty
pipes after recycling; lower charge does not prove those resources were closed.

Reactive Mux sends up to 1 MiB of Data per handoff, plus the 8-byte
header and, on the first client Data, one 8-byte Open. Empty input emits
one Data header. A fitting direct write needs no FIFO admission. Larger
ordinary and splice inputs enter the parent FIFO as complete ordered
batches, one buffer per Data frame. A 1 MiB pipe body plus a resident
prefix can require splitting.

The whole batch must fit the parent write limit before the first handoff.
Mux reserves ordinary fallback costs for the remaining frames when choosing
pipes. Queue refusal closes the affected parent. Once admitted, unsent
frames stay charged to the parent while delivery is blocked. A child Close
or a later write follows the batch.

Actual pipe creation, capacity and slot pressure remain transfer constraints.
Short progress/EINTR and complete ordinary fallback preserve every byte, even
after partial transfer. Nominal 1 MiB capacity does not prove available slots.
Best-fit fallback preserves headroom and may exceed a low-profile large tier.

Pause stops output, including Ping/Pong; Resume preserves the shared FIFO.
Nested application output and child
Close follow admitted Data. Child death does not release parent-owned output. Parent
loss discards incoming/output ownership and rebinds child queues, including empty
queues, from the parent budget to the worker's detached budget before callbacks.
Queue operations maintain aggregate usage; Mux retains its admission and drain
policies. Final owner cleanup settles every queue. HTTP and ordinary
BufferStream remain ordinary-only.

### Child idle lifetime

If shutdown refuses the worker's child idle timer, the fresh Open is rejected
before its service line is initialized.

Open-only children expire after `initial-child-idle-timeout-ms`. The first
nonempty incoming Data chunk or outgoing payload switches to the active timeout,
and each later nonempty chunk or payload refreshes it. Control frames, Init/Est, and zero-length
Data do not refresh it. Expiry sends `Close(cid)` when possible, closes only the
owned child, and preserves the parent and siblings. Explicit close immediately
removes the timer item.

Destroying a child releases its live reservation. Credit Mux tracks a
closing session separately until both peers send Done.

### Internal frame format

`MuxServer` expects the same 8-byte header used by `MuxClient`:

| Offset | Size | Meaning |
| --- | --- | --- |
| 0 | 3 bytes | Unsigned payload length, big-endian. |
| 3 | 1 byte | Frame type/flags. |
| 4 | 4 bytes | Unsigned connection ID, big-endian. |

The inclusive payload maximum is **1 MiB (1,048,576 bytes)** for every frame
type, independent of RAM profile, buffer sizes and requested or granted pipe
capacity. A maximum frame occupies 1,048,584 wire bytes; a preceding Open adds
another eight bytes (1,048,592 total). Decoding rejects a larger declaration as
soon as all eight header bytes arrive, even for unknown CIDs or types, and closes
only that parent through normal parent-loss cleanup.
See [Byte streams and UDP](#byte-streams-and-udp) for the delivery rules.
Reactive Mux discards Data for an unknown or closed CID incrementally. Empty
Data is consumed without a child Payload callback. Other frame bodies are also
consumed incrementally, but control effects wait until their declared bodies end.
Available body bytes and completed controls drain before retained incomplete
input is checked against **1,048,584 bytes**, including its cached header.
Bytes not yet received do not count as retained input.

Header size: `8 bytes`

Frame flags:

- `0`: `Open`
- `1`: `Close`
- `2`: `FlowPause`
- `3`: `FlowResume`
- `4`: `Data`
- `5`: `Ping` (empty parent control; CID is the probe token)
- `6`: `Pong` (empty parent control; CID echoes the probe token)

One MUX `Data` frame carries at most `1,048,576` payload bytes. The shared encoder
splits a larger downstream child payload into consecutive `Data` frames in byte
order. In Reactive Mux the complete encoding, including all headers,
must fit in `uint32_t`. An unrepresentable size closes only that child
without publishing a partial encoding.
The receiver does not restore the original callback boundary after this split.

## Implementation details

### Detailed Behavior

#### Parent and child model

`MuxServer` works with two kinds of lines:

- the parent line: the shared transport line that carries MUX frames from the previous node
- child lines: logical streams created by `MuxServer` when it receives `Open` frames

Each child line is keyed by the `cid` carried in the frame header.

When an `Open` frame arrives:

- `MuxServer` performs average-O(1) duplicate lookup and applies the parent,
  configured instance count ceiling, and cached-memory admission gates
- an admitted Open reserves capacity and creates a child line on the same worker
- initializes line state for that child
- links it to the parent line
- submits upstream `Init` to the next node on that child line

Init can queue behind work on the carrier. If Open, Data and Close arrive
together, MuxServer keeps the first nonempty frame whole. It waits for the
service to accept the child and for any Pause to clear, then delivers the
earlier bytes in order before Finish.

After that, `Data`, `Pause`, `Resume`, and `Close` frames for the same `cid` are routed to that child.

A resource-rejected fresh Open allocates no child, sends `Close(cid)`, and keeps
the healthy parent and siblings alive. A duplicate Open is a protocol violation
and closes the parent. Rejected-Open abuse is bounded by a 1024-token burst
bucket refilled at 64 tokens per second using the owner's monotonic clock;
sustained excess closes that parent.

Fresh memory data is published by the process-global sampler every `500` ms and
expires after one second. On Linux, cgroup pressure is the maximum used
percentage and the minimum remaining allowance across every visible finite
cgroup v2/v1 level; `MemAvailable` still bounds effective headroom. Ambiguous or
hidden cgroup constraints use the conservative fallback. Windows uses available
physical memory. Workers consume only the cached atomic tuple. Stale or
unsupported data uses the profile fallback ceiling and never reopens a
pressure-closed gate. With fresh memory data, `max-live-children: 0` removes the
aggregate child-count ceiling while keeping memory admission and `max-children`
in force; it does not disable the fallback ceiling when fresh data is unavailable.

#### Data flow direction

- Parent transport to child: previous node -> `MuxServer` -> next node
- Child reply back to parent transport: next node -> `MuxServer` -> previous node

For incoming `Data` frames, `MuxServer` validates the 8-byte header and forwards available body chunks to the child line in byte order.

For replies coming back from a child, `MuxServer` adds the same header and sends the frame back on the parent line.

#### Finish and close handling

If `MuxServer` receives a `Close` frame for a child:

- the `Close` remains ordered after all earlier queued `Data`
- queued data drains only while the next destination is writable
- if paused, the child remains addressable by `cid` until Resume empties the queue
- MuxServer requests Finish once the queue is empty and the child is writable

During normal operation, if a child finishes from the service-facing side, `MuxServer` sends a `Close` frame back on the parent line.

When its parent transport is lost, `MuxServer` closes admission and detaches
the whole group before notifying any child. Credit Mux first transfers
complete pending input for established streams to their bounded queues.
A peer Reset cancels any undelivered suffix. If several children are affected, or a child close on that parent is
already in progress, the owner worker delivers child callbacks on a later turn. Each
writable child receives its accepted bytes in order before Finish. A paused child
counts toward the worker's `detached-buffer-limit` and `detached-child-limit` as
soon as it detaches. Reaching either limit discards that child's backlog. An
admitted paused child can drain on Resume. Mux rejects new outbound child data
after parent loss. `MuxServer` owns the child lines. The dispatcher releases
each line when all its participants and lifetime holds have settled.

#### Pause and resume behavior

Per-child `FlowPause` and `FlowResume` frames are forwarded to the matching child line.

If writing parent-delivered data to a child causes that child to pause, `MuxServer` queues later data for that child.
`FlowPause` is sent as soon as the local child write side pauses, before later data is queued for it. Queued data is
flushed when the child resumes. `FlowResume` is sent once the child's queue drops below
`child-buffer-resume-threshold`, allowing the peer to begin sending before the queue is completely empty.

Queue pressure does not pause reads on the parent transport. A parent is shared by every child, so a parent read pause
taken for one indefinitely blocked destination also prevents unrelated child frames from being demultiplexed. That is
global head-of-line blocking even though the other streams and the parent transport are healthy.

Pressure is bounded by closing a child instead. If one child's retained queue charge reaches `child-buffer-limit`, that child is closed.
When incoming assembly plus attached child charge reaches `parent-buffer-limit`, beneficial incoming
compaction runs first. Remaining pressure closes the largest queued child with the oldest tie-break,
rechecking after each callback. Multiple closes may be needed; unrelieved pressure closes the parent.

Logical queue length remains the sum of application payload bytes and drives the `FlowResume` threshold.
A local child Pause needs no queued bytes to request `FlowPause`.
Zero-length `Data` is consumed without a child callback or queued buffer and remains non-activity
for child idle timing.

The queue-capacity charge is a policy budget, not exact kernel memory or whole-process RSS. Allocator caches, queue-ring
storage, and the buffer pools' fixed baseline may remain allocated outside a particular live queue's charge.

Parent transport `Pause` stops parent-bound Payload, including Open, Close,
flow controls and Ping/Pong. Admitted frames share one FIFO and charge limit;
Resume continues their original order. A child submitting Data while transport is
blocked acquires an individual local producer hold after its complete batch
is admitted. A direct submission that leaves transport paused or delivery
blocked holds its writer when feedback settles. A transient Pause followed
by Resume uses the final state. Empty Data follows the same policy. A
control frame alone leaves the referenced child's permission unchanged. Idle siblings below the aggregate threshold remain
unpaused until they write.

At charge greater than or equal to `parent-write-buffer-pause-threshold`, the
aggregate pause-all latch still holds every attached open child. Local writer
holds do not activate that latch themselves. Both causes share one local reason
per child and one parent-local FIFO of held children; duplicate causes preserve
the child's place. A resumed writer that becomes held again joins the tail.

The pump releases local holds whenever the parent is alive, not finishing, not
quiescing, writable, and at or below `parent-write-buffer-resume-threshold`, even
if the aggregate latch never activated. It clears that latch under the same
condition. Before each release and the next FIFO pop it checks the state left by
the previous callback. A transport Pause, charge above low water, renewed
aggregate gate, parent loss, or quiescence interrupts release. Writable output
continues draining and reconsiders waiting children without requiring an extra
transport event. Peer FlowPause and terminal-close reasons remain independent.

A high-water mark takes effect immediately. The worker can notify the group
on a later turn. Release snapshots retain each held line before the first
callback because the callback can close siblings or the parent. Only surviving, attached, open,
non-starting children are notified. Init/Est records reasons separately from
already-emitted producer permission, then reconciles once safe. Unlink, terminal
transition and shutdown remove registry membership before state destruction and
never emit Resume just to clear the registry. The registry holds no persistent
line references. Reentrant output follows existing Data, controls and admitted
batch remainders. Incoming parent reads and unrelated parents remain active.

A candidate that would exceed `parent-write-buffer-limit`, or a queue reservation
failure, closes only the affected parent through normal local teardown. The
candidate and undeliverable output are recycled; the process is not terminated.
An unblocked direct write needs no FIFO allocation and is not constrained by the
retention limit. Small control frames use a fitting small pooled allocation with
chain padding. Parent loss immediately discards outgoing backlog, while existing
incoming child queues retain their separate detached-drain behavior.

MuxServer borrows its parent lines: local overflow destroys its parent state and
notifies the parent owner, while MuxServer itself closes its owned children.
Rejected-Open Close replies use the same FIFO as Data and other controls.

#### Buffering and overflow handling

See [Byte streams and UDP](#byte-streams-and-udp) for the first-frame
and paused-child exceptions to incremental delivery.

Current overflow limit:

- `1,048,584 bytes` of incomplete parent input, including the eight-byte header

If that limit is exceeded, `MuxServer` discards the incomplete parent remainder, finishes the parent line toward the
previous side, and applies the same detached drain behavior to already parsed child queues.

### Worker shutdown

With Credit Mux, the worker cancels the credit, startup and close
deadlines. Shutdown discards staged bytes and settles sessions without waiting
for peer confirmation.

During worker quiescence, `MuxServer` detaches its idle timer and switches terminal cleanup to discard retained
MUX queues without sending payload, Close frames, or flow-control work. Its worker-local child idle table
inventories every owned child, attached or detached. Worker stop drains the complete table, releases each child’s
queue charge and live reservation exactly once and initiates close toward the child destination.
A borrowed parent can survive until its owner sends Finish. Reactive Mux retains its outgoing
FIFO until that close. The worker destroys its idle table after drain. Aggregate live-child checks
run after all workers have stopped.
Ordinary connection loss, idle expiry, and ordered peer Close keep their normal runtime behavior.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `8` bytes |
