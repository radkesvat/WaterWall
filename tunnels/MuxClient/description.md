<!--
Documentation version: 163
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/MuxClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/MuxClient.mdx, and all files must keep the same documentation version.
-->

# MuxClient Node

## Overview

`MuxClient` multiplexes many logical WaterWall lines onto a smaller number of shared transport lines. Instead of opening one full transport connection for every child line, it opens a parent connection and packs multiple child streams into framed messages on that parent.

In practice, this node is used together with `MuxServer` on the remote side.

### What It Does

- Accepts many child lines from the previous node.
- Reuses a shared parent transport line toward the next node.
- Wraps child traffic into an internal MUX frame format.
- Tries to open a new parent when the current one is exhausted.
- Demultiplexes reply frames from the remote `MuxServer` back to the correct child line.
- Forwards `pause`, `resume`, and `finish` per child stream.

This node is not a listener by itself. It relies on the previous node to create child lines and on the next node to provide the real shared transport.

The client selects TCP from each incoming child line’s destination offer.
Each new parent line offers TCP before its carrier branch starts.

## Typical placement

A common layout is:

- some line-producing node before `MuxClient`
- `MuxClient`
- one transport chain after it
- `MuxServer` on the remote side of that transport
- service-facing nodes after `MuxServer`

Typical pairings are useful when you want many short or medium-lived logical connections to share fewer outer transport connections.

## Minimal practical example

This fragment uses Reactive Mux by default. Define its neighbors and
select the same [flow control](#flow-control) on the other endpoint.

Define `outbound-transport` as a reliable byte-stream path to MuxServer. The shown timer mode requires `connection-duration-ms`; other parent-selection modes have their own required settings below.

```json
{
  "name": "mux-client",
  "type": "MuxClient",
  "settings": {
    "mode": "timer",
    "connection-duration-ms": 30000
  },
  "next": "outbound-transport"
}
```

See [Configuration](#configuration) for defaults and conditional requirements,
[paired TCP examples](#paired-tcp-examples) for runnable configurations and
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

### Choosing a protocol

Start with the behavior of the **final consumers**. A fast link between two
servers can still serve thousands of mobile users whose devices stop reading.
Calculate the bandwidth-delay product, check available memory and decide how
much isolation each stream needs.

| Decision | Reactive Mux | Credit Mux |
| --- | --- | --- |
| How sending stops | FlowPause signals a blocked destination. FlowResume clears that hold. | The sender checks receiver-advertised child and parent credit before each Data frame. FlowPause can stop it earlier. |
| Where bytes wait | Already committed bytes can still enter the blocked child's receive queue. | A sender without credit keeps unsent bytes on that child. Siblings retain protected capacity. |
| Protocol cost | Direct forwarding and splice paths without credit accounting or progress reports. | A parent preface, per-child accounting, scheduling, cumulative Release updates and terminal confirmations. |
| Good candidates | Controlled server-to-server traffic, low-latency datacenter links and dedicated bulk transfers to predictably fast consumers with tested buffer headroom. | After production validation, general-purpose multiplexing for many independent users, mobile or unpredictable consumers, mixed interactive and bulk traffic, memory-constrained deployments and high-latency international links. |

Both protocols support splice. **Reactive Mux** is the lightweight baseline
when minimizing protocol overhead matters. Higher throughput and longer
round-trip time can put more bytes in flight. Socket buffers, already queued
Data and reverse traffic delaying FlowPause can increase the burst arriving
after a destination stops. The receiver continues reading the parent. Queue
limits can close an overloaded child to protect its siblings. If shedding
cannot relieve aggregate pressure, the affected parent can close.

**Credit Mux** bounds outstanding payload for cooperating peers. Larger
windows need more receive headroom. A healthy child can borrow shared
capacity while other children are idle. Its useful window, competition and
the time until Release returns determine how much it can send. For example,
1 Gbit/s over a 100 ms feedback interval needs about 12.5 MB outstanding.
This is a sizing calculation. Feedback includes scheduling, handoff and
batching, so measure it on the target path. Both protocols keep reading the
parent when one destination stalls. TCP loss or a blocked carrier can delay
everyone.

Choose based on measured behavior under your workload. For example, check
how long a small request waits when one bulk download stops reading.
Compare throughput, CPU per GiB, memory, sibling tail latency and recovery
with identical socket settings. Evaluate socket autotuning separately.
When the windows cover the feedback delay, throughput within 5% of Reactive
Mux at comparable CPU cost is an evaluation target. Measure it on the
production path after checking the [paired TCP examples](#paired-tcp-examples).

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

In fixed mode, MuxClient leaves slots empty when the remaining budget is
too small. It still selects eligible parents on the child's worker.
Other workers cannot use those parents.
In any mode, if the worker has no eligible parent and cannot open one,
MuxClient finishes the new child immediately. Allow for overlapping parents
during rotation. A retired parent keeps its reservation through cleanup.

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
settings limit downloads. The peer's settings limit uploads. A small request can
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
for adapter queues, socket buffers and process memory.

### Adaptive sender window

To evaluate a smaller initial window for **uploads**, add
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
  Must be exactly `"MuxClient"`.

- `next` `(string)`
  The next node that carries the shared parent transport connection.

#### `settings`

- `mode` `(string)`
  Controls when `MuxClient` stops attaching new child lines to the current parent transport line.

  Supported values:
  - `"timer"`
  - `"counter"`
  - `"fixed-connections-count"`

- `connection-duration-ms` `(integer, milliseconds)`
  Required when `mode` is `"timer"`.

  A parent transport line may accept new child lines only until this many milliseconds have passed since that parent was created.

  The implementation requires this value to be greater than `60`.

- `connection-capacity` `(integer)`
  Required when `mode` is `"counter"`.

  Maximum number of child streams that may be opened on one parent transport line before `MuxClient` rotates to a new
  parent.

  This value must be greater than `0`.

- `per-worker-connections-count` `(integer)`
  Required when `mode` is `"fixed-connections-count"`.

  Number of selectable parent slots per worker.

  This value must be greater than `0`.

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
existing frames and complete splice batches. A new Pause stops this pass.
Writers keep their places for later release. The worker reconciles startup
holds after Init and Est feedback. Peer FlowPause and terminal close remain
independent reasons to stop a source.

One carrier read can contain many frames. Reactive Mux submits up to 64
fresh chunks and 4 MiB of buffer charge across lines before queuing the
remainder for the affected children. A local Pause requests `FlowPause`
immediately for an open stream. If startup or dispatch delays a writable
child, reaching `child-buffer-resume-threshold` in its decoded queue also
requests `FlowPause` for that `cid`. The worker drains that queue in order
and requests `FlowResume` once the child is writable and queued payload
falls below the threshold.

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
  Enable adaptive uploads with Credit Mux.

- `max-children` `(integer, optional)`
  The default maximum concurrent child count per parent depends on `misc.ram-profile`.
  It includes closing sessions in Credit Mux and must be positive. Counter mode
  also enforces a separate cumulative `connection-capacity`.

- `child-buffer-limit` `(integer, bytes, optional)`
  Maximum queue-capacity charge per paused child line before `MuxClient` closes that child stream.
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

- `detached-buffer-limit` `(integer, bytes, optional)`
  Per-worker queue-capacity-charge limit for child queues kept after their parent transport has closed. The default depends on
  the global `misc.ram-profile`. Reaching the limit aborts only the newly detached blocked child. Set
  to `0` to disable this aggregate bound.

- `detached-child-limit` `(integer, optional)`
  Per-worker count limit for blocked children retained after parent loss. The default depends on the global
  `misc.ram-profile`. Reaching the limit aborts only the newly detached blocked child. Set to `0` to
  disable this aggregate bound.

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

### Paired TCP examples

Use one pair at a time. Both examples run locally with a TCP service already
listening on `127.0.0.1:16882`. Save `core.json` and the selected pair of
`server.json` and `client.json` files in the same directory. Start WaterWall
there and connect applications to `127.0.0.1:16880`. With one worker and one
fixed parent, concurrent connections share the carrier on port `16881`.
Each child opens a separate connection to the service.

Use the same `core.json` for both trials. The example disables system TCP
tuning and leaves socket buffer settings at their defaults.

```json
{
  "misc": {"workers": 1, "ram-profile": "client", "tcp-tune": false, "try-enabling-bbr": false},
  "log": {"network": {"loglevel": "INFO", "console": true}},
  "configs": ["server.json", "client.json"]
}
```

#### Reactive Mux pair

Save the receiving endpoint as `server.json`.

```json
{
  "name": "reactive-server",
  "nodes": [
    {
      "name": "carrier-in", "type": "TcpListener", "next": "mux-server",
      "settings": {"address": "127.0.0.1", "port": 16881}
    },
    {
      "name": "mux-server", "type": "MuxServer", "next": "service",
      "settings": {"flow-control": "reactive", "log-main-line-stats": true}
    },
    {
      "name": "service", "type": "TcpConnector",
      "settings": {"address": "127.0.0.1", "port": 16882}
    }
  ]
}
```

Save the application endpoint as `client.json`.

```json
{
  "name": "reactive-client",
  "nodes": [
    {
      "name": "applications", "type": "TcpListener", "next": "mux-client",
      "settings": {"address": "127.0.0.1", "port": 16880}
    },
    {
      "name": "mux-client", "type": "MuxClient", "next": "carrier-out",
      "settings": {
        "flow-control": "reactive",
        "mode": "fixed-connections-count",
        "per-worker-connections-count": 1,
        "log-main-line-stats": true
      }
    },
    {
      "name": "carrier-out", "type": "TcpConnector",
      "settings": {"address": "127.0.0.1", "port": 16881}
    }
  ]
}
```

#### Credit Mux pair

Save the receiving endpoint as `server.json`.

```json
{
  "name": "credit-server",
  "nodes": [
    {
      "name": "carrier-in", "type": "TcpListener", "next": "mux-server",
      "settings": {"address": "127.0.0.1", "port": 16881}
    },
    {
      "name": "mux-server", "type": "MuxServer", "next": "service",
      "settings": {"flow-control": "credit", "log-main-line-stats": true}
    },
    {
      "name": "service", "type": "TcpConnector",
      "settings": {"address": "127.0.0.1", "port": 16882}
    }
  ]
}
```

Save the application endpoint as `client.json`.

```json
{
  "name": "credit-client",
  "nodes": [
    {
      "name": "applications", "type": "TcpListener", "next": "mux-client",
      "settings": {"address": "127.0.0.1", "port": 16880}
    },
    {
      "name": "mux-client", "type": "MuxClient", "next": "carrier-out",
      "settings": {
        "flow-control": "credit",
        "mode": "fixed-connections-count",
        "per-worker-connections-count": 1,
        "log-main-line-stats": true
      }
    },
    {
      "name": "carrier-out", "type": "TcpConnector",
      "settings": {"address": "127.0.0.1", "port": 16881}
    }
  ]
}
```

### Configuration Example

These fragments show parent rotation and selection. Omitting both protocol
selectors uses Reactive Mux. Set `"flow-control": "credit"` on both endpoints
to use Credit Mux with any of these modes.

Timer mode:

```json
{
  "name": "mux-client",
  "type": "MuxClient",
  "settings": {
    "mode": "timer",
    "connection-duration-ms": 30000
  },
  "next": "outbound-transport"
}
```

Counter mode:

```json
{
  "name": "mux-client",
  "type": "MuxClient",
  "settings": {
    "mode": "counter",
    "connection-capacity": 128
  },
  "next": "outbound-transport"
}
```

Fixed connection count mode:

```json
{
  "name": "mux-client",
  "type": "MuxClient",
  "settings": {
    "mode": "fixed-connections-count",
    "per-worker-connections-count": 2
  },
  "next": "outbound-transport"
}
```

### Notes And Caveats

- `MuxClient` is intended to be paired with `MuxServer`.
- `mode` is mandatory in the current implementation.
- `connection-duration-ms` is only valid in timer mode.
- `connection-capacity` is only valid in counter mode.
- `per-worker-connections-count` is only valid in fixed connection count mode.
- A local child Finish or orderly process shutdown may release a residual detached queue instead of forwarding it.
- `UpStreamEst` and `DownStreamInit` are disabled in the current implementation, so this node is not meant to be used as a generic chain endpoint.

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

Inputs through 1 MiB use the fitting single-buffer path, including one Data header
for empty input. Larger ordinary input uses one encoded aggregate; larger splice
input uses a complete ordered batch, with Open once before the first client Data.
A real 1 MiB pipe body plus a resident prefix can require splitting. Batch staging
uses completed logical capacity for pipe estimates and reserves ordinary fallback
costs for the remaining frames. All fallible admission precedes publication and
callbacks. Refusal discards the local batch and closes only the affected parent.
A fitting writable-parent direct write still needs no FIFO admission.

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

### Parent keepalive and soft replacement

Keepalive is enabled by default in all modes. Optional `settings`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `keepalive` | `true` | Send probes, acknowledge replies and allow health-based replacement. `false` disables all three. |
| `ping-interval` | `15000` | Milliseconds between probes. |
| `tolerance-ms` | `45000` | Elapsed milliseconds allowed for a matching Pong, including Pause. |

The switch must be boolean; both durations must be integers in `1..2147483647`,
even when disabled. Fixed-mode rendezvous remains active when disabled.

A worker-local idle table schedules probes and reply deadlines for established
selectable parents, not children. Expiry has approximately one-second resolution,
so a due probe or timeout may be handled about one second late, including when a
configured duration is shorter. The first probe is due one `ping-interval` after
transport Est and is sent at the first eligible expiry at or after that deadline.
If shutdown refuses keepalive registration, the established parent continues
without arming a new probe.
Waiting for it does not make the parent suspect or block new children.
Later probes obey `ping-interval`, and reply timing starts when a probe is sent. Only one
probe is outstanding per parent. Ping/Pong has zero payload and uses CID bytes
as a 32-bit token. Only a complete matching Pong on that parent acknowledges it;
Data, partial frames and wrong tokens do not. The first matching reply confirms
peer support. Before that, unanswered discovery is retried without suspicion or
replacement. This permits a disabled MuxServer responder, but means a parent
that never answers its first probe has no health-based recovery.

The scheduled probes and outstanding reply deadlines continue through parent
transport Pause and child FlowPause. A due probe waits until parent output is
unpaused, its active callback has returned, and its FIFO is empty. Missed ticks
produce one due probe, not a burst. Blocked probes retry after about one second.
Its reply clock starts immediately before
handoff to the next node; an unsent probe cannot make a parent suspect or retire it.
Pong replies share the ordinary parent FIFO, charge limit and Pause gate.
All timestamps use the owner's monotonic clock. After handoff, queuing in later
nodes, local Pause and wire transfer consume tolerance. Idle connections and one-way uploads
do not require application replies: the Mux peer answers independently.

At one quarter of tolerance (rounded down, at least 1 ms; 11250 ms by default),
fixed selection prefers non-suspect parents. At full tolerance, reply-deadline expiry
or a new-child request may softly retire a parent, including during Pause.
A replacement is created only on a new-child request. A late matching Pong
restores a still-selectable parent. A retired parent never rejoins selection;
its existing children stay attached and continue working until their normal
finish. It closes after its last child leaves, discarding blocked final output
without waiting for Resume. A timed-out selectable parent with no children closes
through normal parent-loss cleanup, including blocked final output.

Per worker, at most `per-worker-connections-count` keepalive-retired parents
remain in fixed mode, or one in timer/counter modes. Pending final output still
counts. At the bound, occupied unresponsive parents remain selectable until
retirement capacity is released, with expiry retrying about once per second;
empty ones can still be replaced. Existing counter/timer rotation continues
independently and measures parent age with the owner's monotonic clock. Idle-table
callbacks probe and apply expiry;
replacement creation runs on a new-child request, with no forced termination of
active children.
Adapter and peer timeouts remain independent.

### When a new parent connection is opened

When a child arrives and its worker has no reusable parent, MuxClient tries
to open one within the [node memory budget](#node-memory-budget). On success
it registers the parent, submits Init to the next node and attaches the child
before reporting establishment downstream. A queued Init still precedes
the first parent bytes. A failed carrier retires its attached children.

The first child payload submits `Open` followed by Data. A child that finishes before sending data submits `Open` and `Close`. Transport establishment does not wait for that first payload.

In fixed mode, MuxClient tries to refill empty slots when choosing a parent
for a new child. The selectable pool remains capped by
`per-worker-connections-count`. Softly retired parents have the separate
bound described above.

### Exhaustion rules

The current parent line becomes exhausted in one of these ways:

- timer mode: its age becomes greater than `connection-duration-ms`
- counter mode: its opened child stream count reaches `connection-capacity`
- all modes: its concurrent live child count reaches `max-children`
- fixed connection count mode: cumulative age and CID count do not rotate parents; the live cap and keepalive policy apply
- absolute hard limit: the parent connection id reaches `4294967295`

An exhausted parent line is not closed immediately. It simply stops accepting new child lines. Existing child streams continue using it until they finish.

When an exhausted parent has no children, `MuxClient` retires it from selection and
closes it once pending encoded output has been handed off and no send is active.
A replacement parent can serve new children while the old parent waits for Resume.
The owned-parent inventory retains the old parent throughout that wait.

Child response lookup uses a per-parent hash index and remains average O(1). A
server resource-rejection `Close(cid)` finishes only that matching borrowed
child; the parent and unrelated siblings continue.

### Internal frame format

`MuxClient` and `MuxServer` share the same fixed header format:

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

Payload length is the framed data length after the header.

`1,048,576` bytes is the maximum payload of one `Data` frame, not a limit on one
child `Payload` callback. The encoder splits a larger callback payload into
consecutive `Data` frames of at most `1,048,576` bytes and preserves the exact byte
order. The checked aggregate encoded size (payload plus every 8-byte frame
header and an optional `Open` frame) must fit in `uint32_t`. If it does not, the
ordinary input buffer is recycled and only that child is closed; no partial frame
is published. Large splice batches instead use affected-parent refusal and their
complete-batch resource limit, described below. Allocation of the checked aggregate buffer follows the shift-buffer
fail-fast allocation contract, so an actual allocator refusal terminates rather
than forwarding a truncated encoding.

## Implementation details

### Detailed Behavior

#### Parent and child model

`MuxClient` keeps two kinds of lines:

- child lines: the logical streams coming from the previous node
- parent lines: the shared transport connections opened toward the next node

Each child line gets a 32-bit connection id (`cid`). That id is used inside MUX frames so the remote `MuxServer` can map traffic back to the correct child stream.

In timer and counter modes, `MuxClient` keeps one current reusable parent line per worker. The code calls this the unsatisfied line. As long as that parent is still allowed to accept more children, new child lines will join it. If another child arrives while the parent is at `max-children`, the arriving child needs a new parent. The old parent leaves selection and closes after its last child leaves and pending output is handed off.

In fixed connection count mode, `MuxClient` keeps `per-worker-connections-count` selectable parent slots per worker. It first prefers non-suspect parents below `max-children`, then uses rendezvous hashing within that health group. Each new child receives a worker-local selection key; each parent has a stable identity for its lifetime. Child count is a hard eligibility cap, not a ranking score. Existing children retain their original parent. If all eligible parents are suspect, selection still uses rendezvous among them. If every selectable parent is full or finishing, the new borrowed child receives Finish; no unbounded wait queue is created.

#### Data flow direction

- Child to parent transport: previous node -> `MuxClient` -> next node
- Parent transport back to child: next node -> `MuxClient` -> previous node

For payload, `MuxClient` adds the 8-byte header before sending data on the parent line.

For replies, it validates the parent frame header, looks up the child by `cid`, and forwards available Data body chunks to that child in byte order.

#### Pause and resume behavior

When a child line is paused or resumed by the previous node, `MuxClient` uses `FlowPause` and `FlowResume` frames for
that child's `cid`. `FlowPause` is sent as soon as the local child write side pauses.

If writing parent-delivered data to a child causes that child to pause, `MuxClient` queues later data for that child.
If the child paused before its first payload submitted `Open`, MuxClient submits `FlowPause` after that
`Open` and its complete first Data payload, provided the child is still paused and attached. This also applies to
large splice batches. A child that resumes before submission completes needs no deferred `FlowPause`.
Queued data is flushed when the child resumes. `FlowResume` is sent
once the child's queue drops below `child-buffer-resume-threshold`, allowing the peer to begin sending before the queue
is completely empty.

Queue pressure does not pause reads on the parent transport. A parent is shared by every child, so a parent read pause
taken for one indefinitely blocked destination also prevents unrelated child frames from being demultiplexed. That is
global head-of-line blocking even though the other streams and the parent transport are healthy.

Pressure is bounded by closing a child instead. If one child's retained queue charge reaches `child-buffer-limit`, that child is closed.
When incoming assembly plus attached child charge reaches `parent-buffer-limit`, beneficial incoming
compaction runs first. Remaining pressure closes the largest queued child with the oldest tie-break,
rechecking after each callback. Multiple closes may be needed; unrelieved pressure closes the parent.

Logical queue length remains the sum of application payload bytes and drives the `FlowResume` threshold.
A local child Pause needs no queued bytes to request `FlowPause`.
Zero-length `Data` is valid wire input but is consumed without a child callback or queued buffer.
It adds no logical payload activity.

The queue-capacity charge is a policy budget, not exact kernel memory or whole-process RSS. Allocator caches, queue-ring
storage, and the buffer pools' fixed baseline may remain allocated outside a particular live queue's charge.

Parent transport `Pause` stops parent-bound Payload, including Open, Close,
flow controls and Ping/Pong. Admitted frames share one FIFO and charge limit;
Resume continues their original order. A child submitting Data while transport is
blocked acquires an individual local producer hold after its complete payload or
splice batch is admitted. A direct submission that leaves transport paused also
holds its writer before returning. A transient Pause followed by Resume uses the
final state. Empty Data follows the same policy; control frames alone do not make
the referenced child a writer. Idle siblings below the aggregate threshold remain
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
splice-batch remainders. Incoming parent reads and unrelated parents remain active.

A candidate that would exceed `parent-write-buffer-limit`, or a queue reservation
failure, closes only the affected parent through normal local teardown. The
candidate and undeliverable output are recycled; the process is not terminated.
An unblocked direct write needs no FIFO allocation and is not constrained by the
retention limit. Small control frames use a fitting small pooled allocation with
chain padding. Parent loss immediately discards outgoing backlog, while existing
incoming child queues retain their separate detached-drain behavior.

An exhausted timer/counter parent with no remaining children stays in MuxClient's
owned-parent inventory until its queued final frames have been handed off and no
send is active. It is retired from new-child selection while waiting. Fixed
parents remain reusable unless softly retired. Worker Stop discards pending
output and closes all owned parents, including retired parents with no children.

A peer `Close` is ordered after earlier `Data` for the same `cid`. If the local child destination is paused,
`MuxClient` retains those earlier bytes and waits for Resume; it never forces Payload through Pause and sends local
Finish only after the queue is empty and writable. Later frames for that closed `cid` are discarded while unrelated
children on the parent continue normally.

When its parent transport is lost, `MuxClient` stops assigning new children
to that parent. It detaches the whole group before notifying any child. Credit Mux first transfers
complete pending input for established streams to their bounded queues.
A peer Reset cancels any undelivered suffix.
If several children are affected, or a child close on that parent is already in
progress, the owner worker delivers child callbacks on a later turn. Each writable child receives its
accepted bytes in order before Finish. A paused child counts toward the worker's
`detached-buffer-limit` and `detached-child-limit` as soon as it detaches. Reaching
either limit discards that child's backlog. An admitted paused child can drain on
Resume. Mux rejects new outbound child data after parent loss. The source owns
each child line and finishes it during shutdown.

#### Buffering and overflow handling

Replies wait only for a complete header or more body bytes, and for the rest of a Data frame whose child is paused or has queued Data. Available Data otherwise passes incrementally to the child; a retaining child queues the rest of each frame as one bounded entry. Other body bytes are consumed without delivery.

Current overflow limit:

- `1,048,584 bytes` of incomplete parent input, including the eight-byte header

If that limit is exceeded, `MuxClient` discards the incomplete parent remainder, closes the parent line, and applies
the same detached drain behavior to already parsed child queues.

### Worker shutdown

With Credit Mux, the worker cancels the credit, startup and close
deadlines. Shutdown discards staged bytes and settles sessions without waiting
for peer confirmation.

During worker quiescence, `MuxClient` stops its worker-local keepalive table and
switches terminal cleanup to discard retained MUX queues without sending
payload, Open/Close frames, or flow-control work. Each worker inventories every parent it creates independently
of selection, including connecting, idle, active, and retired parents. Worker stop
closes that inventory, removing its keepalive items and finishing attached children
toward their source owners. The dispatcher releases each line once its
participants and lifetime holds have settled. MuxClient then
destroys the empty table on the same worker. Previously detached
borrowed children may outlive the MUX worker hook; their state and exact queue accounting remain available until
their source owners send Finish. Final instance destruction requires both ownership and detached accounting to be
empty. Ordinary connection loss and ordered peer Close retain their normal backpressure-driven drain behavior.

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
| `required_padding_left` | `16` bytes |
