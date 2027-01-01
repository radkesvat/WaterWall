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
- Coordinates flow control and ordered close independently for each stream.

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
after a destination stops. Reactive Mux continues reading the carrier.
A delivery that exceeds the available receive capacity aborts the
stream receiving that delivery. Other children keep their queued data.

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
| `parent-write-buffer-pause-threshold` (Reactive Mux) | 1 | 4 | 4 | 4 | 4 | 4 |
| `parent-write-buffer-resume-threshold` (Reactive Mux) | 0.25 | 1 | 2 | 2 | 2 | 2 |
| `parent-write-buffer-pause-threshold` (Credit Mux) | 1 | 4 | 8 | 16 | 32 | 128 |
| `parent-write-buffer-resume-threshold` (Credit Mux) | 0.25 | 1 | 2 | 4 | 4 | 4 |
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

Reactive Mux checks queued and retained input against the child's
receive ceiling and the parent's available receive capacity. This includes
delivery records, segment metadata and temporary storage for splits. An exact fit is allowed with
or without a node budget. If the Payload would exceed either bound, the
child receiving it is aborted. Larger siblings keep their data.

After carrier loss, queued and retained child data stays charged until
consumption, transfer or cancellation. This includes writable queues
waiting for a turn, even with both detached limits disabled. The node
budget also covers later growth of a detached Reactive queue. Allow
separate headroom for temporary processing, pools and other nodes.

The detached limits apply per worker to blocked children. Reactive Mux
counts a child only while a hold blocks an undelivered Payload. Credit
Mux counts every paused destination. For example, a paused child with
only Finish left to send counts toward `detached-child-limit`. Its
empty packed queue adds zero bytes to `detached-buffer-limit`.

Reactive Mux keeps the entire write reservation until WaterWall releases
the parent line's outgoing queue budget. A later tunnel can still queue
output after Mux finishes, even if the queue was temporarily empty.

Each child or parent line can use **up to 64 KiB** for queued WaterWall controls
such as Init, Est and Finish, shared by both directions. These records
are allocated on demand outside the child, parent, detached and node budgets.
With 10,000 child lines at their control limit, allow up to **625 MiB**
extra. Allow separate space for the other direction of each line and
for private socket queues. Mux wire frames, including FlowPause and Close, still count as
data. `memory-budget` limits reserved buffer capacity only. Process RSS
can be higher.

### Credit Mux limits

Credit Mux exchanges a 24-byte preface before ordinary frames. Your receive
settings limit downloads. The peer's settings limit uploads. A small request can
use its protected 16 KiB even when other children have used all shared credit.
A larger first request waits for enough credit to send its first frame whole,
up to 1 MiB. A blocked destination leaves parent reads active.

- Both endpoints use the smaller `max-children`. If a client has attached
  more children during startup, it rejects excess unopened children.
  Losing accepted stream bytes aborts that child.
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
- A writer can buffer a burst while the carrier waits for its turn. A writer
  with unsent data pauses when either staging budget reaches half capacity.
  A blocked carrier, insufficient credit or peer FlowPause can stop it earlier.
  Each nonempty payload must fit within 8 MiB per child and 64 MiB per parent,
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

In Reactive Mux, all children share WaterWall's output queue on the
parent line. `parent-write-buffer-limit` replaces the usual data
allowance in the **upstream** direction. Every hop in that
direction counts queued and retained data, including output from later tunnels. The other
direction keeps its own budget. A parent cannot start if this direction
already has a different owner or its existing charge exceeds the limit.

WaterWall allocates queue space on demand. By default, Pause is one
quarter of the profile's write limit, capped at 4 MiB. Resume is one
sixteenth of that limit, capped at 2 MiB. These caps apply only to the
defaults.

[Credit Mux](#credit-mux-limits) validates both thresholds at startup.
It uses the hard limit to bound staging and applies pressure to each
writer independently of these thresholds.

Both protocols charge each buffer in bytes using
`sizeof(sbuf_t) + sbufGetTotalCapacity(buf) + kSbufAllocationAlignment`.
This includes padding and the full allocation for an ordinary buffer
or the logical capacity for splice. Reactive Mux also counts each delivery
record and the metadata of each retained segment. Kernel pipe capacity is
separate. Size process memory and descriptor limits independently.

| Setting | Default | Meaning |
| --- | --- | --- |
| `parent-write-buffer-pause-threshold` | By `ram-profile` | Stop accepting further child Data when outgoing queue charge reaches this value. |
| `parent-write-buffer-resume-threshold` | By `ram-profile` | Allow child Data again at or below this charge when the transport is writable. |
| `parent-write-buffer-limit` | By `ram-profile` | Maximum retained charge per parent, inclusive. |

Pause and the hard limit accept integers in `[1, INT_MAX]`. Resume accepts
`[0, INT_MAX]`. The effective values must satisfy `0 <= resume < pause < hard`.
Overriding the hard limit leaves both thresholds at their profile defaults
unless you also set them. A Resume threshold of `0` requires an empty output queue
and a writable transport. Booleans, strings, null, fractions, negatives
and out-of-range values reject startup. Invalid combinations report all
three effective values without clamping.

This `settings` example sets Pause to 2 MiB, Resume to 1.5 MiB and the
hard limit to 4 MiB.

```json
{
  "parent-write-buffer-pause-threshold": 2097152,
  "parent-write-buffer-resume-threshold": 1572864,
  "parent-write-buffer-limit": 4194304
}
```

In Reactive Mux, if the transport pauses after Mux has scheduled a frame,
that frame can still reach the next node. Mux checks again before sending
another frame, including a control. Children can still add Data to the queue
until its charge reaches the Pause threshold. Incoming traffic can continue.

- With the settings above, a Data batch that raises the charge from
  1.75 MiB to 2.25 MiB enters the queue whole. Mux immediately pauses
  that writer. Existing idle children remain free to start a write.
- If another child tries to write while Data admission is closed,
  WaterWall keeps the Payload in that child's input queue at Mux.
  Mux pauses that producer. New children inherit the restriction at startup.
- Once the transport is writable and the charge falls to 1.5 MiB or
  less, Mux can accept Data again. Each producer
  waits for its own queued input to drain before resuming. A peer FlowPause
  or a lack of space for the next batch can still hold that child.

The whole encoded batch must fit, even a single frame on an idle
connection. If earlier work can free space, WaterWall holds the child
producer and keeps the original Payload on its line. Each waiting writer
checks the available space again on its turn. Bytes already accepted by
Mux can count toward user quota even if the carrier later fails.

A partial header waiting for another frame cannot make room on its own.
If the batch cannot fit, the carrier closes. Before the client's first
Open for that child, only the child fails. If the source closes while a
batch waits, Mux keeps the child's place and tries to send Data before
Close within the original closing deadline.

Queued wire controls share the same space and order. They can still
enter while Data is paused. Earlier Data reserves no room for Close.
If a required control such as Close or server Pong cannot fit, the
carrier closes. Leave room for later tunnels too. A larger buffer
queued after a transformation can cross the Pause threshold or even
exceed the hard limit and close the carrier.

With `log-main-line-stats`, five-second samples include
`parent-output-queued-bytes`, `parent-output-queue-charge`,
`parent-output-queue-items`, `parent-transport-paused`,
`parent-sources-throttled`, `children-parent-write-paused`,
`children-peer-flow-paused`, `parent-output-throttle-ms`, and
`parent-output-last-throttle-ms`, plus the three effective settings.
The queued bytes and item count cover undelivered output at every hop
in the parent line's outgoing direction. The charge also covers storage
retained by receivers in that direction.
`parent-sources-throttled` and the current and last throttle durations
describe the shared restriction on Data. `children-parent-write-paused`
counts children actually held by that restriction. For example, a control
frame can bring the queue to the Pause threshold with no active writer, so
the count can be zero even with `parent-sources-throttled=yes`.
Throttle durations use the owner's 64-bit monotonic clock. Current duration is
zero outside a throttle episode. `parent-child-queue-charge` and
`parent-input-queue-charge` describe incoming storage. Logging remains optional
and has no role in flow-control progress.

`children-count` reports live child CIDs on this parent. In Reactive Mux,
`wire-session-count` matches it. In Credit Mux, `wire-session-count`
includes closing records even after the child leaves, and
`childs-read-paused` includes writers waiting for wire credit.

`children-close-pending` counts children still closing. In Reactive Mux
this includes writers draining their final input and lines that WaterWall
is finishing after their CID was released. In Credit Mux it includes
closing sessions waiting for DONE. Rejected Opens occupy wire slots
but never count as closing children.

`pressure stats` reports peak child and carrier queue usage in bytes,
charge and entries. The `pending-controls` field counts control entries
awaiting handoff at Mux in Reactive Mux and CIDs awaiting feedback in
Credit Mux.

For Credit Mux, check `staged-bytes` and `staged-charge` for unsent output
even when the carrier queue is empty. `canceled-bytes` counts uncommitted
bytes discarded, and `credit-blocked-us` sums time across children, so
simultaneous waits can exceed elapsed time.

Debug logs include direction, parent generation, child ID and pause sequence.
Generations are local to each instance and worker. Identify the same carrier
at both ends before comparing byte offsets.

These settings apply independently to every parent of this node. They are separate
from `parent-buffer-limit`, which covers incoming assembly and child receive storage.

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
  Positive ceiling for one child. The default depends on `misc.ram-profile`.
  Reactive Mux counts queued and retained input at every hop in the receive
  direction, including associated metadata. An exact fit succeeds.

- `child-buffer-resume-threshold` `(integer, bytes, optional)`
  Defaults to `524288` (512 KiB). Positive values are capped at
  `child-buffer-limit`. Reactive Mux accepts integers from `0` through
  `2147483647`. Zero disables byte-triggered FlowPause and requires an empty
  receive direction before FlowResume. Local Pause still requests FlowPause.
  Credit Mux requires a positive integer.

- [`memory-budget`](#node-memory-budget) (integer, bytes, disabled by default)
  Total buffer capacity reserved across this node's parents and workers,
  including queues retained after parent loss.

- `parent-buffer-limit` `(integer, bytes, optional)`
  Shared receive capacity for each carrier, including retained assembly.
  The default depends on `misc.ram-profile`. This limit can be smaller
  than the child ceiling. An exact fit succeeds in Reactive Mux.
  Only Reactive Mux with `memory-budget` omitted permits `0` to disable
  the aggregate limit. Individual child limits still apply.

- `detached-buffer-limit` `(integer, bytes, optional)`
  Per-worker charge limit for blocked children after parent loss.
  The default follows `misc.ram-profile`. Reaching it aborts the child
  whose backlog grew or became blocked. Zero disables this limit.

- `detached-child-limit` `(integer, optional)`
  Per-worker count limit for blocked children after parent loss.
  The default follows `misc.ram-profile`. Reaching it aborts the newly
  blocked child. Zero disables this limit independently.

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
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation, so this node is not meant to be used as a generic chain endpoint.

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

Reactive Mux consumes the validated eight-byte header and tracks the remaining body.
While a receiver blocks delivery, the parser can keep an incomplete
remainder together. Once complete, the remainder enters WaterWall's
ordered delivery queue even if the gate is still closed. If the receiver
opens the gate first, eligible bytes can move without another socket read.
A child that closes partway through a frame receives no more of it. The
parser skips its suffix before reading another header.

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

Reactive Mux charges ordinary buffers by their full capacity, including
padding. A splice buffer contributes its logical capacity. Both include
the buffer header and alignment overhead. Each queued WaterWall Payload
also contributes event metadata. A partial header keeps its actual
storage and segment metadata charged until it is consumed.
Use this formula for the buffer alone before adding event metadata.

```text
sizeof(sbuf_t) + sbufGetTotalCapacity(buf) + kSbufAllocationAlignment
```

Incoming assembly shares the parent budget with all bound child directions.
Mux compacts retained ordinary storage when a cheaper tier fits and keeps
eligible pipe bodies intact. These limits measure queue capacity. Pools,
kernel pipes, file descriptors and other runtime costs can remain allocated
after a queue drains.

Each Data frame carries at most 1 MiB plus its eight-byte header. The
first client Data also carries an eight-byte Open. A 1 MiB pipe body plus
a resident prefix may require several frames. Before consuming a split
input, Mux checks space for the whole batch, including ordinary fallback.
A pipe with sufficient nominal capacity can still run out of slots. A
fallback preserves bytes already moved and appends the remaining bytes
once. Queued frames remain owned by the parent even after their child
retires.

See the [Mux budget table](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/protocols/mux#queue-capacity-budgets),
[allocation example](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/protocols/mux#mux-allocation-and-data-flow) and
[edge cases](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/protocols/mux#mux-buffer-edge-cases).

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
writable, its active callback has returned and the output queue is empty.
Missed ticks produce one due probe. Blocked probes retry after about one
second. The reply clock starts immediately before handoff to the next node.
An unsent probe cannot make a parent suspect or retire it. Reactive Mux
queues Pong replies with other output under the same limit and Pause gate.
All timestamps use the owner's monotonic clock. After handoff, queuing in later
nodes, local Pause and wire transfer consume tolerance. Idle connections and one-way uploads
do not require application replies: the Mux peer answers independently.

At one quarter of tolerance (rounded down, at least 1 ms; 11250 ms by default),
fixed selection prefers non-suspect parents. At full tolerance, reply-deadline expiry
or a new-child request may softly retire a parent, including during Pause.
A replacement is created only on a new-child request. A late matching Pong
restores a still-selectable parent. A retired parent never rejoins selection.
Its existing children keep working until they finish. An unresponsive
parent with no children closes without waiting for Resume.

In Reactive Mux, keepalive expiry on an idle parent can discard whole
frames still waiting at Mux and then send Finish.
If any output is already queued at a later hop, WaterWall aborts that
carrier because the later hop may hold only part of a frame.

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

The first child Payload commits Open before Data. An orderly close with no
Payload sends Open and Close together. If the pair must wait, the child
keeps its original closing deadline. An abort before Open sends neither
frame. Transport establishment can proceed without the first Payload.

In fixed mode, MuxClient tries to refill empty slots when choosing a parent
for a new child. The selectable pool remains capped by
`per-worker-connections-count`. Softly retired parents have the separate
bound described above.

### Exhaustion rules

The current parent line becomes exhausted in one of these ways:

- timer mode: its age becomes greater than `connection-duration-ms`
- counter mode: its opened child stream count reaches `connection-capacity`
- all modes: its concurrent live child count reaches `max-children`
- in Credit Mux, all negotiated wire slots are in use, including those held by [closing sessions](#credit-mux-limits)
- fixed connection count mode: cumulative age and CID count do not rotate parents; the live cap and keepalive policy apply
- absolute hard limit: the parent connection id reaches `4294967295`

Existing children keep using their parent. A full fixed parent can
accept new children again when a slot opens. During normal retirement,
MuxClient waits for pending output to drain and for any closing Credit
sessions to finish, even after the last child leaves. A replacement
parent can serve new children while the old parent waits.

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
A single read can contain several complete frames and part of the next
one. The receiver drains complete frames in order. Only received bytes
occupy storage. An incomplete required header or body fails at EOF.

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

Each `Data` frame carries up to 1,048,576 payload bytes. A larger child
write becomes a sequence of frames in byte order. In Reactive Mux,
the complete encoded size, including every header and an optional `Open`,
must fit in `uint32_t`. An unrepresentable size closes only that child
without publishing a partial encoding.

## Implementation details

### Detailed Behavior

#### Parent and child model

`MuxClient` keeps two kinds of lines:

- child lines: the logical streams coming from the previous node
- parent lines: the shared transport connections opened toward the next node

Each child line gets a 32-bit connection id (`cid`). That id is used inside MUX frames so the remote `MuxServer` can map traffic back to the correct child stream.

In timer and counter modes, MuxClient keeps one selectable parent per
worker. If that parent is [exhausted](#exhaustion-rules) when a new
child arrives, MuxClient retires the parent from selection and tries
to open a replacement. Existing children keep their original parent.

In fixed connection count mode, `MuxClient` keeps `per-worker-connections-count` selectable parent slots per worker. It first prefers non-suspect parents below `max-children`, then uses rendezvous hashing within that health group. Each new child receives a worker-local selection key; each parent has a stable identity for its lifetime. Child count is a hard eligibility cap, not a ranking score. Existing children retain their original parent. If all eligible parents are suspect, selection still uses rendezvous among them. If every selectable parent is full or finishing, the new borrowed child receives Finish; no unbounded wait queue is created.

#### Data flow direction

- Child to parent transport: previous node -> `MuxClient` -> next node
- Parent transport back to child: next node -> `MuxClient` -> previous node

For payload, `MuxClient` adds the 8-byte header before sending data on the parent line.

For replies, it validates the parent frame header, looks up the child by `cid`, and forwards available Data body chunks to that child in byte order.

#### Pause and resume behavior

Reactive Mux uses WaterWall's delivery queue downstream toward the application.
The child's receive ceiling replaces the usual Payload allowance in that
direction. The reverse upstream writer keeps its own allowance.

Mux checks the current state of each destination, even when its queue is
empty. If the destination is paused, Mux requests FlowPause for that CID.
A pause that clears before the check needs no wire message. A receiver
that must stop delivery also blocks its own input. Earlier Data can keep
moving through other hops. Carrier reads and sibling traffic stay eligible.

Reactive Mux measures queued logical Payload bytes across every hop toward
the destination. A decoder's retained header prefix still uses memory, but
it does not trigger FlowPause by itself. This lets the next fragment arrive
even with a threshold of one byte. With a positive `child-buffer-resume-threshold`, a sustained
backlog at or above the threshold requests FlowPause. A fresh delivery gets
one attempt before triggering pressure unless it is already blocked.
FlowResume requires the backlog to fall strictly below the threshold.
With zero, every queued Payload must leave the receive direction, including
empty Payloads generated by another node.

While the application edge is open, a matching FlowResume waits for startup,
local pressure and blocked Payloads on that path to clear. If the application closes with a
write still waiting, MuxClient releases the reader's hold
and discards further replies. The reverse writer follows the independent
[parent write settings](#parent-write-buffering).

If the application pauses before Open, MuxClient checks again after
admitting Open and the complete first Data batch. If still needed,
FlowPause follows that batch. If the destination is writable again before
Open, Mux can skip FlowPause.

A timer or counter parent that has stopped accepting children stays
in the worker inventory until its final frames leave the queue. A sealed
carrier edge excludes it from selection immediately.

Reactive Mux removes the CID from routing on peer Close and ignores
later Data for that CID. Earlier bytes and any pending Init stay ahead
of Finish at each receiver. A blocked receiver can drain them after
Unblock. A receiver flushing private output may defer Finish. All of
this work shares the child's original closing deadline. Losing required
bytes or running out of time aborts that stream.

When the carrier stops accepting output, Mux stops new associations,
probes and writes. On carrier loss, Mux detaches every sibling before
notifying any of them. In Reactive Mux, WaterWall can deliver earlier
data after the Mux slot retires. In Credit Mux, each surviving child
drains its packed queue and waits for a writable destination before
Finish. The [node budget and detached limits](#node-memory-budget)
apply throughout the drain.

See [parent loss and detached delivery](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/protocols/mux#parent-loss).

#### Buffering and overflow handling

After processing ready frames, a parent can retain a partial header or up
to 1 MiB of Data for the current frame. If a known child's incomplete
Data exceeds the available receive budget after compaction, abort that
child and skip its suffix in order. Invalid framing or unassignable
input that cannot fit fails the parent. See [Byte streams and UDP](#byte-streams-and-udp).

### Worker shutdown

Quiescence stops new admissions, probes, flow-control work and ordinary
wakes. Shutdown cancels residual deliveries and deferred closes without
waiting for a peer or deadline. Credit Mux also settles its independent
sessions and discards staged bytes. Keep worker accounting available
until all remaining lines release their bindings and charges.

MuxClient aborts all remaining owned carriers, including idle and retired
parents. Worker shutdown sends no Finish. A borrowed application line can
outlive this worker hook. Its owner and the dispatcher settle the remaining
delivery.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice`, `kNodeFlagPreferLargeTcpBuffers` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `16` bytes |
