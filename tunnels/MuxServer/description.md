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

Node fragment; define the referenced neighbors and peers in the same deployment.

Feed this fragment from the reliable byte stream coming from MuxClient and define `service-side-node` for each decoded child. Empty settings use the defaults; child limits and parent buffering can be selected below.

```json
{
  "name": "mux-server",
  "type": "MuxServer",
  "settings": {},
  "next": "service-side-node"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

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
output Pause and share the ordinary FIFO and parent write charge limit. Resume
preserves their token order and their order relative to application frames. A
nonempty Ping closes its parent through normal protocol-error cleanup.

#### Parent write buffering

Each parent has a lazy FIFO of encoded outgoing buffers, shared by its children.
The following optional settings measure **queue-capacity charge in bytes**:
`sizeof(sbuf_t) + sbufGetTotalCapacity(buf) + kSbufAllocationAlignment`.
Ordinary capacity is resident allocation; splice capacity is logical geometry.
Padding is included once. Kernel pipe capacity and control storage are not added;
this is not a physical memory, descriptor, or RSS limit.

| Setting | Default | Meaning |
| --- | --- | --- |
| `parent-write-buffer-pause-threshold` | `134217728` (128 MiB) | Pause attached child producers when retained charge reaches this value. |
| `parent-write-buffer-resume-threshold` | `4194304` (4 MiB) | Release parent pressure at or below this charge while transport is writable. |
| `parent-write-buffer-limit` | `536870912` (512 MiB) | Maximum retained charge for each parent; equality is allowed. |

Pause and hard limits must be integers in `[1, INT_MAX]`; resume accepts
`[0, INT_MAX]`. The effective tuple must satisfy `0 <= resume < pause < hard`.
Omitted settings use their defaults. Resume defaults to `4194304` (4 MiB)
independently of pause. Explicit values are honored; `0` requires an empty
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

The gate uses retained queue charge (`sbufGetQueueCharge`), including header,
capacity, padding and alignment, rather than wire length. Resume runs before the
next FIFO pop, after the prior delivery returns. Synchronous resumed output
appends behind existing frames and complete splice batches. A new pause stops
an interrupted Resume pass; the FIFO of locally held children preserves later
release opportunities. Init/Est completion reconciles deferred producer permission.
Peer FlowPause and terminal close remain independent reasons to stop a source.

The default releases held producers when outgoing queue charge is at or below
4 MiB and the transport is writable. The 512 MiB limit is per parent,
allocated on demand, and is not an RSS, socket-buffer or FD bound.
Already-admitted Data can still reach a peer-paused child; the default 128 MiB
child and 512 MiB parent receive budgets can shed children or close that parent.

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

These settings apply independently to every parent of this node. They are separate
from `parent-buffer-limit`, which bounds incoming assembly plus attached child queues.

### Optional `settings` Fields

- `child-buffer-limit` `(integer, bytes, optional)`
  Maximum queue-capacity charge per paused child line before `MuxServer` closes that child stream.
  Ordinary entries charge actual capacity (including padding), the buffer header, and alignment overhead.
  Splice entries charge logical sbuf capacity plus sbuf/alignment overhead, including reserved padding once.

  Default: `134217728` (`128 MiB`).

- `child-buffer-resume-threshold` `(integer, bytes, optional)`
  Logical queued-payload low-water mark for sending `FlowResume` after the local child becomes writable. The frame is
  sent once the sum of queued application payload bytes falls below this value, allowing the peer to restart before
  the queue is completely empty. It must be greater than `0`; its configured numeric value is capped to
  `child-buffer-limit`.

  Default: `524288` (`512 KiB`). Raising it resumes the peer earlier and may reduce high-RTT throughput gaps, at the
  cost of weaker hysteresis and potentially more pause/resume cycling.

  The resume threshold uses logical payload bytes. Queue-capacity charge is used by the hard retention budgets.

- `parent-buffer-limit` `(integer, bytes, optional)`
  Per-parent queue-capacity budget for incoming assembly plus all attached child queues.
  On reaching it, beneficial incoming compaction precedes largest-child shedding; ties prefer the oldest child.
  Recovery may close several children or, if pressure cannot be relieved, the affected parent.

  Default: `536870912` (`512 MiB`). Set to `0` to disable the aggregate budget; `child-buffer-limit` still bounds each
  individual child. The value may intentionally be lower than `child-buffer-limit`.

  Each parent has an independent retained-state limit, with transient delivered input excluded from an instantaneous ceiling.

- `max-children` `(integer, optional)`
  Hard maximum attached live children on one parent transport. Default: `10000`.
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
  `misc.ram-profile`, as shown below. Reaching it aborts only the newly detached blocked child. Set to `0` to disable
  this aggregate bound.

- `detached-child-limit` `(integer, optional)`
  Per-worker count limit for blocked children retained after parent loss. The default depends on the global
  `misc.ram-profile`, as shown below. Reaching it aborts only the newly detached blocked child. Set to `0` to disable
  this aggregate bound.

  | RAM profile | Default detached charge | Default detached children |
  | --- | ---: | ---: |
  | S1 (`minimal` / `ultralow`) | `33554432` (`32 MiB`) | `4096` |
  | S2 | `80740352` (`77 MiB`) | `5677` |
  | M1 (`client`) | `127926272` (`122 MiB`) | `7258` |
  | M2 (`client-larger`) | `174063616` (`166 MiB`) | `8838` |
  | L1 | `221249536` (`211 MiB`) | `10419` |
  | L2 (`server`, the global default) | `268435456` (`256 MiB`) | `12000` |

  Defaults are linearly interpolated over the six ordered RAM-profile tiers, with the charge limit rounded to the
  nearest whole MiB. An explicit setting overrides the profile-derived value independently for that limit.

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

  The log keeps `parent-line-read-paused=no` for compatibility. Its `parent-child-queue-charge` and
  `parent-input-queue-charge` fields report the separate charges whose sum is limited by
  `parent-buffer-limit`, not logical payload bytes. It also reports
  `children-close-pending`, along with `wid`, parent-line write pause state, child count, child read-pause count, and
  child write-pause count.
  Default: `false`.

## Usage and troubleshooting

### Configuration Example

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
- `UpStreamEst` and `DownStreamInit` are disabled in the current implementation.
- A duplicate `Open` for an already indexed `cid` is a protocol violation that closes the parent.
- A service-side Finish or orderly worker shutdown may discard residual detached data. Worker shutdown forwards no
  queued Payload, even for a writable child, before closing every remaining owned child.
- The detached drain changes no MUX wire bytes or peer capability requirements.

## Advanced behavior

### Byte streams and UDP

Each child is an ordered byte stream. Neither the original Payload callback
boundary nor the MUX Data frame boundary is part of the child contract. A frame
may produce several nonempty child Payload callbacks as its body arrives. For
example, a frame declaring 64 KiB can deliver its first available 4 KiB without
waiting for the other 60 KiB. Later frames on the same parent still follow the
current frame's remaining bytes. A child's first Data frame is the exception: it
is delivered whole, because `VlessServer` and `TrojanServer` take a credential
split across their first Payload callbacks for a probe.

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

`parent-buffer-limit` (512 MiB by default) covers incoming frame assembly plus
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
this combined finite bound; it introduces no other aggregate cap.

`child-buffer-limit` remains 128 MiB by default and rejects equality. Outgoing
parent queues remain separate: their default pause threshold is 128 MiB, resume
threshold is 4 MiB, and hard limit is 512 MiB; hard-limit equality is permitted.
Detached queues retain their per-worker settings and zero/unlimited meanings.
The FlowResume threshold counts
logical payload bytes; FlowPause follows the local child pause state. Ordinary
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
Pool sizes, pipe targets, protocol limits and JSON defaults remain unchanged.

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

Limits count concurrent live state rather than historical CIDs, so destroyed
children free capacity and parent transports remain reusable for their full
transport lifetime. There is no MUX wire-format change.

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
only that parent through normal parent-loss cleanup. After a valid Data header,
the decoder delivers available body bytes incrementally; it does not wait for the
whole frame. For a paused child, or one with queued Data, the incomplete body
instead stays in incoming assembly and joins that child's queue as one entry when
the frame ends. Data for an unknown or closed CID is discarded incrementally. Empty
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
order. The complete encoding, including all headers, must fit in `uint32_t`;
an unrepresentable encoding recycles the input and closes only that child.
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
- calls upstream `init` on the next node for that child line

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
- upstream Finish and owned-line destruction happen only at the empty-and-writable barrier

During normal operation, if a child finishes from the service-facing side, `MuxServer` sends a `Close` frame back on the parent line.

When its parent transport is lost, `MuxServer` clears the borrowed parent's MUX
state immediately. If several children are affected, or a child close on that parent is
already in progress, the owner worker delivers child callbacks on a later turn. Each
writable child receives its accepted bytes in order before Finish. A paused child
counts toward the worker's `detached-buffer-limit` and `detached-child-limit` as
soon as it detaches. Reaching either limit discards that child's backlog. An
admitted paused child can drain on Resume. Mux rejects new outbound child data
after parent loss. `MuxServer` owns the child lines and destroys each one when
its close completes.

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
`FlowPause` follows the local child pause state, independently of queue length.
Zero-length `Data` is consumed without a child callback or queued buffer and remains non-activity
for child idle timing.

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

Release snapshots reference every locally held line before the first callback;
callbacks may destroy siblings or the parent. Only surviving, attached, open,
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

MuxServer borrows its parent lines: local overflow destroys its parent state and
notifies the parent owner, while MuxServer itself closes its owned children.
Rejected-Open Close replies use the same FIFO as Data and other controls.

#### Buffering and overflow handling

Incoming MUX waits only for a complete header or more body bytes, and for the rest of a Data frame whose child is paused or has queued Data. Available Data otherwise passes incrementally to the child; a retaining child queues the rest of each frame as one bounded entry. Other body bytes are consumed without delivery.

Current overflow limit:

- `1,048,584 bytes` of incomplete parent input, including the eight-byte header

If that limit is exceeded, `MuxServer` discards the incomplete parent remainder, finishes the parent line toward the
previous side, and applies the same detached drain behavior to already parsed child queues.

### Worker shutdown

During worker quiescence, `MuxServer` detaches its idle timer and switches terminal cleanup to discard retained
MUX queues without sending payload, Close frames, or flow-control work. Its worker-local child idle table
inventories every owned child, attached or detached. Worker stop drains the complete table, releases each child’s
queue charge and live reservation exactly once, finishes toward the child destination, and destroys the child.
A borrowed parent can remain alive with valid MUX state and outgoing backlog until its actual owner sends Finish later. The idle
table is destroyed on its worker after drain; aggregate live-child checks run after all workers have stopped.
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
