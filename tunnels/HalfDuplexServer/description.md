<!--
Documentation version: 156
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/HalfDuplexServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/HalfDuplexServer.mdx, and all files must keep the same documentation version.
-->

# HalfDuplexServer Node

## Overview

`HalfDuplexServer` is the server-side peer of `HalfDuplexClient`. It receives two separate inbound half-connections, matches them by an internal identifier, and reconstructs one normal logical line toward the next node.

In practice, this node is used together with `HalfDuplexClient` on the other side of the transport.

The server selects TCP on each incoming transport line. The reconstructed
application line offers exact TCP before its first upstream `Init`.

## Typical placement

A common layout is:

- transport-facing node before `HalfDuplexServer`
- `HalfDuplexServer`
- normal stream-oriented service nodes after it

`HalfDuplexServer` should usually sit opposite `HalfDuplexClient`.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

```json
{
  "name": "halfduplex-server",
  "type": "HalfDuplexServer",
  "settings": {},
  "next": "service-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"HalfDuplexServer"`.

- `next` `(string)`
  Required when `settings.pair` is absent. Receives the reconstructed logical line.
  Must be omitted when `settings.pair` is present.

#### `settings`

There are no required tunnel-specific settings in the current implementation.

### Optional `settings` Fields

| Setting | Type | Description |
| --- | --- | --- |
| `pair` | string | Optional name of a primary `HalfDuplexServer` in the same configuration. |

With no `pair`, this node is a primary and requires a nonempty `next`. With
`pair`, it is a secondary and `next` must be absent, including no `next: null`.
The primary does not need a reciprocal setting. Several secondaries may name the
same primary.

Startup rejects an empty, non-string, unknown or self-referencing `pair`, a target
of another node type, or a target that itself specifies `pair`. Pair chains and
cycles are therefore not allowed. Every server still requires its own previous
transport node.

## Usage and troubleshooting

### Alternative examples

A second transport can join the same pairing group by naming the primary server:

```json
[
  {
    "name": "hs1",
    "type": "HalfDuplexServer",
    "settings": {},
    "next": "vless-server"
  },
  {
    "name": "hs2",
    "type": "HalfDuplexServer",
    "settings": { "pair": "hs1" }
  }
]
```

Either upload or download may arrive through either server. The intro determines
its role; `pair` does not assign a fixed upload or download role to a node.

### Complete TLS/KCP Topology

One local TCP stream can upload over TLS/TCP and download over KCP/UDP. The two
client branches start at `HalfDuplexClient`; both server branches belong to the
same configuration:

```text
Client:
TcpListener -> VlessClient -> HalfDuplexClient
  upload   -> TlsClient -> TcpConnector == TLS/TCP ==> server TcpListener
  download -> KcpClient -> UdpConnector == KCP/UDP ==> server UdpListener

Server:
TcpListener -> TlsServer -> hs1 -> VlessServer -> TcpUdpConnector
UdpListener -> KcpServer -> hs2 (pair: hs1)
```

`hs1` and `hs2` share one pairing group, and the reconstructed application line
continues through `hs1` to `VlessServer` and `TcpUdpConnector`.
Both transport connections are initiated by the client. The path names describe
application payload directions; KCP still exchanges acknowledgements and control
traffic in both directions. Swap the client's `upload` and `download` values to
reverse the transport roles without changing the server's `pair` setting.

See the [complete TLS/KCP walkthrough](../../WaterWall-Docs/docs/03-examples/tunnels/halfduplex-split-transports.mdx)
and the [client/server configuration files](../HalfDuplexClient/examples/tls-kcp) for setup and execution.

### Notes And Caveats

- `HalfDuplexServer` is intended to be paired with `HalfDuplexClient`.
- `settings.pair` joins another server's pairing group and application path.
- The tunnel depends on an internal 17-byte intro shared with `HalfDuplexClient`.
- Waiting upload halves can buffer data, but waiting download halves are mostly just registered in the map.
- The current implementation uses a pipe-tunnel wrapper internally for cross-worker pairing.
- Each half receives `Est` downstream. The application starts once both halves match.
- `DownstreamInit` is disabled in the current implementation.

## Implementation details

### What It Does

- Accepts inbound half-connections from the previous node.
- Reads an internal 17-byte intro containing an exact role and a 128-bit pair ID.
- Matches upload and download connections that belong together.
- Creates one normal main line toward the next node after both halves are available.
- Forwards upload-side payload to the next node.
- Sends downstream replies from the next node back through the download-side connection.

This tunnel effectively turns two transport connections into one logical connection for the service-facing side.

### Detailed Behavior

#### Upload and download matching

Each incoming transport line begins in an unknown state.

`HalfDuplexServer` waits until it has the complete 17-byte intro, then reads the exact role byte and full 128-bit identifier sent by `HalfDuplexClient`.

From that block it extracts:

- the logical connection's full 128-bit pair ID
- whether this line is the upload side or the download side

The primary owns two hash maps shared by every server in its pairing group:

- upload-line map
- download-line map

If the matching peer half is already waiting, the server pairs them immediately.

If not, the half-connection is stored in the appropriate map until its partner arrives.

#### Main line creation

Once both halves are available:

- the primary `HalfDuplexServer` creates one main line toward its next node
- links that main line to the upload and download transport lines
- initializes the next node with that main line

After this point, the next node sees a normal single logical line and does not need to know that it came from two transport connections.

#### Data flow direction

- Upload half to main line: previous node -> upload line -> `HalfDuplexServer` -> next node
- Main line reply to download half: next node -> `HalfDuplexServer` -> download line -> previous node

The upload line is where client-originated payload enters.

The download line is where service replies are written back.

#### Handling of the first payload

The first upload-side payload includes both:

- the 17-byte intro
- the user's first real payload after that intro

When pairing succeeds, `HalfDuplexServer` strips the intro bytes and forwards any remaining upload payload to the newly created main line.
The pair ID is internal routing metadata. It does not authenticate either half
or protect the transport; configure security nodes when those properties are
required.

The download-side intro carries no user payload. It is consumed only for matching.

#### Worker handoff behavior

This tunnel is created through the pipe-tunnel wrapper so it can move a half-connection to the worker that already owns its matching partner.

If the upload and download halves arrive on different workers:

- the later line is piped to the worker that owns the earlier half
- pairing then continues on that worker

This is an important implementation detail because the two halves may not land on the same worker naturally.

Each server retains its own PipeTunnel wrapper. Cross-worker handoff uses the
arriving half's wrapper, and callbacks to a transport return through that half's
original server and branch. The primary owns the matching tables and main line;
responses use the download branch, while service-side pressure reaches the upload
branch. All branches belong to one assembled topology for line state, padding,
layer checks and lifecycle handling.

#### Temporary buffering

If an upload half arrives before its matching download half, the server buffers its payload until the pair is complete.

Current maximum buffered size for a waiting upload half:

- `131070 * max(1, ceil(L / 32768))` bytes, with `L` from the line pool's independent waiting-budget basis (64 KiB in S1/S2, 1 MiB in higher profiles)

If that limit is reached before the matching download half appears, the waiting upload line is closed.

Download halves are not buffered the same way. They are mainly stored as waiting entries until the upload side arrives.

#### Pause and resume behavior

A read hold on the download transport pauses the reply producer on the main line.
The server checks the current hold when it pairs the lines and when it changes.

A pause from the next side blocks upload input and pauses the upload producer. Once the service resumes, `HalfDuplexServer` replays earlier input before resuming the producer.

This matches the direction of traffic pressure:

- backpressure on downstream replies affects the main line
- backpressure from the service side affects the upload path

A half that was moved to another worker receives its payload through PipeTunnel.
While its consumer is paused, the receiving worker holds later buffers for
that direction in arrival order, including buffers already in its worker inbox.
The sending worker can see the pause on its next send. When the hold clears, the receiver
forwards held buffers until its consumer pauses again or the queue empties.
Once the queue is empty and the consumer is ready, the pipe resumes the producer.
For a download through Reality, this defers record allocation for held payload
until the download transport can accept more records.

PipeTunnel applies no configured size limit to these per-direction queues.
Memory use depends on how much data was already in flight and how much more the
producer sends while paused. The waiting-upload limit above applies separately
to halves that are still waiting for a match.

The server remains an endpoint for each exact line: it borrows the two transports
and owns the reconstructed main line. It stays active to map payload and
pressure and coordinate closure across all three lines. Service pressure
blocks the upload input. When the service becomes writable, the server
replays earlier input before resuming the producer.

#### Finish behavior

If an upload with a complete validated intro finishes before download arrives,
the server retains its pair ID and accepted body for up to 30 seconds from
upload Finish. The pairing group holds at most 64 such uploads and 8 MiB of
retained allocation charge. A matching download on another worker moves to the
record's owner through PipeTunnel. Entries with incomplete intros are discarded.

After pairing, upload Finish detaches that transport. When retained startup
bytes remain, their service drain starts on a later owner-worker loop turn.
On that turn the server checks whether the service is writable. It sends
the initial body and queued startup bytes in order, then one Finish. A download that closes independently
cancels its pending notification. The original 30-second deadline includes
any time spent waiting for a match.
Service closure or worker shutdown settles the remaining drain. An early
download failure while both transports are still attached aborts the pair.

If the service closes the main line, the server requests download closure
and schedules upload closure on the owning worker. A half on a secondary
branch closes through its own ingress on that worker. An independent
`Finish` or worker shutdown also settles a pending close.

Once the worker stops accepting new work, a final introduction cannot
start a new service. Each remaining transport closes through its owner.

Both transport halves receive `Est` downstream. The service line starts
upstream after matching. Neither role uses upstream `Est` or downstream `Init`.

### Splice and setup storage

Any delivery used to parse an intro or extend a waiting upload is materialized
completely, including body bytes accompanying the intro. Retained setup buffers
are ordinary. Pairing strips exactly 17 bytes and replays the retained body before
later direct traffic. After startup replay completes, upload and return traffic preserve ordinary
or splice wrappers, including across workers. Download-side input after its intro
is discarded without materializing its body.

The waiting-upload limit remains `131070 * max(1, ceil(basis / 32768))`, including
the retained intro: close at or above 262,140 bytes in S1/S2 or 4,194,240 bytes in
higher profiles. An available peer pairs before this waiting-limit check. These
are logical waiting limits, not a cap on ready deliveries or total physical memory.
Fresh materialization and grown waiting buffers retain onward padding.

Both nodes advertise `kNodeFlagSupportsSplice`. The client requires 17 bytes of
left padding for its upload intro; the server requires zero.
Actual splice reads require platform/build support, `misc.splice` enabled, and
support from every node in the expanded chain, including the server's PipeTunnel
wrapper and all neighbors. Ordinary buffers remain valid in every state.
`pair` does not change the wire format or read-preference behavior.

#### Ordering during main-line startup

Before submitting service `Init`, the server reserves the initial ordinary
body separately from later upload input. A startup barrier keeps even an
empty initial body ordered after `Init`. The first queued delivery pauses the
upload source until replay finishes and the service is writable.

Later input retained by this barrier has independent inclusive limits of 2 MiB
logical bytes and 2 MiB canonical allocation charge. Empty entries consume charge;
allocation capacity may exhaust the charge limit before the byte limit. Refusal closes the association rather than dropping TCP
bytes. The initial body is outside this new budget: its existing admission and
waiting-upload limits remain unchanged, including immediately pairable large
inputs.

All startup retention is ordinary. Splice deliveries joining the FIFO are
fully materialized with onward padding. The initial body precedes the FIFO.
Large bodies travel in ordered pieces of up to 1 MiB, with delivery and
pressure checked between writes. For a live upload, the server can combine
the final tail into one piece. During an upload close, it keeps entries
separate. A blocked service write stays subject to the same close deadline.

Replay begins on the owner loop after service `Init`. Each piece waits
for a writable service. The server releases the upload source only after
the last startup write settles and the service is ready. The barrier ends immediately before the final tail handoff, allowing
later arrivals to follow all older bytes. Ready forwarding preserves ordinary
and splice buffers. WaterWall queues cross-line deliveries on the receiving
line. By default both directions on that line share up to 8,128 KiB for
queued Payloads and a separate 64 KiB for queued WaterWall controls such
as Init, Est and Finish. These limits are independent of the startup FIFO.
Orderly upload `Finish` keeps
startup buffers on the owned service line until handoff or cancellation. Budget
cost is released as each entry is handed off or recycled.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd \| kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |

The waiting bound applies at initial publication and on later appends. Close occurs at or above 262,140 bytes in S1/S2 or 4,194,240 bytes in higher profiles; available peers pair before waiting limits apply.
