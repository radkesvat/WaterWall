<!--
Documentation version: 158
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ReverseServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ReverseServer.mdx, and all files must keep the same documentation version.
-->

# ReverseServer Node

## Overview

`ReverseServer` is the server-side peer for `ReverseClient`. It receives pre-opened reverse connections from one side, receives real traffic from the other side, and pairs those two halves together so data can flow through the reverse tunnel.

In practice, this node is used on the reachable side of a reverse tunnel setup.

Both incoming roles require an offer that allows TCP. The server commits
that choice before admitting a line to pairing.

## Typical placement

The reverse-link transport/listener feeds `ReverseServer`, whose next node must be the `Bridge` connecting it to the local/user traffic branch: `ReverseServer -> Bridge`. No node may intervene between them. The companion client-side rule is `Bridge -> ReverseClient`, also with no intervening nodes.

Both reverse nodes verify their required Bridge adjacency at startup. One side carries `ReverseClient` reverse links, while the paired Bridge branch carries the real peer traffic to attach to those links.


## Minimal practical example

The JSON below is a **node fragment**, not a complete config file.
Configure the paired Bridges and matching remote reverse node as shown above;
replace `shared-secret` and the named transport/service nodes for your deployment.

### Configuration Example

```json
{
  "name": "reverse-server",
  "type": "ReverseServer",
  "settings": {
    "reverse-secret-length": 640,
    "reverse-secret": "shared-secret"
  },
  "next": "bridge-reverse"
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"ReverseServer"`.

- `next` `(string)`
  The directly adjacent `Bridge` leading to the local/user traffic branch. No intervening node is allowed.

#### `settings`

The implementation works with an empty `settings` object. Optional fields tune
the reverse-link handshake signature.

### Optional `settings` Fields

- `activation-min-size` `(integer)`: minimum total activation size, default `64`.
- `activation-max-size` `(integer)`: maximum total activation size, default `1024`.

Both include the four-byte header, accept `4..65536`, and require `min <= max`.
Configure this range only on ReverseServer.

- `reverse-secret-length` `(integer)`
  Overrides the reverse handshake length.

  Default: `640`

  This value must be in range `1` to `1024`.

- `reverse-secret` `(string)`
  Changes the expected reverse handshake bytes by XORing the default handshake
  bytes with the ASCII bytes of this string repeatedly.

  `ReverseServer`, `ReverseClient`, and any `SniffRouter` reverse route in front
  of them must use the same `reverse-secret-length` and `reverse-secret`.

## Usage and troubleshooting

### Notes And Caveats

- `reverse-secret-length` and `reverse-secret` must match the peer
  `ReverseClient` and any `SniffRouter` reverse detector in front of it.
- It is tightly coupled to `ReverseClient` through the shared handshake format.
- If waiting data exceeds either buffering limit, the server closes the waiting connection.

## Implementation details

### What It Does

- Accepts pre-opened reverse connections coming from `ReverseClient`.
- Detects the internal reverse handshake on those connections.
- Keeps waiting reverse-side connections until a local peer is available.
- Keeps local peers until a reverse-side connection is available.
- Pairs one waiting reverse-side half with one waiting local half.
- Relays payload and pressure between the halves and coordinates their closure.
- Can move a waiting reverse-side line to another worker when pairing requires it.

This node is neither a pure chain head nor a pure chain end. It sits between two sides of a chain and matches them dynamically.

### Detailed Behavior

#### Two-sided matching model

`ReverseServer` works by pairing two different kinds of half-connections:

- reverse-side connections coming from `ReverseClient`
- local-side connections coming from the other side of the chain

The reverse-side half is recognized by an internal handshake. By default this is
`640` bytes of value `0xFF`; with `reverse-secret`, those default bytes are XORed
with the secret bytes repeatedly.

#### Reverse-side handshake processing

When payload arrives from the reverse side before pairing:

- handshake bytes are compared incrementally in constant time; only the received offset and accumulated mismatch are retained
- acceptance or rejection waits until the full configured handshake length arrives, so partial matching prefixes are not revealed through early closure
- if the complete handshake is invalid, that half-connection is dropped
- if the handshake is valid, the handshake bytes are removed
- the reverse-side half is placed into a waiting list
- any payload after the handshake is kept as buffered data until pairing happens

#### Local-side waiting behavior

Within each worker, the oldest waiting user gets the newest available
reverse link. For example, if users A and B arrive in that order on the
same worker and a link becomes available, A gets it. Workers have separate
queues, so users on different workers may connect in a different order.

A local/user half enters the waiting list during Init and attempts pairing without
waiting for application data. Early payload is retained under the existing waiting
limit until an authenticated reverse peer is available. An existing application
backlog remains queued after pairing while its consumer is paused.
After Est, an unpaired user source is paused. A fully authenticated reverse source
is also held while unpaired. Pairing sends activation and drains eligible older
bytes before releasing these holds. A source also waits for its
consumer to become ready. Holds and consumer pressure survive migration.

When a waiting TCP peer closes with no unread input, `TcpListener` can
report EOF while paused. The server removes that half from matching.
If data precedes the peer's FIN, the listener preserves it and delivers
the data before EOF when reading resumes.

#### Variable-size activation

A pair sends exactly one activation prefix before any user application bytes:

```text
4-byte big-endian total length | random padding | direct application stream
```

The total length includes the four-byte header and is in `4..65536`. Each pair
chooses a fresh random length between `activation-min-size` (default `64`) and
`activation-max-size` (default `1024`), inclusive. Both settings belong only to
ReverseServer; ReverseClient reads the advertised length without knowing the
configured range. Values must be integers in `4..65536`, with `min <= max`.

ReverseClient consumes the complete prefix, then opens its destination line.
No user payload is required, so a destination greeting can reach a silent user.
The prefix is also sent for users that send immediately; it always precedes
application data and never reaches the destination. There are no later activation
headers. Fragmentation and a prefix coalesced with application data are supported.

ReverseServer sends activation once in a separate buffer. Activation can cross
an advisory hold. If the receiver blocks its input, the server keeps the
prefix until that input opens. Buffered application bytes wait for a writable
consumer. The receiving transport may queue activation until it can write.

Random lengths avoid one fixed activation size. The plaintext length field and
traffic timing remain visible without an enclosing encrypted transport; this is
not a guarantee against traffic fingerprinting.

#### Pairing behavior

After pairing:

- reverse-side payload is forwarded to the local side
- local-side payload is forwarded to the reverse side
- each consumer’s current pressure controls the other half’s source

After an orderly paired Finish, the surviving half owns queued application bytes
that were accepted for it. The activation prefix, if still pending for that
half, precedes body bytes, and application output waits for a writable consumer. The
survivor stays with its original peer through delivery. WaterWall propagates
`Finish` after the last handoff. New connections continue to wait for a match.
Receiver closure or worker shutdown cancels the remainder. If required bytes
remain 30 seconds after the source submitted `Finish`, the survivor aborts.

Buffered application bytes preserve FIFO order during activation and initial replay.
Retained output waits for its consumer to accept each piece. Ready payloads
use direct forwarding.

#### Cross-worker pairing

Matching starts when a user arrives or a reverse link completes its
handshake. A spare must still accept activation before the server offers
it, matches it or moves it to another worker. A spare already closing is
skipped even while older input delays its Finish. The user keeps waiting
for a usable link. If a worker has no local match, it can request a link from
another worker. If that worker has already assigned its last spare, the
request continues through the remaining workers once. The user can stay
silent throughout the search.

Local and remote spares count against the same waiting demand. If a
reverse link is already on its way through PipeTunnel for the only waiting
user, a new local spare stays available for another worker. This matters
because each link can move only once.

#### Buffering limits

Each half has one application FIFO with inclusive limits of **2 MiB of
logical payload and 8 MiB of queue charge**, independent of the RAM profile.
Waiting data and startup replay share this budget. During activation and each
replay, `ReverseServer` also accepts at most 2 MiB and 1,024 additional deliveries
per half. These totals carry across worker turns and reset when replay begins.
Empty input consumes no entries. Handshake state and the separate activation
prefix are outside the application budget.

A refused admission closes the waiting half, or both halves if already paired.
A pending activation holds both sources. After activation each leg can
replay independently in pieces of up to 1 MiB. Ready payloads skip the
waiting FIFO. WaterWall queues cross-line deliveries on the receiving
line. By default both directions on that line share up to 8,128 KiB for
queued Payloads and a separate 64 KiB for queued WaterWall controls such
as Init, Est and Finish. These limits are independent of the per-half application FIFO.

#### Establishment semantics

`ReverseServer` does not use normal `est` callbacks in the same way as simple listener/connector tunnels.

Instead:

- both inlets start upstream and immediately report downstream establishment
- the user Bridge selects this endpoint directly, while reverse links enter through PipeTunnel
- after pairing both directions send downstream on the opposite line
- actual useful forwarding starts only after the reverse handshake is validated and a peer is paired

### Splice Support

ReverseServer materializes each complete splice payload into ordinary memory in
both directions while the half is unpaired. This covers handshake validation,
handshake removal, waiting FIFOs and replay when pairing moves to another
worker. Handshake completion alone does not end materialization: waiting storage
remains ordinary until pairing completes. Initial replay and application input queued behind older bytes or a paused receiver
also use ordinary storage. Ready paired payloads pass through
unchanged in both directions.

The internal PipeTunnel shares ReverseServer's splice capability and transfers
opaque payload buffers across workers. Existing waiting limits, callback mapping
and direct `ReverseServer -> Bridge` placement still apply. Splice activation
requires an eligible finalized chain and `misc.splice`.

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
| `required_padding_left` | `0` bytes |
