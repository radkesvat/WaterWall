<!--
Documentation version: 156
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ReverseClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ReverseClient.mdx, and all files must keep the same documentation version.
-->

# ReverseClient Node

## Overview

`ReverseClient` opens spare outbound connections to `ReverseServer`.
When the server assigns a user to a spare, the client initializes the
local destination through Bridge and forwards data in both directions.

The client publishes TCP on both of its owned lines before initializing
their respective branches.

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

These are chain-design rules that users must follow. The code does not
automatically enforce either adjacency requirement. Transport or processing nodes
must be placed outside these two gaps; the outbound path after `ReverseClient`
may still contain the transport nodes shown in its placement diagram.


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
- Once assigned, opens a line toward the previous node and forwards payload in both directions.
- Replenishes the spare pool on activation and healthy expiry, with backoff after failures.

This node is neither a pure chain head nor a pure chain end. It behaves like a local inbound source for the previous node, while it also consumes an outbound path through the next node.

### Detailed Behavior

#### Startup behavior

At startup, each worker counts queued opens, connecting links and
established unused links toward its own `minimum-unused` target. During
normal refill, up to four opens can be queued or connecting per worker at
once. As they complete, the worker can start more to reach its target.
Activation removes the link from the spare pool and triggers refill.

If an opening fails or a link closes before activation, the worker backs
off to avoid constant retries. After outstanding opens settle, it tries
one link at a time. The base delay starts at 500 ms and doubles after each
retry up to 30 seconds. Each delay varies by up to 25% around its base.
Successful activation or normal expiry of a healthy spare restores normal
refill. Est alone does not reset the delay.

#### How a reverse connection is created

For each spare reverse connection, `ReverseClient` creates two internal lines:

- one line that goes to the next node and carries the real transport
- one paired local-facing line that will later be exposed to the previous node if the reverse connection becomes active

After the outbound Init returns with the transport line alive, the client
sends the handshake once, without waiting for Est. If Init returns with a
Pause still in effect, the handshake waits for Resume. Closing the link
before Resume cancels the pending handshake. The client closes a link if
it receives nonempty input before handing the handshake to the next node.

The default handshake contains 640 bytes of `0xFF`. If `reverse-secret` is
configured, each byte is XORed with the corresponding byte of the repeated
secret. `ReverseServer` uses the same settings to recognize spare links.

#### When a spare connection becomes active

The client waits for the complete one-time activation prefix from
`ReverseServer`. Its four-byte big-endian length includes the header and
must be in `4..65536`. Only the server configures the size range. The
client caches the header and skips padding in chunks of at most 256 bytes.
A malformed length closes the pair. Fragments share the original spare deadline.

Once the prefix is complete, the client removes the spare deadline, moves
the link from connecting or unused to active, requests a replacement and
initializes the local destination through Bridge. The destination can send
a greeting before the user writes anything. Only application bytes reach
the destination, including bytes received alongside the prefix.

During destination Init and the initial handoff, nested input waits behind
older bytes. The initial body and waiting input share limits of 2 MiB of
logical payload and 8 MiB of queue charge. One initial dispatch also limits
cumulative nested input to 2 MiB and 1,024 deliveries. Empty input consumes
no entries. Overflow closes the pair. Once replay ends, application data
flows directly without further activation headers or these backlog limits.

#### Data flow direction

After pairing:

- Local side to remote side: previous node -> `ReverseClient` -> next node
- Remote side to local side: next node -> `ReverseClient` -> previous node

Pause and Resume are forwarded across the paired lines, including repeats.
Before destination Init, the client remembers a transport Pause until Resume.
It relays any outstanding Pause after Init returns, before the initial body.
Already admitted application bytes still drain in FIFO order through Pause.
The node remains active because every delivery maps between two different lines.

#### Connection lifecycle and replenishment

When either side closes, `ReverseClient` removes the pair from its
worker's inventory, updates the counters and clears any spare deadline.
It finishes the other side if that side has started, then destroys both
owned lines. Activation already requested a replacement, so closing an
active pair does not by itself create another spare. At shutdown the worker
cancels retries, settles queued opens and closes its connecting, unused
and active links.

#### Spare lifetime

The client starts the `unused-timeout-ms` clock when it opens a link.
It varies each deadline by up to 15% to spread out replacements. With the
default, the selected lifetime is 25.5 to 34.5 seconds. The idle sweep may
run later. The same deadline covers connection setup, a paused handshake
and an incomplete activation prefix. Active links have no spare deadline.

A link that reaches its deadline after Est and handshake handoff, with no
activation bytes received, expires normally. If setup is still incomplete
or only part of the prefix arrived, the expiry counts as a failure.

#### Establishment semantics

A connecting reverse link enters the unused pool when the next node reports Est.
Activation can also arrive during or after the handshake send, before Est.
Completing it moves the link directly from connecting to active. Late or repeated Est marks
transport readiness without changing an active pair's counters or creating
another replacement spare.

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

### Splice support

The reverse handshake is generated in ordinary memory. Activation parsing consumes
only the prefix bytes through representation-aware helpers; an accompanying
application body can retain its private pipe. Ready application payloads pass
through unchanged in both directions. Nested startup input retains its ordinary
or private-pipe representation in FIFO order. Closing during destination Init settles
retained application bytes exactly once. Both reverse nodes support eligible
splice chains; keep the direct Bridge -> ReverseClient adjacency.

Ordinary fallback buffers remain accepted. Splice requires a supported Linux build, `misc.splice` enabled, no packet nodes, and support from every node in the finalized expanded/merged chain. The capability flag does not bypass these checks. No performance improvement is promised without measurement.
