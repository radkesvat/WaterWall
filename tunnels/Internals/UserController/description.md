<!--
Documentation version: 159
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/UserController.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/UserController.mdx, and all files must keep the same documentation version.
-->

# UserController Node

## Overview

`UserController` is a middle node for stream or datagram normal lines that enforces per-user limits for traffic-serving chains.

It does not open sockets or perform protocol parsing. It sits behind a node that authenticates users (such as
`Socks5Server`) and in front of the outbound side of the chain (such as `TcpConnector`). For every authenticated line
it admits or rejects new connections, accounts traffic, and closes connections that are no longer allowed.

## Typical placement

`Socks5Server` creates and inserts an internal `UserController` automatically in authenticated mode, so a SOCKS5 chain
should normally be configured without a visible `UserController` node:

```text
TcpListener <--> Socks5Server <--> TcpConnector
```

Manual placement is still useful for other tunnels that call `lineAddUser()` themselves.

`UserController` must be placed upstream (next) of a node that records the authenticated `user_handle_t` on the line with
`lineAddUser()`. It reads the current handle with `lineGetCurrentUser()` and resolves it through the configured
`AuthenticationClient` node. Lines without a valid user handle (for example a `Socks5Server` in `no-auth` mode) are
passed through without enforcement.

WireGuardServer connection mode inserts PTC, user binding and UserController
before the configured outbound node. Accounts are attached to each inner TCP/UDP
line before Init. WireGuard carriers and persistent packet lines consume no user
connection or inner-IP reservations. Source-IP admission uses the preserved inner
client source, so endpoint roaming does not change IP slots.

On normal lines `Init` arrives from `prev`. The controller handles payloads
in both directions. See [Direction Awareness](#direction-awareness-upload-vs-download).

`UserController` does not open sockets; it requires both a `prev` and a `next` node.

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

This is a manual instance for a custom authenticating node, not a complete authentication chain. Define `auth-client` and ensure the authenticating node supplies/promotes the identity as described below. Use the existing managed-proxy placement when the protocol node inserts the controller itself.

```json
{
  "name": "user-controller",
  "type": "UserController",
  "settings": {
    "auth-client-node-name": "auth-client",
    "payload-mode": "stream",
    "sweep-interval-ms": 1000,
    "verbose": false
  }
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"UserController"`.

#### `settings`

- `auth-client-node-name` `(string, required)`
  Name of an existing `AuthenticationClient` node in the same config file. It must point to an `AuthenticationClient`,
  not to `UserController` itself.

- `payload-mode` `(string, required for manual instances)`
  Exactly `"stream"`, `"datagram"`, or `"dest_context->protocol"`. The last option reads TCP/UDP destination metadata once
  during Init. Internal creators bind a metadata resolver instead; conflicting or missing sources are rejected.

- `verbose` `(optional boolean, default: false)`
  Reserved for additional debug logging.

- `sweep-interval-ms` `(optional integer, default: 1000)`
  How often each worker checks open managed lines for disabled, expired, removed, or over-quota users that have gone
  idle and are not currently sending payloads.

`UserController` does not enforce live `devices` occupancy. Stored/exported device limits and diagnostic device
gauges remain available; they do not provide a live device reservation limit.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "user-controller",
  "type": "UserController",
  "settings": {
    "auth-client-node-name": "auth-client",
    "payload-mode": "stream",
    "sweep-interval-ms": 1000,
    "verbose": false
  }
}
```

`auth-client` must be a configured `AuthenticationClient` node in the same config file. `UserController` only finds and
uses that node instance; it does not create an authentication client.

### Enforced Limits

`UserController` reads each user's `limit` block from the local `AuthenticationClient` users table. A limit of `0`
(or a missing field) means unlimited. The following limits are enforced:

- `connections-out`
  Maximum number of simultaneous outbound connections (lines) the user may hold. `connections-in` is intentionally
  ignored; both fields conceptually mean "line count", and only the outbound count is tracked. When the limit is
  reached, the next connection is rejected.

- `ips`
  Maximum number of distinct source IP addresses the user may use at the same time. With `ips: 1`, a second device
  connecting from a different IP is rejected while the first IP still has an open connection. A new connection from an
  already-counted IP is always allowed.

- `time`
  Expired users (`expire-at-ms`, or `expire-after-first-usage-ms` after first usage) may not open new connections and
  their existing connections are closed.

- `traffic` (`up` / `down` / `total`)
  Each delivery's actual bytes are passed at handoff to AuthenticationClient, which applies its `traffic-multiplier` once and advances
  cumulative charged upload/download counters. When the quota is reached, new
  connections are rejected and already-open connections are closed. Quota is charged at onward handoff, independently
  of bandwidth enforcement.

- `enabled`
  Disabled users (`enabled: false`) may not open new connections and their existing connections are closed. The node
  never writes the `enabled` field; it only reads it.

When any of these conditions causes a rejection or a close, a warning is logged. `UserController` never modifies user
configuration (passwords, limits, expiry, enabled state); it only updates process-local runtime usage and the synced
cumulative traffic counters.

New managed lines use AuthenticationClient cached-admission availability. Existing managed lines keep accounting,
payload expiry checks, idle sweeps and reservation release during ordinary outages or explicit credential rejection.
Cached quotas and reservations are local; multiple disconnected clients may overshoot aggregate quotas. Relative
expiry starts with the first positive measured arrival, even while duration is initially zero; enabling duration
later uses that retained age. Explicit duration and absolute-date edits recompute their components independently.

### Notes And Caveats

- This node requires `AuthenticationClient`; node creation fails if `auth-client-node-name` is missing or wrong.
- This node does not require left padding and does not prepend in-place.
- This node is not a packet tunnel and does not use packet-line semantics.
- Bandwidth enforcement is provided by UserController itself; no SpeedLimit node is inserted.

## Advanced behavior

### Bandwidth And Payload Framing

`limit.bandwidth.u` / `up` and `.d` / `down` are actual logical bytes per second. Zero means unlimited;
the full unsigned 64-bit range is supported. One user's upload and download allowances are independent and shared
by every connection, controller and worker using the same `AuthenticationClient` instance. Other users and other
client instances have independent allowances. This is local enforcement, without coordination between machines.
`traffic-multiplier` changes charged quota bytes only; it never changes rates, bursts, queue sizes or clocks.

For finite rate `R`, ordinary burst capacity is `max(1, ceil(R / 10))` bytes: approximately 100 ms, with a one-byte
minimum at very low rates. Contending eligible queues receive bounded FIFO turns. A whole datagram can hold its turn
while earning credit; fairness does not promise equal latency. Streams retain excess bytes in FIFO order and may split a delivery. Datagrams remain whole and ordered,
including empty datagrams, which consume no rate or quota. A datagram larger than ordinary burst capacity earns its
complete credit before release, even at 1 byte/s; the instantaneous burst has a one-datagram exception. Idle time before
that head became eligible supplies only ordinary burst credit. Canceling or pausing the head releases its turn and
clamps transferable credit to ordinary capacity. Payloads over 65,535 bytes are refused in datagram mode; smaller
protocol-specific limits still apply.

Both directions share the following limits. Allocation charge includes
prepared fragments and the source, destination, names and ports kept for
each queued datagram. Each direction with queued work needs one ticket.

| Scope | Logical bytes | Allocation charge | Queued direction tickets |
| --- | ---: | ---: | ---: |
| One managed line | 1 MiB | 2 MiB | 2 |
| One user in one AuthenticationClient | 4 MiB | 8 MiB | 1024 |
| One AuthenticationClient | 64 MiB | 128 MiB | 16384 |

These are resource ceilings, not configurable bandwidth rates. Stream admission refusal aborts
the affected line and discards retained bytes. Datagram overflow drops
only the newly refused datagram. Accepted FIFO entries survive.
Required timer or continuation refusal closes the affected line in either mode.
The stream shaper can retain one accepted input per direction.
Additional in-flight input waits in WaterWall's separate line queue.
WaterWall reopens that input after the final handoff, then waits for
replay to finish and consumer pressure to clear before resuming the producer.

When a stream reader leaves permanently, the controller discards its queued
replies without charging quota. It releases their queue reservation and
the associated hold so earlier writes in the other direction can finish.

The controller charges only delivered bytes. When the receiving hop blocks
delivery, the shaper keeps its queued data and yields its turn to other lines
using the same account. Reverse traffic remains independently eligible.
When a consumer pauses, a line waiting for credit yields its turn to
other lines on the same account. It rechecks credit when output reopens. On streams,
both the consumer and the shaper must release their holds before the
source resumes. Datagrams can still enter the bounded FIFO while
waiting for rate credit. Datagram backlog alone never pauses the
producer, since UDP adapters can drop arrivals while paused. The producer still sees
consumer pressure. Once the hold clears, the controller retries the
queued datagrams in order.
If that destination has closed, the controller discards its queued
datagrams without charging quota and frees the account's turn for
other lines, even while a reply keeps the association open.

The first positive arrival starts first-use expiry and reporting, including
offline and discounted traffic. Each slice reserves its rate credit before
submission. Just before the receiving node accepts it, the controller
rechecks eligibility and charges quota once with the configured multiplier.
Canceled deliveries consume no quota and release their reserved credit.
This handoff does not confirm delivery to a socket.

The slice that reaches or crosses quota can enter the receiving node once.
For a stream, an orderly end requires the controller to have already
received the producer's `Finish` in that direction and every required
slice to succeed. Otherwise the line aborts. A queued `Finish`, an empty
local queue or a close from the opposite direction cannot establish the
end of input. For example, a proxy can receive the first three charged
bytes of a six-byte upload without sending a successful final HTTP chunk.

Configuration refresh preserves same-ID bucket credit, fractional refill, timestamps and queue identity, including password
replacement. Rate changes settle old-rate credit first and clamp it to the new capacity; unchanged refresh adds no burst.
Finite-to-unlimited changes preserve the queued FIFO. Unlimited-to-finite initializes one ordinary burst. Existing managed
lines keep cached enforcement through ordinary authentication-client outages or credential rejection.

Manual instances require an explicit `payload-mode`, even when current users are unlimited:

| Value | Payload handling |
| --- | --- |
| `stream` | Bytes may be split across deliveries. |
| `datagram` | Each payload remains one whole datagram. |
| `dest_context->protocol` | Choose from the destination offer during Init. TCP selects stream, UDP selects datagram, and TCP wins a tie. |

For normal lines, fixed modes permit only their own transport. The
controller publishes the selection before admission and forwarding. An
unusable offer closes the line. Declare how the controller chooses its mode
on all manual instances.

Internal creators instead bind `usercontrollerSetPayloadModeResolver(controller, owner, resolver)` immediately after
construction, before preparation. A configured mode and a resolver cannot both be supplied. The pure owner-worker
metadata query runs once during upstream Init. The controller saves its result before admission or forwarding.
The saved mode also governs later promotion and cannot change with destination metadata.
SOCKS/Trojan/VLESS resolve initialized TCP versus decoded UDP remote-line roles; HTTP fixes stream mode.
WireGuardServer's private connection pipeline selects stream for PTC-owned inner TCP lines and datagram for inner UDP
lines. Its binding helper attaches the account before Init. Packet lines and encrypted carriers never enter UserController.

### Direction Awareness (Upload vs Download)

The authenticated user is on the `prev` side of the normal line.
Upstream payload counts as upload. Downstream payload counts as download.
This rule also covers inner connections created by WireGuardServer’s
connection pipeline. Either side can finish the stream.

## Implementation details

### Where Limit State Lives

Live enforcement state (connection/IP reservations, directional rate buckets and fair-turn tickets) is stored on the `user_t`
object inside `AuthenticationClient`, in a dedicated process-local `runtime` field that is never serialized or synced to
`AuthenticationServer`. Charged traffic is added to the normal `stats.traffic` counters. The multiplier is configured
on AuthenticationClient, not UserController; physical payload length, bandwidth and speed are unchanged. The client
accounting helper captures first nonzero local traffic, records an immutable first-use estimate, and starts relative expiry immediately, including
offline. The server merges earliest authorized observations; client monotonic age persists across ACK and refresh.
Login, reservation, zero-byte calls and rebasing do not start or restart it. All access goes through id-keyed
`AuthenticationClient` helpers, so `UserController` never holds a raw `user_t` pointer.

During a full users-table refresh (`GetAllUsers`), matching users are found by durable user id and their process-local runtime
connection/IP counters and shaping state are moved to the refreshed user object. Runtime clock evidence, elapsed age and per-direction
fractional charge remainders move with those reservations. New expiry policy is projected separately from canonical
wall/accounting clock metadata; unchanged pulls never extend an existing countdown.

### Lifecycle Behavior

- At upstream `Init`, the controller resolves and saves the payload mode
  and reads the current user handle. An unusable mode rejects even an
  anonymous line. For an authenticated user the controller checks all
  limits and reserves the connection and IP slots atomically. Success
  forwards `Init` upstream. Rejection closes only the initialized path.
  An anonymous line can use the [promotion API](#programmatic-promotion-api) later.

- Positive payload arrival records first use before retention. Delivery
  and quota settlement can take place later, even after controller
  cleanup. Revocation of the original account rejects a pending delivery.

- A per-worker sweep timer checks open managed lines even when they are idle, so disabled, expired, removed, or
  over-quota users are cut off without waiting for another payload.

- On orderly stream `Finish`, submit accepted bytes to the open receiver
  on the original line in order. Final slices of up to 16 KiB bypass
  pacing, fair-turn waits and advisory holds. Eligibility and quota
  checks still apply. Blocked writes stay ahead of onward `Finish` until
  delivery, failure or the closing deadline. Cleanup releases connection
  and IP reservations. Datagram `Finish` discards queued datagrams.

### Programmatic Promotion API

For nodes that authenticate a user only after the line is already open (see [Typical Placement](#typical-placement)),
`UserController` exposes a promotion function in its public `interface.h`:

```c
WW_EXPORT user_admission_result_t usercontrollerTunnelTryManageLine(tunnel_t *t, line_t *l);
```

It runs the same admission as upstream `Init` — checking every limit and reserving a connection + IP slot — but on
demand. A node that wants to use it:

1. Keeps a pointer to its `UserController` instance (created the same way `Socks5Server` builds its internal
   `UserController`, via `nodeUserControllerGet()` + `createHandle`).
2. Authenticates the peer and records the user on the line with `lineAddUser()`.
3. Calls `usercontrollerTunnelTryManageLine(user_controller_instance, line)`.

Return values:

| Result | Meaning |
| --- | --- |
| `kUserAdmissionOk` | The line is now managed (admitted), was already managed (idempotent), or carries no user and was left as an unmanaged passthrough. Proceed. |
| any other `kUserAdmission*` | The user was rejected (disabled, expired, over quota, connection limit, or IP limit). The line is left **unmanaged and untouched**. |

Contract:

- On any non-OK result the function never sends a finish and never destroys line state. The **caller owns the
  rejection** and must close/drop the line itself; it must not treat a rejected line as admitted. A non-OK call reserves
  nothing, so retrying later is safe.
- Call it on the line's owner worker (`lineIsOnCurrentWorker(l)`), and only on a normal line that has already traversed
  this `UserController` instance. It retains the payload mode saved during Init. Do not call it on packet lines.
- Once a line is managed this way, traffic accounting, the idle sweep, and slot release at settlement all apply exactly
  as they do for a line admitted at `Init`; no extra teardown wiring is needed on the caller side.

Example sketch (inside the authenticating node, after a successful handshake on `line`):

```c
lineAddUser(line, &resolved_handle, username, password);

user_admission_result_t admission = usercontrollerTunnelTryManageLine(ts->user_controller_tunnel, line);
if (admission != kUserAdmissionOk)
{
    // limits exceeded (for example IP limit): reject this peer / close the line here.
    return;
}
// admitted: continue bringing the peer up.
```

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4` |
| `required_padding_left` | `0` bytes |

### Splice support

Unmanaged and unlimited immediate payloads pass through opaquely in both directions. Shaped queues preserve whole datagrams and split streams through `sbufMoveRangeTo()`, including private pipes with ordinary fallback. Prepared output remains budgeted until handoff or discard. Traffic accounting uses logical payload bytes, including resident prefixes. Rejection recycles the still-owned buffer and discards its private-pipe bytes before closing through the existing lifecycle.

Ordinary fallback buffers remain accepted. Splice requires a supported Linux build, `misc.splice` enabled, no packet nodes, and support from every node in the finalized chain, including all branches and private helpers. The capability flag does not bypass these checks. No performance improvement is promised without measurement.
