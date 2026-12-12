<!--
Documentation version: 2
Sync note: Any change to this file must also be applied to WaterWall-Docs/docs/02-noderefs/PreConnectClient.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PreConnectClient.mdx, and all files must keep the same documentation version.
-->

# PreConnectClient Node

## Overview

`PreConnectClient` keeps a small pool of already-established lines toward its
`next` node on every worker. A new line from the previous node takes the oldest
established spare instead of opening its own, so it skips the transport
handshake (for example the TCP handshake of `TcpConnector`, or the lwIP
handshake of `ConnectionToPackets`) and its first bytes leave immediately.

When no established spare is ready on that worker, the line opens through
`next` exactly as if `PreConnectClient` were not in the chain. A line never
waits for the pool.

Pair it with [`PreConnectServer`](./PreConnectServer.mdx) on the far side so an
idle spare does not hold a backend connection open there.

## Where it can be placed

Place it directly before the node whose open is expensive:

```text
TcpListener -> PreConnectClient -> ConnectionToPackets -> ...
TcpListener -> PreConnectClient -> TlsClient -> TcpConnector
```

A spare opens before a user line exists. Its destination protocol is TCP and
its application context is empty. The nodes after the pool see that same spare
when the application takes it. **Choose a destination independent of the
application.** Place routing, authentication, limits and headers that need the
application's source, destination, user or line mark before the pool.

Startup rejects the following placements after the pool.

- `Router`, `SniffRouter`, `SoftIpLimiter` and `UserController`.
- Address or port selectors that depend on the application in `TcpConnector`
  or `TcpUdpConnector` (including weighted destinations), `Socks5Client`,
  `TrojanClient`, `VlessClient` and `VmessClient`.
- Missing or context-dependent targets in `ConnectionToPackets`.
- `HeaderClient` using the source port, source protocol, PROXY protocol, or
  `line-mark` without a configured `mark`. You can still send a constant port,
  a configured mark or the destination protocol. Each spare already uses TCP.

The check stops at `TcpConnector`, `TcpUdpConnector` or `ConnectionToPackets`.
Packet routing beyond that bridge is independent. Other nodes and branches
must also work without application context.

Incoming lines with a pinned destination or no TCP transport offer bypass the
pool and open normally, preserving their own context.

## Behavior

- **Per worker.** Each worker owns its own spares; a line only takes a spare
  from its own worker.
- **Ready means established and unexpired.** A spare counts as ready after
  `next` reports `Est` before its opening deadline. A taken spare reports
  `Est` to the new line at once.
- **Take or open, never wait.** A line takes the oldest eligible ready spare.
  Expired spares are skipped and retired even if their timer has not run.
  If none is eligible, the line bypasses `PreConnectClient` and opens normally.
- **Refill.** The pool is topped up after every take, close and miss, toward
  `ready + opening = minimum-unused` per worker. Healthy refill permits at
  most four queued or connecting background opens per worker, replenishing
  that window as they settle. After an unused spare is
  lost to the far side, never reaches `Est`, or exceeds its held-data budget,
  background refills use a jittered exponential delay (0.5 s doubling up to
  30 s before jitter). During recovery, already-connecting spares settle
  normally, queued healthy opens are retired, and each worker has at most
  one delayed trial or one trial waiting for `Est`. Extra refill requests
  neither duplicate nor restart the deadline. A transport `Est` alone
  does not reset the failure streak: a completed take or normal expiry of a
  ready spare does. Either cancels any pending retry and resumes healthy
  filling. Actual incoming lines still open immediately on a pool miss.
- **Expiry.** Each worker maintains its own expiry table. Unused spares
  have a monotonic deadline at `unused-timeout-ms` (minus up to 1/8 random
  jitter), including their opening time. Timer delivery can occur later;
  a late `Est` or take cannot admit an expired spare. Set it below every idle
  timeout that applies to a line that has sent no bytes on the far side
  (`TcpListener` `initial-idle-timeout-ms`, `PreConnectServer`
  `initial-idle-timeout-ms`, a backend's handshake timeout).
- **Server-first data.** Bytes `next` delivers on a spare before it is taken
  are held (up to 64 KiB) and delivered in order after the `Est`. A spare that
  exceeds the held byte or allocation-charge budget closes. For an untaken
  spare, this refusal counts as a failed open and delays its replacement.
- **No retry after data.** A taken spare that fails closes the line, as an
  ordinary line would. Bytes are never re-sent on another spare.

## Line ownership and handoff

The incoming application line is borrowed. Each spare is a separate normal line
owned by `PreConnectClient`, created and registered on its worker before `next`
receives `Init`. Taking a spare links these two existing lifetimes; it does not
transfer ownership of the application line or replace the spare's empty context.

On `Finish`, both local association slots and the spare's inventory entry are
removed before a neighbor is called. The owned spare is logically destroyed
synchronously; the borrowed application is closed through its own upstream owner.
A Finish is never reflected toward its sender. Background refill may create a
new spare later, but it does not postpone retirement of the finished spare.

A successful allocation-liveness check after `Est`, held `Pause`, or a held-data
callback does not prove that the pair still exists. Handoff also checks that the
application slot still names the same spare before continuing FIFO replay.
Reentrant bytes remain in that bounded FIFO until handoff completes. Worker Stop
retires every owned spare, including active pairs, after refill admission closes.

## Settings

- `minimum-unused` `(integer, 1..64)`
  Target number of spares ready or opening on each worker. At most four
  background opens are outstanding on a healthy worker, one recovery trial
  during backoff. These bounds do not limit ordinary application connections.
  Default: `4`

- `unused-timeout-ms` `(positive integer, milliseconds)`
  Maximum age of an unused spare.
  Default: `30000`

## Example

```json
{
  "name": "preconnect",
  "type": "PreConnectClient",
  "settings": {
    "minimum-unused": 4,
    "unused-timeout-ms": 30000
  },
  "next": "carrier"
}
```

## Notes

- Each unused spare holds a transport connection and, on lwIP-backed transports,
  a share of the TCP receive budget.
- Without `PreConnectServer` on the far side, every spare also opens the far
  side's backend connection as soon as it is established.
