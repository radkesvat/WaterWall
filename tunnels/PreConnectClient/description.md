<!--
Documentation version: 2
Sync note: Any change to this file must also be applied to WaterWall-Docs/docs/02-noderefs/PreConnectClient.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PreConnectClient.mdx, and all files must keep the same documentation version.
-->

# PreConnectClient Node

## Overview

`PreConnectClient` keeps a pool of spare connections toward `next` on each
worker. A new application line can take the oldest ready spare and skip the
TCP handshake in `TcpConnector` or `ConnectionToPackets`. A higher-level
handshake can still be in progress. For example, `TlsClient` queues application
bytes until TLS is ready.

When no established spare is ready on that worker, the line opens through
`next` exactly as if `PreConnectClient` were not in the chain. A line never
waits for the pool.

Pair it with [`PreConnectServer`](../PreConnectServer/description.md) on the far side so an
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

Lines marked for fallback, lines with a pinned destination and lines that
do not offer TCP bypass the pool and open normally with their own context.
This preserves the connector's fallback close policy.

## Behavior

- **Per worker.** Each worker owns its own spares; a line only takes a spare
  from its own worker.
- **Ready means established and unexpired.** A spare counts as ready after
  `next` reports `Est` before its opening deadline. On a hit, the client selects
  TCP on the application line, even if it offered both TCP and UDP, then
  immediately reports `Est`.
- **Take or open, never wait.** A line takes the oldest eligible ready spare.
  Expired spares are skipped and retired even if their timer has not run.
  If none is eligible, the line bypasses `PreConnectClient` and opens normally.
- **Refill.** The pool is topped up after every take, close and miss, toward
  `ready + opening = minimum-unused` per worker. Healthy refill permits at
  most four queued or connecting background opens per worker, replenishing
  that window as they settle. After an unused spare is
  lost to the far side, never reaches `Est`, or exceeds its held-data budget,
  the retry delay starts at 0.5 s and doubles per failed spare up to 30 s
  before ±25% jitter. During recovery, already-connecting spares settle
  normally, queued healthy opens are retired, and each worker has at most
  one delayed trial or one trial waiting for `Est`. Extra refill requests
  neither duplicate nor restart the deadline. Only a completed take or normal
  expiry of a ready spare resets the failure streak, cancels any pending retry
  and resumes healthy filling. Incoming lines still open immediately on a miss.
- **Expiry.** Each worker maintains its own expiry table. Unused spares
  have a monotonic deadline at `unused-timeout-ms` (minus up to 1/8 random
  jitter), including their opening time. Timer delivery can occur later;
  a late `Est` or take cannot admit an expired spare. Set it below every idle
  timeout that applies to a line that has sent no bytes on the far side
  (`TcpListener` `initial-idle-timeout-ms`, `PreConnectServer`
  `initial-idle-timeout-ms`, a backend's handshake timeout).
- **Server-first data.** The client holds early data from `next` and delivers
  it in order after `Est`. The queue allows up to 64 KiB of payload and
  256 KiB of queue charge per spare. A small payload in a large buffer can
  exceed the charge limit. Exceeding either limit closes the spare. For an
  untaken spare, this counts as a failed open and delays its replacement.
- **No retry after data.** A taken spare that fails closes the line, as an
  ordinary line would. Bytes are never re-sent on another spare.

## Line ownership and handoff

The incoming application line is borrowed. Each spare is a separate normal line
owned by `PreConnectClient`, created and registered on its worker before `next`
receives `Init`. Taking a spare links these two existing lifetimes; it does not
transfer ownership of the application line or replace the spare's empty context.

On `Finish`, both local association slots and the spare's inventory entry are
removed before a neighbor is called. The owned spare is logically destroyed
synchronously. The application line closes through its owner toward `prev`.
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

- Multiply `minimum-unused` by the worker count to estimate the total spare
  target for one pool. With eight workers the default targets 32 spares.
  Raising the target above four per worker absorbs larger bursts while the
  limit on concurrent background opens stays at four per worker.
- Each unused spare holds a transport connection. With `ConnectionToPackets`
  and a nonzero `misc.tcp-stack-receive-budget`, idle TCP connections share
  the worker's receive-window budget with active transfers.
- Without `PreConnectServer`, the far side can open a backend connection
  for every spare, even if no application ever uses it.
