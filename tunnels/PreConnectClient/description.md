<!--
Documentation version: 3
Sync note: Any change to this file must also be applied to WaterWall-Docs/docs/02-noderefs/PreConnectClient.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PreConnectClient.mdx, and all files must keep the same documentation version.
-->

# PreConnectClient Node

## Overview

`PreConnectClient` keeps a pool of spare connections toward `next` on each
worker. A new application line can take the oldest ready spare and skip the
TCP handshake in `TcpConnector` or `ConnectionToPackets`. A higher-level
handshake can still be in progress. The dispatcher holds application bytes
at `TlsClient` until TLS is ready.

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
  Expired spares are retired even before the next timer sweep. A spare with
  pending callbacks is skipped until those callbacks settle. A spare whose
  write side has closed cannot be taken, even while earlier input delays
  its `Finish`. The client tries the next eligible spare. On a miss, the
  client opens the application line directly, then switches to transparent
  forwarding.
- **Refill.** The pool is topped up after every take, close and miss, toward
  `ready + opening = minimum-unused` per worker. Healthy refill permits at
  most four queued or connecting background opens per worker, replenishing
  that window as they settle. All four can start before a rejection arrives.
  A spare that loses its write path, misses `Est` or exceeds its held-data
  budget counts as a failure while unused. The retry delay starts at 0.5 s
  and doubles per failed spare up to 30 s before ±25% jitter. Four failures
  together yield one retry after 3–5 s. During recovery, already-connecting spares settle
  normally, queued healthy opens are retired, and each worker has at most
  one delayed trial or one trial waiting for `Est`. Extra refill requests
  neither duplicate nor restart the deadline. A completed take or expiry
  of a ready spare whose write path is still open resets the failure streak,
  cancels any pending retry and resumes healthy filling. Incoming lines
  still open immediately on a miss.
- **Expiry.** Each worker maintains its own expiry table. Unused spares
  have a monotonic deadline at `unused-timeout-ms` (minus up to 1/8 random
  jitter), including their opening time. Timer delivery can occur later;
  a late `Est` or take cannot admit an expired spare. Set it below every idle
  timeout that applies to a line that has sent no bytes on the far side
  (`TcpListener` `initial-idle-timeout-ms`, `PreConnectServer`
  `initial-idle-timeout-ms`, a backend's handshake timeout).
- **Server-first data.** The client holds early data from `next` and delivers
  it in order after `Est`. Each spare uses the line's data budget for
  these greetings, queued input and the associated metadata. An oversized
  allocation can be compacted. If retention fails, the spare closes.
  Failure before assignment delays replacement through the usual backoff.
- **No retry after data.** A taken spare that fails closes the line, as an
  ordinary line would. Bytes are never re-sent on another spare.

## Line ownership and handoff

The incoming application line is borrowed. Each spare is a separate normal line
owned by `PreConnectClient`, created and registered on its worker before `next`
receives `Init`. Taking a spare links these two existing lifetimes; it does not
transfer ownership of the application line or replace the spare's empty context.

During application `Init` the client reports `Est` and checks whether the
carrier is ready for uploads.
If the spare has server-first data, the client pauses carrier reads while
delivering that data to the application. New input waits behind the held
bytes. Each piece of up to 1 MiB waits for the application to accept it. Carrier reads
resume only after delivery and pressure feedback settle. If the carrier
finishes first, the application can still resume to collect the held suffix
before closing. Application close can discard bytes addressed to it without
undoing a completed take.

At retirement, the client unlinks both lines and removes the spare from its
worker’s inventory before requesting closure of the other line. If a
spare is withdrawn or the application closes, the client cancels queued
carrier replies that have no recipient. A blocked reply cannot delay
retirement. Accepted uploads keep their place. Worker Stop settles all
spares, including active pairs, after refill admission closes.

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
