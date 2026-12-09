<!--
Documentation version: 1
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

A spare is opened before any user line exists, so every node after
`PreConnectClient` must be able to open a line **without per-line context**:

- a fixed destination address and port (no `dest_context->address` /
  `dest_context->port`);
- no routing, authentication or limits that read the incoming line's
  destination, source, user or line mark.

Spares carry an empty context with TCP as the destination protocol. A line
served from a spare reaches the nodes after `PreConnectClient` on that spare,
not with its own context. Startup does not check this rule; it is a chain-design
requirement.

## Behavior

- **Per worker.** Each worker owns its own spares; a line only takes a spare
  from its own worker.
- **Ready means established.** A spare counts as ready after `next` reports
  `Est` on it. A taken spare reports `Est` to the new line at once.
- **Take or open, never wait.** A line takes the oldest ready spare. If none is
  ready, the line bypasses `PreConnectClient` and opens normally.
- **Refill.** The pool is topped up after every take, close and miss, keeping
  `ready + opening` at `minimum-unused` per worker. After an unused spare is
  lost to the far side, never reaches `Est`, or exceeds its held-data budget,
  background refills use a jittered exponential delay (0.5 s doubling up to
  30 s before jitter). During recovery, already-connecting spares settle
  normally, queued healthy opens are retired, and each worker has at most
  one delayed trial or one trial waiting for `Est`. Extra refill requests
  neither duplicate nor restart the deadline. A transport `Est` alone
  does not reset the failure streak: a completed take or normal expiry of a
  ready spare does. Either cancels any pending retry and resumes healthy
  filling. Actual incoming lines still open immediately on a pool miss.
- **Expiry.** An unused spare is closed and replaced after
  `unused-timeout-ms` (minus up to 1/8 random jitter). Set it below every idle
  timeout that applies to a line that has sent no bytes on the far side
  (`TcpListener` `initial-idle-timeout-ms`, `PreConnectServer`
  `initial-idle-timeout-ms`, a backend's handshake timeout).
- **Server-first data.** Bytes `next` delivers on a spare before it is taken
  are held (up to 64 KiB) and delivered in order after the `Est`. A spare that
  exceeds the held byte or allocation-charge budget closes. For an untaken
  spare, this refusal counts as a failed open and delays its replacement.
- **No retry after data.** A taken spare that fails closes the line, as an
  ordinary line would. Bytes are never re-sent on another spare.

## Settings

- `minimum-unused` `(positive integer)`
  Spares kept ready or opening on each worker.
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
