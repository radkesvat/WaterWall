<!--
Documentation version: 2
Sync note: Any change to this file must also be applied to WaterWall-Docs/docs/02-noderefs/PreConnectServer.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PreConnectServer.mdx, and all files must keep the same documentation version.
-->

# PreConnectServer Node

## Overview

`PreConnectServer` holds each new line and opens its `next` node only when the
first byte arrives. It then forwards that payload and steps out of the
line, so the rest of the connection runs as if the node were absent.

Pair it with [`PreConnectClient`](../PreConnectClient/description.md) so an idle spare
holds no backend connection and cannot hit the backend's handshake timeout.
It also works on its own wherever opening `next` should wait for the first byte.

## Where it can be placed

Directly after the node that accepts the transport, before the node that opens
the backend:

```text
... -> PacketsToConnection -> PreConnectServer -> TcpConnector
TcpListener -> TlsServer -> PreConnectServer -> TcpConnector
```

## Behavior

- The server selects TCP at `Init`. An offer without TCP closes the line.
- While waiting, the server discards empty buffers without extending the
  deadline or changing a pending `Pause`.
- The first nonempty payload triggers `Init` toward `next`. After `Init`,
  the server relays any outstanding `Pause`, then forwards the original
  payload and any bytes that arrived meanwhile in order. An early `Resume`
  clears a pending `Pause`. A `Resume` submitted during `Init` follows
  the first payload.
- A line that sends no bytes before its monotonic
  `initial-idle-timeout-ms` deadline is closed. Each worker maintains its own
  waiting-line expiry table. If the expiry callback has not run yet, a first
  payload at or after the deadline is still refused. `next` never sees that
  line.

## Limits

**Server-speaks-first protocols do not work behind `PreConnectServer`.** A
protocol whose server sends first (SMTP, SSH banners, some databases) waits for
a client byte that never comes, until `initial-idle-timeout-ms` closes the line.

## Line ownership and deferred Init

`PreConnectServer` borrows the incoming line throughout waiting and opening; it
creates no companion line and never destroys the owner's line. Waiting defers
`Init` toward `next`, so expiry or Finish before the first byte clears local
state without notifying a next branch that was never initialized. An expiry
starts an orderly close toward the previous node. WaterWall releases
the line after all participants retire.

The first nonempty payload removes the deadline before opening the next
branch. Later input waits at the receiving slot behind `Init`, any live
`Pause` and the first payload. Closing the input side withdraws its saved
hold even before a queued `Resume` can run. After that first handoff the server clears its protocol
state and forwards waiting and future events transparently.
A queued `Finish` still follows the initialized path.

Worker quiescence stops waiting deadlines and prevents new waits.
Worker Stop removes the remaining deadlines and releases the waiting
table. WaterWall aborts outstanding lines during shutdown.

## Settings

- `initial-idle-timeout-ms` `(positive integer, milliseconds)`
  How long a line may wait for its first byte, starting at this node's `Init`.
  Default: `60000`

Assigning a spare to an application leaves the server deadline unchanged.
For example, after 29 seconds of waiting, the default leaves about 31 seconds
for the first byte. Allow for the client's full `unused-timeout-ms`, the
expected first-byte delay and a timing margin. Check the receiving
`TcpListener` idle timeout too.

## Example

```json
{
  "name": "lazy-open",
  "type": "PreConnectServer",
  "settings": {
    "initial-idle-timeout-ms": 60000
  },
  "next": "backend"
}
```
