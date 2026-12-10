<!--
Documentation version: 2
Sync note: Any change to this file must also be applied to WaterWall-Docs/docs/02-noderefs/PreConnectServer.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PreConnectServer.mdx, and all files must keep the same documentation version.
-->

# PreConnectServer Node

## Overview

`PreConnectServer` holds each new line and opens its `next` node only when the
line's first payload arrives. It then forwards that payload and steps out of the
line, so the rest of the connection runs as if the node were absent.

It is the partner of [`PreConnectClient`](./PreConnectClient.mdx): a spare
line that the client keeps open costs nothing behind `PreConnectServer`, and it
cannot be closed by a backend's handshake timeout while it waits. It works on
its own too, wherever opening `next` should wait for the first byte.

## Where it can be placed

Directly after the node that accepts the transport, before the node that opens
the backend:

```text
... -> PacketsToConnection -> PreConnectServer -> TcpConnector
TcpListener -> TlsServer -> PreConnectServer -> TcpConnector
```

Old and new clients interoperate: a line that starts with data is opened at
once.

## Behavior

- `next` receives `Init` together with the first payload, followed by any bytes
  that arrived meanwhile, in order.
- `Pause` / `Resume` from the previous node before that point are kept and the
  latest one is replayed after `next` opens.
- A line that sends no payload before its monotonic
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
`Init` toward `next`, so expiry or Finish before the first payload clears local
state without notifying a next branch that was never initialized. An expiry
notifies only the previous direction, where the line's owner settles its lifetime.

The first payload opens the next branch on that same live line. The bounded
next-Init gate preserves the initiating payload, reentrant bytes, and the latest
flow-control state until the opening callbacks finish. Its checks retain both
allocation liveness and the local opening phase: a live line can already have
lost this node's association during a callback. Successful replay clears the
local slot and permanently bypasses the node. Finish during opening settles the
initialized direction synchronously and releases queued bytes before returning.

Worker shutdown removes waiting deadlines. These lines remain borrowed, so their
owners close them through the ordinary owner-worker drain; no delayed Init can
admit a new backend after normal admission closes.

## Settings

- `initial-idle-timeout-ms` `(positive integer, milliseconds)`
  How long a line may wait for its first payload.
  Default: `60000`

Keep it above the `unused-timeout-ms` of the `PreConnectClient` that feeds it.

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
