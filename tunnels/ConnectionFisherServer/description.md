<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ConnectionFisherServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ConnectionFisherServer.mdx, and all files must keep the same documentation version.
-->

# ConnectionFisherServer Node

## Overview

`ConnectionFisherServer` is the server-side peer for `ConnectionFisherClient`.

It delays upstream `Init` until it has validated the fixed `5`-byte client probe, sends the fixed `5`-byte reply, and only then turns the line into a normal forwarding stream.

The server selects TCP from the incoming destination offer at `Init` and
retains that selection when the winning line continues upstream.

## Typical placement

### Intended Placement

A common placement is:

- `TcpListener -> ConnectionFisherServer -> TcpConnector`

or any other server-side stream chain where the first `5` bytes are reserved for the ConnectionFisher probe.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

`ConnectionFisherServer` currently has no settings.

```json
{
  "name": "connection-fisher-server",
  "type": "ConnectionFisherServer",
  "next": "next-node-name"
}
```

## Configuration


## Advanced behavior

### Probe Exchange

- client probe: `FISH?`
- server reply: `FISH!`

Both values are fixed ASCII `5`-byte markers.

## Implementation details

### What It Does

- accepts a new line from the previous tunnel without forwarding upstream `Init` yet
- buffers upstream bytes until at least `5` bytes are available
- validates that the first `5` bytes match the client probe
- sends the `5`-byte reply back downstream
- calls `tunnelNextUpstreamInit()` only after the probe is valid and the first application payload arrives
- forwards any buffered bytes after the first `5` upstream once the next side exists
- closes the line if the first `5` bytes do not match the probe

### Lifecycle Notes

- upstream `Init` only initializes local line state
- upstream `Init` is intentionally delayed toward `next`
- the continuing path is published before next Init, and every transport `Est` is forwarded in order, including repeated Est from Init
- a Resume received before next Init clears the pending upstream Pause
- after next Init starts, `Pause` / `Resume` are forwarded transparently in both directions, including repeats

Submit the continuing path before replay. A body coalesced with `FISH?`
stays ahead of bytes arriving during next Init and pending Pause replay.
The server allows 2 MiB of payload and 8 MiB of buffer charge for the
first body. Later input waits in the worker FIFO and consumes none of
that allowance. A partial probe retains at most
four bytes. The five-byte marker is separate from the body allowance.

The `FISH!` reply confirms the probe. Only downstream `Est` reports transport
readiness. Both notifications queue behind the current
upstream traversal. Repeated Est still reaches the owner. Application data
can proceed without waiting for Est. A closing receiver discards any later
delivery addressed to its retired slot.

After submitting next Init, outstanding Pause and the first body, the
server switches to transparent forwarding. The worker delivers input
and signals submitted during Init after that body. The slot stays attached until Finish.

### Finish And Safety Behavior

- an invalid probe requests managed close toward the initialized previous side
- a real upstream `Finish` destroys local state and only propagates upstream if `next` was already initialized
- a real downstream `Finish` destroys local state and propagates downstream toward `prev`
- if a protocol error occurs before upstream init was sent to `next`, only the previous side is closed because there is no next-side line yet

### Splice Support and Setup Retirement

Both nodes accept ordinary buffers and private-pipe payloads. Complete deliveries entering handshake
or selection parsing are materialized with `sbufEnsureOrdinary()`; application FIFOs retain buffers
opaquely. A complete five-byte marker can carry up to 2 MiB of following application data. An incomplete
marker retains at most four bytes, and the marker does not consume the application-data allowance.

After setup and FIFO drain, the client releases its handshake streams and empty queue storage but
keeps the main-to-selected-child mapping and endpoint flow control needed for payload, pressure and Finish.
The server releases its protocol state after backend Init and replay, then forwards transparently
until Finish. Ready payloads preserve their buffers without inspection, materialization or the startup
backlog limit. Server backend initialization still waits for the first application payload, so losing
candidates create no backend connection. Neither node requests ordinary reads for the established TCP stream.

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
