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
- the backend inherits the current hold on replies at Init
- each consumer’s pressure reaches its producer through the server

Submit the continuing path before replay. A body coalesced with `FISH?`
stays ahead of bytes arriving during next Init.
The line's data budget covers both retained input and later queued
deliveries, including their associated metadata. If a required handoff
cannot fit, the affected line fails.

The `FISH!` reply confirms the probe. Only downstream `Est` reports transport
readiness. Both notifications queue behind the current
upstream traversal. Repeated Est still reaches the owner. Application data
can proceed without waiting for Est. A closing receiver discards any later
delivery addressed to its retired slot.

After submitting next Init and the first body, the
server switches to transparent forwarding. The worker delivers input
and signals submitted during Init after that body. The slot stays attached until Finish.

### Finish And Safety Behavior

- an invalid probe requests managed close toward the initialized previous side
- WaterWall forwards `Finish` only toward an initialized neighbor and releases any remaining protocol state once
- if a protocol error occurs before upstream init was sent to `next`, only the previous side is closed because there is no next-side line yet

### Splice Support and Setup Retirement

Both nodes read only the five-byte marker needed for selection. A partial
marker keeps at most four bytes on that line. An incomplete marker at EOF
fails the attempt. Application bytes following the marker travel in order,
in pieces of up to 1 MiB. A suitable private pipe can carry the body.

The client keeps the main line linked to the selected child. The server
opens the backend only on the first nonempty application input, then
forwards transparently after handing it off. This keeps losing candidates
from creating backend connections. Both nodes accept ordinary and
splice-backed data on the established TCP stream.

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
