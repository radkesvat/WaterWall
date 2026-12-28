<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/ConnectionFisherClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/ConnectionFisherClient.mdx, and all files must keep the same documentation version.
-->

# ConnectionFisherClient Node

## Overview

`ConnectionFisherClient` is a client-side bridge tunnel that fans one incoming Waterwall line out into several simultaneous outbound candidate lines, sends a fixed `5`-byte probe on each candidate, and keeps the first candidate that proves it reached `ConnectionFisherServer`.

It is meant for stream chains. The original line stays on the previous side of the tunnel, while the candidate lines are internal helper lines that only exist toward the next side of the chain.

The client selects TCP from the incoming destination offer at `Init`. Each
candidate line offers exact TCP before its own `Init`.

## Typical placement

### Intended Placement

A typical client-side chain is:

- `TcpListener -> ConnectionFisherClient -> TcpConnector`

The matching server side is:

- `TcpListener -> ConnectionFisherServer -> ...`

`ConnectionFisherClient` only bridges toward `next`. The original accepted line is never sent to `next` directly.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

```json
{
  "name": "connection-fisher-client",
  "type": "ConnectionFisherClient",
  "settings": {
    "simultaneous-tries-perline": 3
  },
  "next": "tcp-connector"
}
```

## Configuration

### `settings`

- `simultaneous-tries-perline` `(integer, default: 2)`
  Number of concurrent child lines created for each incoming line.
  Values smaller than `1` are rejected.

## Implementation details

### What It Does

- reads `settings.simultaneous-tries-perline`
- creates and links all configured children before the first candidate `Init`
- queues `Init` and then `FISH?` to the same receiver on each child
- arms a five-second selection deadline and cancels it when a candidate wins
- waits for the `5`-byte server reply `FISH!`
- buffers upstream payload on the original line until one child is validated
- keeps exactly one validated child and closes the rest
- closes the original line if no child validates within `5000 ms`
- retires a child that returns invalid probe data before selection

### Lifecycle Notes

The first downstream `Est` from a child still associated with the main line
reports transport readiness on the main line exactly once. This can happen
before or after selection. A pool that supplies an existing connection also
sends `Est`. Probes never wait for it, and a `FISH!` reply never generates it.

- upstream `Init` on the original line allocates per-line bridge state and spawns the child lines
- child lines are initialized before any buffered payload is released
- upstream payload received before selection is queued in a normal `buffer_queue_t`
- once a winner is selected, the independent queued-payload drain preserves FIFO and waits for the chosen transport to accept each write

The upstream application backlog allows 2 MiB of logical bytes and 8 MiB
of queue charge. Its first retained payload blocks further uploads at
this node and pauses the application source. Later input waits in WW.
Pressure from the selected transport also holds uploads. Probes and replies
can still complete. Reply pressure from the application side takes effect on
the selected carrier after its handshake.

The winner drains the FIFO in ordered pieces of up to 1 MiB plus framing.
It checks readiness before each write and waits for delivery, including the last one
before releasing the application source. New input joins the tail. Empty staged TCP buffers consume no entry.

The first eligible candidate whose complete `FISH!` is processed wins.
A wrong marker, more than 2 MiB of data accompanying it or a closed
candidate removes only that attempt. Other attempts keep their original
deadline, readiness signal and queued uploads. A committed winner is
never replaced.

If the application finishes with accepted uploads but no winner, selection
continues until the original five-second deadline. Without pending bytes,
the unselected race ends immediately. The winner takes the remaining queue
and releases its main-line reference. It drains in order under transport
pressure, then receives one Finish. The 30-second upload limit starts at
the original application Finish, including time spent waiting for selection.
Winner loss, expiry or worker shutdown ends the drain.

### Finish And Safety Behavior

- if the winner child closes, the original line is closed
- if every child fails before a winner is chosen, the original line is closed
- an associated child holds one main reference until it detaches
- each local close requests cleanup in dispatch order
- an earlier received Finish can take responsibility for the slot

### Important Composition Rule

The child lines created by `ConnectionFisherClient` are internal bridge lines.

- they are valid only toward `next`
- they must never be sent to `prev`
- the original line is valid only toward `prev`

After selection, the tunnel bridges payload and `Finish` between the
main line and the winner. Each consumer controls the other line’s producer.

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
