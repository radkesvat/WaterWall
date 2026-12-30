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
- upstream payload received before selection stays on the main line
- once a winner is selected, each write waits for that transport to accept it

The first nonempty upload pauses further application input while the
probe exchange continues. WaterWall retains that upload and queues later
input under the main line's data budget. While the main line is open, the
winner sends pieces of up to 1 MiB in order. It waits for the transport
to accept each piece before sending the next one or releasing the source.
Pressure on application replies applies to the winner after selection.

The first eligible candidate whose complete `FISH!` is processed wins.
A wrong marker or a closed candidate removes only that attempt. Other attempts keep their original
deadline, readiness signal and queued uploads. A committed winner is
never replaced.

If the application finishes with accepted uploads but no winner, selection
continues until the original five-second deadline. Without pending bytes,
the unselected race ends immediately. The winner takes the remaining upload suffix
and releases its main-line reference. During this drain a 1 MiB body can
travel with a prefix in reserved left padding. The winner drains in order
under transport pressure, then receives one Finish. The 30-second upload
limit starts at the original application Finish, including time spent waiting for selection.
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
