<!--
Documentation version: 154
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/Bgp4Server.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/Bgp4Server.mdx, and all files must keep the same documentation version.
-->

# Bgp4Server

## Overview

`Bgp4Server` is the peer for `Bgp4Client`. It unwraps upstream BGP-like frames and wraps downstream stream payloads in the reverse direction.

These nodes provide BGP-like stream framing, without BGP routing, route exchange, encryption, or authentication. `settings.password` is accepted but ignored.

The node selects TCP from the destination transport offer during `Init`.
It closes lines whose offers do not include TCP.

## Typical placement

It is intended to be paired with `Bgp4Client`:

```text
client: TcpListener(127.0.0.1:18080) -> Bgp4Client -> TcpConnector(gateway:7443)
server: TcpListener(0.0.0.0:7443) -> Bgp4Server -> TcpConnector(127.0.0.1:8080)
```

The client connector dials the server-side WaterWall listener on `7443`; the
server connector selects the actual HTTP service on `127.0.0.1:8080`. Point
the local application at `127.0.0.1:18080`. The two BGP nodes frame and unframe
the bytes; they neither rewrite HTTP nor choose a destination.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

Server side:

```json
{
  "name": "bgp4-server",
  "type": "Bgp4Server",
  "settings": {},
  "next": "target"
}
```

Paired client side:

```json
{
  "name": "bgp4-client",
  "type": "Bgp4Client",
  "settings": {},
  "next": "transport-out"
}
```

The `password` field is accepted for compatibility with the old configuration
shape, but it is not used for encryption or authentication in the current
protocol logic.

## Configuration

### Required Fields

Top-level fields:

| Field | Type | Description |
| --- | --- | --- |
| `name` | string | User-chosen node name. Must be unique inside the config file. |
| `type` | string | Must be exactly `"Bgp4Server"`. |
| `next` | string | The next stream node that receives unwrapped upstream payloads. |

### Optional Settings

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `password` | string | — | Accepted but ignored; it provides neither encryption nor authentication. |

No other settings are currently parsed.

## Implementation details

### Stream framing and lifecycle

The first upstream frame must carry a synthetic OPEN and application data.
The server validates the header, version 4 and optional parameter length
before recording OPEN admission. It skips optional bytes as they arrive
and forwards available application data upstream. For later frames it
validates and removes the 19-byte header. The type must be 2 through 5
and the body must be nonempty.

Downstream payloads are wrapped as:

```text
16-byte marker | 2-byte body length | 1-byte BGP type | body
```

The length is network byte order and covers the type byte plus body bytes. `settings.password` is accepted but ignored; it provides neither encryption nor authentication.

`Bgp4Server` borrows a normal stream line. An upstream `Finish` with a partial header or body aborts the line.
WaterWall propagates a clean `Finish` in the incoming direction and runs
registered cleanup once.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `19` bytes |

Both directions accept ordinary buffers, private-pipe splice buffers and mixed
fragments. For a single frame, the encoder reuses the buffer when it has room
for the header and its queue charge fits within 2 MiB. Otherwise it obtains
suitable storage. The client reserves 39 bytes of left padding and the server
reserves 19.

For larger deliveries the encoder prepares all frames in separate buffers.
If a pipe is unavailable or runs out of space, it finishes that frame in
ordinary storage. The whole batch must fit the 8 MiB charge limit before
the first handoff. The encoder then copies any frame whose buffer exceeds
2 MiB of queue charge into smaller storage before sending it. Even one byte
left for the final frame can retain a large allocation.

The decoder reads the 19-byte marker, length and type and forwards available
application body bytes incrementally. The server first gathers and validates the
ten fixed OPEN bytes, then consumes at most 255 optional bytes before releasing
application bytes. The body can remain pipe-backed when feasible. The
client generates 3–10 optional bytes and subtracts the actual OPEN overhead from
its first frame's payload room. Empty deliveries emit nothing and leave
OPEN state unchanged. Only the client's first admitted frame carries OPEN.

WaterWall holds incomplete headers in the line's shared input budget.
The receiver tracks how many optional and application bytes are still due.
A partial header stays eligible for the next read. An incomplete frame
at the end of the stream aborts the connection, even if its entire
available prefix has already been consumed.

Each multi-frame batch has a separate **2,162,705-byte limit**, including generated
headers, and **8 MiB retained-buffer charge limit**. These limits are independent of RAM profile,
pools, pipe capacity, platform and `misc.splice`. The maximum complete wire frame
is 65,553 bytes, and a non-OPEN frame carries at most 65,534 application bytes.

A decoded frame can produce several Payload callbacks. If the connection
ends during a frame, its delivered prefix stays delivered. Both nodes
borrow the normal line and keep framing active for its lifetime. WaterWall
tracks pressure independently in each direction. Input submitted to a
busy node waits in the line's queue until its turn.

The decoder validates the header as soon as it has enough
bytes. The encoder counts the actual OPEN length, every 19-byte frame
prefix and the stored frames before handing off a multi-frame batch.
Rejected preparation emits no frames from that batch. A direct frame
skips the batch budget. In both cases the receiver needs space for
queued frames and their delivery records.

Malformed data or refusal of required bytes at a budget limit aborts
the connection. WaterWall releases any unread input and canceled deliveries.
Splice support alone cannot guarantee zero-copy delivery or a throughput improvement.
