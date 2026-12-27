<!--
Documentation version: 163
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/HalfDuplexClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/HalfDuplexClient.mdx, and all files must keep the same documentation version.
-->

# HalfDuplexClient Node

## Overview

`HalfDuplexClient` takes one normal full-duplex line from the previous node and splits it into two separate outbound connections through either one shared `next` or named upload/download paths:

- one upload connection for client-to-server payload
- one download connection for server-to-client payload

In practice, this node is used together with `HalfDuplexServer` on the remote side.

The client selects TCP from the incoming destination offer at `Init`. The
upload and download lines each offer exact TCP before their own `Init`.

## Typical placement

A common layout is:

- some normal stream-producing or stream-consuming node before `HalfDuplexClient`
- `HalfDuplexClient`
- a transport path that can create two outbound connections
- `HalfDuplexServer` on the remote side
- normal service-facing nodes after `HalfDuplexServer`

This pair behaves like an adapter between one local full-duplex line and two remote half-duplex transport lines.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

```json
{
  "name": "halfduplex-client",
  "type": "HalfDuplexClient",
  "settings": {},
  "next": "outbound-transport"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"HalfDuplexClient"`.

- `next` `(string)`
  Required when `settings.upload` and `settings.download` are omitted. Both lines use this node.
  Must be omitted when the two path settings are supplied.

#### `settings`

| Setting | Type | Description |
| --- | --- | --- |
| `upload` | string | Entry node for the upload transport line. Requires `download`. |
| `download` | string | Entry node for the download transport line. Requires `upload`. |

Omit both settings to send both lines through the required top-level `next`.
Supply both settings to select named paths and omit `next` entirely. Supplying only
one setting, mixing the pair with `next` (including `null`), or using an empty,
non-string or unknown name rejects startup. Both names may identify the same node;
that branch is attached once. Self-references, cyclic paths, incompatible layers
and branches already bound to another predecessor are rejected.

Both `upload` and `download` must accept a byte stream. WaterWall checks
each named node and any private helper at its input during startup.
Naming `UdpConnector` directly fails this check. A path such as
`KcpClient → UdpConnector` works because KcpClient accepts a stream
and carries it over UDP.

The download path also receives upstream Init and its pairing intro. Its
name describes the application data direction.
Both paths must ultimately reach one `HalfDuplexServer` pairing group: either the
same instance or servers joined through `settings.pair`. The user is responsible
for arranging that remote topology; this node cannot validate it.

## Usage and troubleshooting

### Alternative examples

Separate transport paths:

```json
{
  "name": "halfduplex-client",
  "type": "HalfDuplexClient",
  "settings": {
    "upload": "upload-transport",
    "download": "download-transport"
  }
}
```

### Complete TLS/KCP Topology

One local TCP stream can upload over TLS/TCP and download over KCP/UDP. The two
client branches start at `HalfDuplexClient`; both server branches belong to the
same configuration:

```text
Client:
TcpListener -> VlessClient -> HalfDuplexClient
  upload   -> TlsClient -> TcpConnector == TLS/TCP ==> server TcpListener
  download -> KcpClient -> UdpConnector == KCP/UDP ==> server UdpListener

Server:
TcpListener -> TlsServer -> hs1 -> VlessServer -> TcpUdpConnector
UdpListener -> KcpServer -> hs2 (pair: hs1)
```

`hs1` and `hs2` share one pairing group, and the reconstructed application line
continues through `hs1` to `VlessServer` and `TcpUdpConnector`.
Both transport connections are initiated by the client. The path names describe
application payload directions; KCP still exchanges acknowledgements and control
traffic in both directions. Swap the client's `upload` and `download` values to
reverse the transport roles without changing the server's `pair` setting.

See the [complete TLS/KCP walkthrough](../../WaterWall-Docs/docs/03-examples/tunnels/halfduplex-split-transports.mdx)
and the [client/server configuration files](examples/tls-kcp) for setup and execution.

### Notes And Caveats

- `HalfDuplexClient` is intended to be paired with `HalfDuplexServer`.
- Choose either a shared `next` or both `settings.upload` and `settings.download`.
- The first upstream payload is special because it carries the pairing intro for the upload side.
- The intro is exactly 17 bytes: one role byte and one fresh 128-bit pair ID.
- The download line sends only the intro at startup and is then used mainly for return traffic.
- `UpstreamEst` and `DownstreamInit` are disabled in the current implementation.

## Implementation details

### What It Does

- Accepts one normal line from the previous node.
- Creates two outbound lines through the selected transport paths.
- Uses the first payload to introduce and pair the two half-connections.
- Sends all later upstream payload only on the upload connection.
- Receives downstream payload back from the download connection and forwards it to the previous node.
- Drains accepted upload bytes when the original line finishes, then waits for download completion.

This tunnel is useful when the transport path or remote layout wants separate flows for upload and download instead of one bidirectional connection.

### Detailed Behavior

#### Line splitting model

When a new line arrives from the previous node, `HalfDuplexClient` creates:

- one upload line
- one download line

Both are initialized through their selected branch entries on the same worker.

The original local line remains the main line. All three lines point to
one client-owned pair. The pair keeps the upload queue and the shared
pair ID through application close.

#### Pairing handshake

Each logical pair receives a fresh 128-bit identifier from the fast CSPRNG.

On the first upstream payload only:

- `HalfDuplexClient` creates a 17-byte intro containing one exact role command
  followed by the 16-byte pair identifier
- sends the download-role copy by itself on the download line
- prefixes the upload-role copy to the user's first real payload on the upload line

After that first payload:

- all further upstream payload goes only through the upload line
- downstream payload is expected to come back through the download line

So the remote `HalfDuplexServer` learns that the two incoming transport lines belong to the same logical connection.
The identifier is internal routing metadata. It does not authenticate either
half or protect the transport; configure security nodes when those properties
are required.

#### Data flow direction

- Local upstream payload: previous node -> `HalfDuplexClient` -> upload line -> upload path
- Remote downstream payload: download path -> download line -> `HalfDuplexClient` -> previous node

The upload line is used for normal client-to-server data.

The download line exists mainly so the remote side has a dedicated return path for server-to-client data.

#### Establishment, ordering and close

The client prepares both transport lines before sending either `Init`. The
first transport `Est` reaches the application once. Valid payload can proceed
before `Est`. The client queues every first upload, even an empty one.
It sends the download introduction first. After local delivery it checks
both connections for rejection or pressure before sending the upload
introduction with the same pair ID. No remote reply is required.

The temporary upload FIFO holds input during child pressure or replay. It
allows up to 2 MiB of logical bytes and 8 MiB of queue charge. While the
download intro is blocked, the entire first queued upload still counts
toward both limits. Later input waits behind the first upload.
An unsent upload waits while its transport remains paused.
Replay waits for delivery and pressure feedback between writes.
The application resumes only after both children release pressure and older
input has drained. While the path stays open, application read `Pause` and
`Resume` reach download in order after `Init`, including repeats. Closing
an edge cancels queued pressure on that edge. Ready data skips the upload
FIFO and queues on the receiving line. The client maps data, pressure and closure
between the borrowed main line and its owned children.

Once both intros have been submitted, upload `Finish` retires only that
line. Main and download remain available for the response. Download `Finish`
closes a live application. Transport loss before upload intro submission
aborts setup while the application is active.

When the application finishes after both child Inits have been submitted, the client detaches the
borrowed main line. If upload data remains, the client publishes any pending
intros with their shared pair ID and drains admitted bytes in order, observing
each transport's Pause. It releases the application's download read hold, then
finishes upload and keeps download available for peer completion. An early
download Finish after delivery of its intro leaves the upload drain running.
The two transports share a 30-second drain deadline measured from submission
of the application `Finish`.
Worker shutdown or transport failure settles any affected child and its retained
buffers. Received Finish is never reflected toward its sender.

### Splice and setup storage

The first upstream delivery, including an empty delivery, triggers both 17-byte
intros with the same 128-bit pair ID. The upload intro and the first body piece
share an ordinary buffer. A large first input leaves the bounded FIFO
in order, targeting 1 MiB per piece plus framing. The client
reuses ordinary input with sufficient headroom. It copies a splice prefix
and private-pipe body in order when framing an introduction. The download
intro is ordinary. Later ready payloads retain their original representation.
The temporary upload FIFO can retain splice wrappers without materializing
them; its inclusive 2 MiB logical-byte and 8 MiB queue-charge limits do not cap
every ready delivery. Allocated outputs retain onward padding.

Both nodes advertise `kNodeFlagSupportsSplice`. The client requires 17 bytes of
left padding for its upload intro; the server requires zero.
Actual splice reads require platform/build support, `misc.splice` enabled, and
support from every node in the expanded chain, including the server's PipeTunnel
wrapper and all neighbors. Ordinary buffers remain valid in every state. Path
selection does not change the pairing wire format or read-preference behavior.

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
| `required_padding_left` | `17` bytes |
