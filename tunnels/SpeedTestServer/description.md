<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/SpeedTestServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/SpeedTestServer.mdx, and all files must keep the same documentation version.
-->

# SpeedTestServer Node

## Overview

`SpeedTestServer` is the chain-end peer for `SpeedTestClient`. It accepts speed-test frames from upstream, validates
upload data, optionally sends download data back downstream, and returns final sender/receiver reports to the client.

It is a normal connection-oriented tunnel. It does not create lines, it does not own line destruction, and it is not a
packet-line tunnel.

## Typical placement

`SpeedTestServer` must be the last node in its chain. It receives speed-test traffic from a listener or from any protocol
decapsulation stack in front of it:

- `TcpListener -> SpeedTestServer`
- `UdpListener -> SpeedTestServer`
- `TcpListener -> TlsServer -> SpeedTestServer`
- `TcpListener -> EncryptionServer -> SpeedTestServer`

The client side should normally be:

- `SpeedTestClient -> TcpConnector`
- `SpeedTestClient -> UdpConnector`
- `SpeedTestClient -> TlsClient -> TcpConnector`
- `SpeedTestClient -> EncryptionClient -> TcpConnector`

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### TCP Example

Server side:

```json
[
  {
    "name": "speedtest-listener",
    "type": "TcpListener",
    "settings": {
      "address": "0.0.0.0",
      "port": 9000,
      "nodelay": true
    },
    "next": "speedtest-server"
  },
  {
    "name": "speedtest-server",
    "type": "SpeedTestServer",
    "settings": {
      "report-interval-ms": 1000,
      "json-summary": true,
      "quiet": false
    }
  }
]
```

Matching client side:

```json
[
  {
    "name": "speedtest-client",
    "type": "SpeedTestClient",
    "settings": {
      "mode": "tcp",
      "direction": "bidirectional",
      "duration-ms": 10000,
      "warmup-ms": 1000,
      "connection-count": 4,
      "payload-size": 131072
    },
    "next": "speedtest-out"
  },
  {
    "name": "speedtest-out",
    "type": "TcpConnector",
    "settings": {
      "address": "198.51.100.10",
      "port": 9000,
      "nodelay": true
    }
  }
]
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"SpeedTestServer"`.

`SpeedTestServer` is a chain end and must not have a `next` node.

### Optional `settings`

- `report-interval-ms` `(integer)`
  Fallback interval log cadence before a client `HELLO` is received. After `HELLO`, the client's requested report
  interval is used for that line.
  Default: `1000`

- `json-summary` `(boolean)`
  Initial setting for JSON summaries. The first valid `HELLO` sets the summary mode for this stream. A clear JSON flag
  turns summaries in this format off even if the server setting is `true`.
  Default: `false`

- `quiet` `(boolean)`
  Suppresses SpeedTestServer runtime logs, including accepted-stream, interval, final summary, and per-stream failure
  messages. Fatal configuration or invalid-chain diagnostics may still be logged.
  Default: `false`

## Usage and troubleshooting

### UDP Example

Server side:

```json
[
  {
    "name": "speedtest-udp-listener",
    "type": "UdpListener",
    "settings": {
      "address": "0.0.0.0",
      "port": 9001
    },
    "next": "speedtest-server"
  },
  {
    "name": "speedtest-server",
    "type": "SpeedTestServer",
    "settings": {
      "report-interval-ms": 1000
    }
  }
]
```

Matching client side:

```json
[
  {
    "name": "speedtest-client",
    "type": "SpeedTestClient",
    "settings": {
      "mode": "udp",
      "direction": "upload",
      "duration-ms": 10000,
      "warmup-ms": 1000,
      "payload-size": 3800,
      "udp-target-bits-per-sec": 10000000
    },
    "next": "speedtest-udp-out"
  },
  {
    "name": "speedtest-udp-out",
    "type": "UdpConnector",
    "settings": {
      "address": "198.51.100.10",
      "port": 9001
    }
  }
]
```

### Notes And Caveats

- `SpeedTestServer` is only useful with a matching `SpeedTestClient`.
- It is a chain end and its downstream entry callbacks are intentionally disabled.
- It stores per-line state for normal connection lines only. It does not operate on WaterWall packet lines.
- UDP mode reports packet loss and reordering; it does not retry data frames.
- The server trusts the client to choose the test shape, but validates payload sizes and frame types before buffering or
  processing them.

## Advanced behavior

### Payload verification and splice

`verify-payload` on `SpeedTestClient` defaults to `false` and selects the policy
for both endpoints through the HELLO flags. Set it to `true` to generate and check
the deterministic payload pattern. With verification disabled, senders generate
initialized zero-filled bodies and receivers count their lengths without checking
payload bytes. Frame headers, lengths, stream IDs, sequence accounting and final
reports are still processed. `valid_packets` and payload `validation_errors` stay
zero when verification is disabled; JSON summaries include `verification_enabled`.

Both nodes support splice on eligible TCP chains when `misc.splice=true`.
The receiver caches the 48-byte header, returns immediately for incomplete frames,
and discards unchecked DATA bodies from their private pipes through `/dev/null`
on Linux without copying the body into userspace. Unavailable sink/splice support
falls back to bounded ordinary reads. Control bodies and verified DATA bodies are
materialized when needed. UDP retains per-datagram handling. Generated output is
ordinary memory; enabling splice does not make payload generation zero-copy.

Each line bounds retained incomplete-frame storage to `2 * (16 MiB + 48)` charged
bytes, compacting before refusing excess storage. This bound applies only to the queue.

Each send task checks current output pressure. Per stream it sends up to 1 MiB of one
TCP `DATA` body or up to 32 complete UDP `DATA` frames. A larger TCP frame
keeps one header and the configured `payload-size` across tasks. If a
failure prevents the sender from completing that body, it aborts the
stream. The next task runs on a later loop turn. A rate limit can delay
it further.

## Implementation details

### What It Does

- acts as a chain end for a `SpeedTestClient` flow
- initializes per-line state during upstream `Init`
- immediately sends downstream `Est` to report readiness of the server endpoint
- accepts the client's `HELLO` and replies with `ACK`
- checks upload frame structure, with optional payload-pattern verification
- optionally sends download `DATA` frames to the client
- sends final `REPORT` frames for completed upload and download directions
- closes the downstream side after the test is complete or after a protocol failure

### Detailed Behavior

#### Init and establishment

On upstream `Init`, `SpeedTestServer`:

- initializes its per-line state
- creates a splice-aware stream buffer for TCP-mode framing
- sends downstream `Est` to the previous tunnel

The speed-test exchange begins when the server receives the client's `HELLO`.

#### HELLO and ACK

The first client frame must be a `HELLO`. It configures the server's per-line behavior:

- `tcp` or `udp` mode
- upload, download, or bidirectional direction
- duration and warmup
- report interval
- payload size
- target bandwidth
- total stream count and stream id

After accepting the `HELLO`, the server sends an `ACK` downstream. In UDP mode, duplicate `HELLO` frames are answered
with another `ACK` so a lost ACK does not leave the client waiting forever.

#### Upload receive path

When upload is enabled, upstream `DATA` frames are counted. If the client enables `verify-payload`,
their bodies are also validated against its deterministic pattern.

The server tracks:

- bytes
- packets
- valid packets
- lost packets
- duplicate packets
- out-of-order packets
- validation errors
- jitter estimate

When the client sends upload `END`, the server sends a receiver `REPORT` downstream.

#### Download send path

When download is enabled, the server schedules downstream `DATA` frames after `HELLO` is accepted. It uses the same
payload size, warmup, duration, and optional target bandwidth requested by the client.

At the end of the download interval, the server sends:

- download `END`
- sender `REPORT`

In UDP mode the server sends three copies of each final `END` and `REPORT` while the stream stays open.

#### Stream and datagram framing

In TCP mode, incoming bytes are accumulated in a `splice_stream_t` and decoded as speed-test frames. Oversized or
malformed frame lengths fail the line instead of allowing unbounded buffering.

In UDP mode, each WaterWall payload buffer must contain exactly one speed-test frame. The server does not treat UDP
payloads as a byte stream.

In TCP mode, warmup and measured `DATA` each start at sequence zero.
Gaps, duplicates and warmup after measured data fail the stream, even
with `verify-payload=false`. Each `END` must match the next measured
sequence number and the measured byte and packet totals. The server rejects
any extra upload bytes received after upload `END`, even while the
download is still running. It checks queued input before sending the
upload `REPORT`.

#### Finish behavior

The server borrows each incoming line. During normal cleanup it counts
a stream once all requested directions have finished and the runtime has
accepted a `REPORT` for each one. A peer can close as soon as it receives the last required
report. The server still records the completed stream and its statistics,
even if that close interrupts the remaining UDP copies. An `Abort` before
normal cleanup cancels the exchange without counting a completed stream.

A received `Finish` releases local state and stops reporting. On local
completion or failure, the server submits the final protocol frames and
requests close. The runtime orders downstream `Finish` after that output.
A pending report timer cannot restart a retired stream.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd` + `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |
