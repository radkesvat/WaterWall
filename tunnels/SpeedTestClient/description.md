<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/SpeedTestClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/SpeedTestClient.mdx, and all files must keep the same documentation version.
-->

# SpeedTestClient Node

## Overview

`SpeedTestClient` is a synthetic chain-head bandwidth test tunnel. It creates normal WaterWall lines, sends framed
speed-test traffic into the next tunnel, validates frames received back from the server, and prints interval and final
throughput reports.

It is meant for measuring a WaterWall chain or transport path. It does not open sockets itself and it is not a packet
line tunnel. Pair it with `SpeedTestServer` on the other side of a TCP or UDP transport.

## Typical placement

`SpeedTestClient` must be the first node in its chain. It sends generated traffic upstream to the configured transport:

- `SpeedTestClient -> TcpConnector`
- `SpeedTestClient -> UdpConnector`
- `SpeedTestClient -> TlsClient -> TcpConnector`
- `SpeedTestClient -> EncryptionClient -> TcpConnector`

The remote side should normally be:

- `TcpListener -> SpeedTestServer`
- `UdpListener -> SpeedTestServer`
- `TcpListener -> TlsServer -> SpeedTestServer`
- `TcpListener -> EncryptionServer -> SpeedTestServer`

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### TCP Example

Client side:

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
      "report-interval-ms": 1000,
      "connection-count": 4,
      "payload-size": 131072,
      "terminate-on-complete": true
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
      "json-summary": true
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
  Must be exactly `"SpeedTestClient"`.

- `next` `(string)`
  The next node that should receive the generated speed-test lines.

### Optional `settings`

- `mode` `(string)`
  Selects the framing mode and the exact destination transport published before `Init`. Supported values are
  - `"tcp"`: stream mode. Frames are read from a byte stream.
  - `"udp"`: datagram mode. Each WaterWall payload buffer is one speed-test frame.

  Default: `"tcp"`

- `direction` `(string)`
  Test direction. Supported values:
  - `"upload"` or `"send"`: client sends data, server receives and reports.
  - `"download"` or `"receive"`: server sends data, client receives and reports.
  - `"bidirectional"` or `"both"`: both sides send and receive at the same time.

  Default: `"upload"`

- `duration-ms` `(integer)`
  Measured test duration after warmup.
  Default: `10000`

- `warmup-ms` `(integer)`
  Time before the measured interval starts. Warmup data is sent and optionally validated but excluded from byte totals.
  Default: `0`

- `report-interval-ms` `(integer)`
  Interval report cadence.
  Default: `1000`

- `start-delay-ms` `(integer)`
  Delay before each generated line is started after tunnel startup.
  Default: `50`

- `timeout-ms` `(integer)`
  Watchdog timeout for each generated stream. Must be greater than `warmup-ms + duration-ms`.
  Default: `warmup-ms + duration-ms + 30000`
  The timeout must fit in `1..INT_MAX` milliseconds. If the default exceeds that range,
  set a valid explicit timeout or shorten the test.

- `connection-count` `(integer)`
  Number of parallel WaterWall lines to create.
  Default: `1`

- `payload-size` `(integer)`
  Data bytes inside each speed-test `DATA` frame, excluding the `48` byte protocol header.
  Defaults:
  - TCP: `131072`
  - UDP: `3800`

  Maximum:
  - TCP: `16777216`
  - UDP: `64952`

- `target-bits-per-sec` `(number)`
  Optional sender pacing rate in bits per second.
  Default: `0` in TCP mode, meaning send as fast as backpressure allows.

- `udp-target-bits-per-sec` `(number)`
  UDP-specific pacing rate in bits per second.
  Default: `10000000` in UDP mode.

- `target-megabits-per-sec` `(number)`
  Alternative pacing field expressed in megabits per second.

  Only one of `target-bits-per-sec`, `udp-target-bits-per-sec`, and `target-megabits-per-sec` may be configured.
  The rate after conversion to bits per second must be finite, non-negative, and below `2^64`.

- `verify-payload` `(boolean)`
  Generate and verify deterministic payload bytes at both endpoints. Default: `false`.

- `json-summary` `(boolean)`
  Prints a compact final JSON-style summary in addition to normal logs.
  Default: `false`

- `terminate-on-complete` `(boolean)`
  Exits WaterWall after all streams finish. Exit code is `0` when all streams succeeded and `1` if any stream failed.
  Default: `true`

## Usage and troubleshooting

### UDP Example

Client side:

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
      "report-interval-ms": 1000,
      "payload-size": 3800,
      "udp-target-bits-per-sec": 10000000,
      "terminate-on-complete": true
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
    "type": "SpeedTestServer"
  }
]
```

### Notes And Caveats

- `SpeedTestClient` creates normal connection lines. It does not use packet lines.
- UDP mode measures datagram delivery. Loss, duplicates, and reordering are reported instead of hidden.
- TCP mode has no default pacing and can send as fast as the chain and socket backpressure allow.
- `payload-size` is speed-test payload bytes; the on-wire WaterWall payload also includes a `48` byte speed-test frame
  header.
- The tunnel is a benchmark/test generator, not an application proxy.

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
Each TCP receiver reads a 48-byte header from WaterWall input. It consumes
`DATA` as bytes arrive, even for a 16 MiB frame. With verification enabled
it checks the pattern at the current byte offset in pieces of at most
64 KiB. Otherwise it can discard available bytes from a private pipe
through `/dev/null` on Linux, with bounded ordinary reads as a fallback.

A measured frame contributes bytes, one packet, a jitter update when
applicable and at most one verification result on completion. Closing
mid-frame fails the stream and earns no completion. WaterWall retains
partial headers and controls in the shared line budget. UDP processes
whole datagrams. Senders generate output in ordinary memory.

Each send task checks current output pressure. Per stream it sends up to 1 MiB of one
TCP `DATA` body or up to 32 complete UDP `DATA` frames. A larger TCP frame
keeps one header and the configured `payload-size` across tasks. If a
failure prevents the sender from completing that body, it aborts the
stream. The next task runs on a later loop turn. A rate limit can delay
it further.

## Implementation details

### What It Does

- acts as a chain head and creates the test lines itself
- starts `connection-count` independent normal lines during tunnel startup
- sends an upstream `Init` to the next tunnel for each generated line
- sends a protocol `HELLO`, optional upload `DATA`, `END`, and expects server reports
- optionally receives download `DATA` from the server and checks payload bytes when verification is enabled
- prints interval sender/receiver reports and an aggregate final summary
- exits WaterWall when all streams complete unless `terminate-on-complete=false`

### Detailed Behavior

#### Startup and line creation

On start, `SpeedTestClient` schedules one startup task per requested stream. Each task:

- chooses a worker by `stream_id % workers_count`
- creates a normal WaterWall line on that worker
- initializes this tunnel's per-line state
- sends upstream `Init` to the next tunnel
- arms a watchdog for the configured timeout

The client registers each normal line before `Init`. A stream that survives
startup gets its watchdog even if output pressure delays `HELLO`. Cleanup detaches
the line and records its result once. An `Abort` during the exchange counts
as a failed stream. Worker shutdown releases any remaining streams without
adding results.

Once the UDP handshake succeeds, a late `HELLO` retry cannot start a second
data sender or move its pacing deadline.

#### Startup and HELLO

After the next tunnel's `Init` returns on a live line, the client sends
`HELLO` as soon as its send side is unpaused. The local warmup and measurement
window starts with the first `HELLO` submission. The frame carries the test settings.

- protocol mode
- requested direction
- duration and warmup
- report interval
- payload size
- target bandwidth
- total stream count
- payload verification policy
- stream id

In UDP mode, the client waits for the server `ACK` before sending data. While waiting, it retransmits `HELLO` at a short
interval so a lost datagram does not stall the test.

#### Data and reports

Upload data is sent upstream as `DATA` frames. Download data is received downstream from the server. When `verify-payload=true`, payload bytes use a
deterministic pattern keyed by stream id, sequence number, and direction; otherwise bodies are zero-filled.

The receiver tracks:

- bytes
- packets
- valid packets
- lost packets
- duplicate packets
- out-of-order packets
- validation errors
- jitter estimate

At the end of each direction, the sender sends an `END` frame. The server sends final `REPORT` frames for upload and/or
download. The client completes a stream only after all expected final reports are received.

In TCP mode, warmup and measured `DATA` each start at sequence zero.
Gaps, duplicates and warmup after measured data fail the stream, even
with `verify-payload=false`. Each `END` must match the next measured
sequence number and the measured byte and packet totals. Each direction
can finish first. Its `REPORT` must follow its `END`. The client rejects
any extra bytes received after the final required `REPORT` before closing.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` + `kNodeFlagSupportsSplice` |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer4Stream` in TCP mode or `kNodeLayer4Datagram` in UDP mode |
| `required_padding_left` | `0` bytes |
