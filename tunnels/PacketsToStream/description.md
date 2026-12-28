<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/PacketsToStream.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PacketsToStream.mdx, and all files must keep the same documentation version.
-->

# PacketsToStream Node

## Overview

`PacketsToStream` connects a packet side of the chain to a normal L4 line on
each worker. It sends each IPv4 packet as one payload delivery. Those deliveries
can also be concatenated into a byte stream, so the output line offers both TCP
and UDP by default. The IPv4 protocol inside each packet is independent of the
selected carrier.

The current implementation is **IPv4-only**. It does not add any framing header: each outgoing IPv4 packet
is written to the stream as-is, and the on-wire format is a raw concatenation of IPv4 packets. Packet
boundaries are recovered from each packet's **IPv4 total-length field**, so no length prefix is needed.

Non-IPv4 payloads (including IPv6) are dropped in both directions.

## Typical placement

A common layout is:

- a packet-producing or packet-consuming node before `PacketsToStream`
- `PacketsToStream`
- stream-oriented transport or processing nodes after it

### Basic two-server use case

- `server1`: `TunDevice` -> `PacketsToStream` -> `TcpConnector`
- `server2`: `TcpListener` -> `StreamToPackets` -> `TunDevice`

This works because `PacketsToStream` and `StreamToPackets` use the same IPv4-header-based, headerless format.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

```json
{
  "name": "packet-to-stream",
  "type": "PacketsToStream",
  "settings": {
    "sensitive-mode": true,
    "interval-ms": 50,
    "tolerance-ms": 150
  },
  "next": "stream-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"PacketsToStream"`.

- `next` `(string)`
  The next node that should receive the forwarded data payload.

#### `settings`

There are no required tunnel-specific settings in the current implementation.

### Optional `settings` Fields

- `protocol` `(string, default: "both")`
  Sets the destination transport offer for each new output line. Use `"tcp"`
  for TCP only or `"udp"` for UDP only.

- `sensitive-mode` `(boolean)`
  Enables sensitive-mode heartbeat handling for the worker-local stream line.

- `interval-ms` `(integer, default: 50)`
  Client-side only. Heartbeat send interval in milliseconds when `sensitive-mode` is enabled.

- `tolerance-ms` `(integer, default: 150)`
  Client-side only. Reply timeout in milliseconds, measured from PING handoff to the next node until `PacketsToStream`
  processes the matching PONG.

- `packet-validation-level` `(string, default: "none")`
  Optional packet validation mode. See the Packet Validation section for usage and caveats.

## Usage and troubleshooting

### Notes And Caveats

- This node is IPv4-length based (no framing header), not `2-byte length + payload` based.
- It is IPv4-only; IPv6 and non-IPv4 payloads are dropped in both directions.
- Pair it with `StreamToPackets` on the other side to restore packet boundaries.
- It owns one stream output line per packet worker on the send side and decodes return packets on that stream line's worker.
- Upstream `est`, `pause`, `resume`, and `finish`, plus downstream `init`, are not part of the intended normal callback path for this tunnel.

## Advanced behavior

### Packet Validation

`packet-validation-level` controls validation of packets decoded from incoming downstream framed data. Upstream packets
that `PacketsToStream` receives from the packet side use only the basic framing checks before sending.

Supported values:

- `"none"`: default. No *configurable* validation is performed, but the size-based extractor still applies
  unconditional, lighter-than-`loose` structural checks before treating bytes as a packet: the head must be IPv4
  (version `4`), the IPv4 header length must be at least the minimum, and the IPv4 total length must be
  self-consistent (`>= header length`) and within the pipeline packet bound. These checks only decide how many
  bytes a packet consumes; they never reject a packet that passes them, so garbage that happens to look like a
  valid IPv4 header is still forwarded (see Garbage Resilience).
- `"loose"`: drops non-IPv4 packets and malformed IPv4 packets. Checks include minimum IPv4 header size, version,
  IPv4 header length, and IPv4 total length matching the received frame payload length.
- `"hard"`: applies `loose` checks, verifies the IPv4 header checksum, and verifies TCP, UDP, and ICMP checksums for
  non-fragmented packets. IPv4 UDP packets with checksum `0` are accepted because that is valid for IPv4 UDP.

Example:

```json
"settings": {
  "packet-validation-level": "hard"
}
```

When validation drops a decoded downstream packet, `PacketsToStream` writes a warning log with the validation level and
reason.

`IpManipulator` tricks such as `preserve-tcp-bitflags` and source/destination port ghosting append bytes by increasing the IPv4
total-length field. Chained tricks are therefore valid as long as each transformed packet's IPv4 total length matches the
actual packet length on the wire and any requested checksum recalculation has happened before validation.

For fragmented IPv4 packets in `"hard"` mode, the IPv4 header checksum is verified. TCP/UDP/ICMP checksums are skipped
for fragments because transport checksums can only be fully verified after reassembly.

## Implementation details

### What It Does

- Accepts packet payload from the previous side.
- Creates and maintains one stream-facing line per worker toward the next node.
- For each outgoing packet, validates it is a self-consistent IPv4 packet and forwards it raw (IPv6 is dropped).
- Buffers return stream data and extracts complete IPv4 packets using the IPv4 total-length field.
- Sends each reconstructed packet back to the previous side on the worker that owns that packet's inner flow.
- Accepts return traffic for any inner flow on any of its stream lines.
- Recreates the stream-facing line if that line is closed.

This tunnel is a packet-to-stream adapter based on IPv4 header parsing, not explicit length framing.

### Detailed Behavior

#### Worker-local data line

`PacketsToStream` maintains a stream-facing line for each worker as needed.

When traffic is initialized on that worker:

- the tunnel creates a new line toward the next node
- stores it in worker-local state and publishes the configured transport offer
- initializes the next node with that new line

That data line is then reused for packet payload arriving on the same worker.

#### Data flow direction

- Packet side to data side: previous node -> `PacketsToStream` -> stream-facing line -> next node
- Data side back to packet side: next node -> `PacketsToStream` -> reconstructed packet -> previous node

From the packet side, this tunnel behaves like a packet-preserving adapter.

From the next side, it behaves like a normal line carrying framed bytes.

#### Wire format

There is no framing header. Each packet is written to the stream as a raw IPv4 packet:

- N bytes: the IPv4 packet, whose own total-length field is `N`

Maximum packet size accepted by this node is limited by `kMaxAllowedPacketLength`.

#### Checksum recalc behavior

The packet callback takes and clears the buffer request with
`packettunnelTakeChecksumRequest(buf)` before any
drop or stream creation callback. The saved request belongs only to that packet,
so a dropped packet or a reentrant `Init` cannot pass it to unrelated traffic.

Before sending, the node applies any saved checksum request and checks the
same basic IPv4 framing geometry used by the decoder: version 4, a header of
at least 20 bytes fitting within the declared total length, and a total length
matching the buffer within `kMaxAllowedPacketLength`. IPv6 and malformed
framing are dropped independently of `packet-validation-level`.

#### Packet decoding on return path

Return traffic from the next side is buffered in a read stream.

The tunnel then:

- waits for at least a full minimum IPv4 header
- reads the IPv4 total-length field
- waits until the whole packet (`total length`) is available
- emits the packet back to the previous side on the stream worker's packet line

Packet boundary recovery is based on the IPv4 total-length field. A peer may
return any inner flow on any stream line. The decoder forwards locally; a later
stateful consumer selects its own flow worker. The parser, heartbeat state and
output-line recreation also stay owned by the stream line's worker.

#### Garbage Resilience

The decoder never trusts the stream. The worst a hostile or corrupted stream can do is make the decoder read
mis-sized "packets" and forward garbage until the byte stream happens to realign on a real IPv4 header; from that
point correct packets are read again. No input pattern can crash the node, read out of bounds, or stall it:

- a head that is not a structurally-valid IPv4 header causes the decoder to resynchronize, discarding bytes until
  the next plausible IPv4 start
- a head that looks like a valid IPv4 header is trusted for its declared size only
- forward progress of at least one byte is guaranteed on every step

#### Flow control

`PacketsToStream` owns the stream line and maps it to a separate worker
packet line. It stays in the path to parse IPv4 packets and replace a
closed carrier. The bridge checks the carrier's current upload pressure.
If the consumer is still paused when the worker handles the change, the
bridge sends `Pause` to the packet source. It sends `Resume` on the packet
line only after the carrier is ready and earlier work on both lines settles.
A short hold that clears before the check leaves the packet source running.

The bridge also pauses the packet source when queued uploads on the
normal carrier reach 1 MiB of data or half the effective Payload storage
limit (4,064 KiB by default). Queued WW controls use a separate allowance.
The source resumes once the carrier drains and the consumer is ready.
Packets arriving while paused are dropped.

A sealed carrier cannot take new packets or heartbeats. Finish and Abort
both detach the old carrier, cancel pending parser work and schedule a
replacement while the worker accepts new work. The packet line stays live.
After creating a live, unpaused stream line, the node sends Resume to the packet
source. This releases pressure left by an earlier stream without waiting
for another packet or Est. A hold that persists through Init keeps the source
paused. Any packet or heartbeat that triggered creation is settled before this Resume can release more input.

Sensitive-mode Ping can still cross an advisory hold. The Pong deadline
continues to run, and the heartbeat cannot reopen ordinary packet forwarding.

#### Finish and line recreation

If the stream-facing line toward the next node finishes:

- the old carrier is detached and its read buffer is cleared
- the worker queues replacement while normal admission remains open
- the next node receives Init on that new line

This keeps the packet-facing role stable while allowing automatic recreation of the stream-side line.

#### Sensitive mode heartbeat

When `sensitive-mode` is enabled:

- every `interval-ms`, `PacketsToStream` sends a heartbeat upstream on the current stream-facing line. Because the
  wire format is a raw concatenation of IPv4 packets, the heartbeat is itself a small, fully valid IPv4 packet
  tagged with a reserved experimentation protocol number and a `0xFF` payload
- it does not send another heartbeat while the previous one is still waiting for a reply
- a matching `0xDD`-payload PONG processed on the same active line before the deadline completes the heartbeat.
  The node consumes the PONG on the stream side
- if the matching PONG is missing or processed at or after the deadline, the current stream-facing line is finished
  locally, discarded, and recreated using the same worker-local bridge state

A busy worker can process a PONG late even if it arrived before the deadline.

This heartbeat lives entirely on the stream side and does not close the shared worker packet line.

#### Buffering limits

Complete packets in the current delivery are extracted before incomplete-input
retention is checked, including deliveries larger than 128 KiB. The parser leaves
fewer than 1,500 logical bytes when it needs more input. Oversized backing storage
for that suffix is compacted; its allocation allowance is the larger of 128 KiB
and one best-fit allocation for the suffix with the required padding.

A deferred batch may hold up to 16 MiB of data and 16 MiB of storage,
including one extracted packet. Empty input retains nothing.
Exceeding either limit closes the current carrier and schedules its replacement.

While the parser drains a deferred batch, WaterWall holds later reads
in the carrier's normal dispatch queue. They count against that line's
queue budget. Once the batch drains, queued reads can enter the parser
and complete a partial packet even while the reader remains paused.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagNone` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer3` &#124; `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer3` |
| `layer_group_next_node` | `kNodeLayer4` for `"both"`, `kNodeLayer4Stream` for `"tcp"`, or `kNodeLayer4Datagram` for `"udp"` |
| `required_padding_left` | `0` bytes |
