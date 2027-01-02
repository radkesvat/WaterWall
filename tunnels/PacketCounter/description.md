<!--
Documentation version: 154
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/PacketCounter.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PacketCounter.mdx, and all files must keep the same documentation version.
-->

# PacketCounter Node

## Overview

`PacketCounter` is an endpoint IPv4 packet counter. It groups packets by source IP and selected protocol number,
then writes a file report with per-IP totals, per-protocol counts, loss, and a text histogram.

## Typical placement

Receive raw IPv4 packets from a capture/output node:

```text
RawSocket -> PacketCounter
```

Receive packets from a tunnel path:

```text
UdpListener -> WireGuardServer(mode=packet) -> PacketCounter
```

`PacketCounter` can consume packets from upstream or downstream callbacks. It
can therefore be placed at the end of a packet chain, or at the start of a chain
where packets arrive from its next-side peer.

## Minimal practical example

For an in-process check, use this node with the PacketGenerator example.

### Example

```json
{
  "name": "count",
  "type": "PacketCounter",
  "settings": {
    "source-ipv4-range": "198.51.100.10/32",
    "protocol-number": "ICMP",
    "include-ping-variants": true,
    "expected-packets-per-ip": 1,
    "report-after-ms": 3000,
    "output-file": "packet-counter-report.txt"
  }
}
```

Expect 11 packets and zero loss. Protocol 1 includes one ordinary ICMP packet and four
Ping variants. Protocols 58 and 41 each include three Ping6 variants.

## Configuration

### Settings

- `source-ipv4-range`: required IPv4 CIDR range or list of ranges to track
- `protocol-number`: required `TCP`, `UDP`, `ICMP`, `ALL`, integer 0–255, or a nonempty mixed array of names and integers; duplicates are invalid, and `ALL` is valid only alone (selecting 0–254)
- `include-ping-variants` is an optional boolean. It defaults to `false`. Set it to `true` to count the ten PacketGenerator Ping and Ping6 variants separately.
- `expected-packets-per-ip` is a positive integer, default `1`. It applies to each selected base protocol and each enabled variant per source IP.
- `report-after-ms`: optional positive report delay, default `1000`; set it longer than the sender duration plus any expected tunnel delay/reordering window
- `output-file`: report path, default `packet-counter-report.txt`

## Usage and troubleshooting

### Pairing With `PacketGenerator`

Use the same `source-ipv4-range`, `protocol-number` and `include-ping-variants` on both nodes.
Set `expected-packets-per-ip` to the sender's `packets-per-ip`. Enabling variants adds ten
expected packets per source per repeat, even for an array or `ALL`. The counter includes
protocols 1, 58 and 41 automatically for these variants.

### Counting Ping variants

With `include-ping-variants` enabled, the counter checks unfragmented IPv4 packets for the
formats listed under PacketGenerator. It checks the type, code, trailer, native TCP, UDP or
ICMP length and, for protocol 41, the inner IPv6 addresses. It uses the received checksum to
distinguish valid Echo Requests from those with incorrect checksums. Other traffic with the
same format can also match.

Each packet counts once. If no variant matches, the counter uses the selected base protocol
or records the packet under `unexpected-packets` if that protocol was not selected.

### Packet and report handling

Each input must contain exactly one IPv4 packet. Invalid header lengths, truncated packets,
trailing bytes and sources outside the configured ranges count as `unexpected-packets`.
Each valid fragment counts separately under the base protocol rules.
Base protocol counting does not verify checksums.

The report lists each source total and its outer IPv4 protocol rows in selection order
(numeric order for `ALL`). These totals include the matched variants. A separate table
lists each enabled variant by name and protocol for each source, with expected, received
and lost counts. The counter keeps excess arrivals in `received` and calculates loss
separately for each base protocol and variant. An extra request cannot hide a missing reply.

When `report-after-ms` expires, PacketCounter writes the report to
`output-file` and requests shutdown of the WaterWall process. Packet-line
`Finish` does not trigger a report. If shutdown starts first, the counter
writes the report once after the workers drain. A write failure makes
the process exit with a nonzero status.

## Implementation details

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagChainEnd` |
| `layer_group` | `kNodeLayer3` |
| `layer_group_prev_node` | `kNodeLayer3` |
| `layer_group_next_node` | `kNodeLayer3` |
| `required_padding_left` | `0` bytes |
