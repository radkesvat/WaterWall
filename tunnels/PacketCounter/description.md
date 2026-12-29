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

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Example

```json
{
  "name": "packet-counter",
  "type": "PacketCounter",
  "settings": {
    "source-ipv4-range": [
      "8.8.8.0/24",
      "1.1.1.0/24"
    ],
    "protocol-number": ["TCP", "UDP", 253],
    "expected-packets-per-ip": 100,
    "report-after-ms": 7000,
    "output-file": "packet-counter-report.txt"
  }
}
```

## Configuration

### Settings

- `source-ipv4-range`: required IPv4 CIDR range or list of ranges to track
- `protocol-number`: required `TCP`, `UDP`, `ICMP`, `ALL`, integer 0–255, or a nonempty mixed array of names and integers; duplicates are invalid, and `ALL` is valid only alone (selecting 0–254)
- `expected-packets-per-ip`: optional positive expected count per selected protocol and source IP, default `1`; received counts may exceed it
- `report-after-ms`: optional positive report delay, default `1000`; set it longer than the sender duration plus any expected tunnel delay/reordering window
- `output-file`: report path, default `packet-counter-report.txt`

## Usage and troubleshooting

### Pairing With `PacketGenerator`

- For any sender mode, including `ALL`, set receiver `expected-packets-per-ip` to sender `packets-per-ip`.
- The receiver multiplies by the selected protocol count for expected totals, reports one total row per IP, and lists each selected protocol beneath it in array order (numeric order for `ALL`).
- Excess packets remain in received counts; loss is summed by protocol, so excess on one does not hide another's shortfall.

Each input must contain exactly one IPv4 packet. Invalid header lengths,
truncated packets and trailing bytes count as `unexpected-packets`.
Each valid fragment counts separately. The counter does not verify checksums.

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
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer3` |
| `layer_group_prev_node` | `kNodeLayer3` |
| `layer_group_next_node` | `kNodeLayer3` |
| `required_padding_left` | `0` bytes |
