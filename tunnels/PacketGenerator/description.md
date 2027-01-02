<!--
Documentation version: 155
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/PacketGenerator.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/PacketGenerator.mdx, and all files must keep the same documentation version.
-->

# PacketGenerator Node

## Overview

`PacketGenerator` is a layer-3 IPv4 packet generator. It pre-builds packets at startup and sends them across the worker
packet lines during the configured duration.

## Typical placement

### WireGuard Placement

Generated packets can enter the client directly:

```text
PacketGenerator -> WireGuardClient -> UdpConnector
```

## Minimal practical example

For an in-process check, connect this node to the `count` node in the PacketCounter example.

### Example

```json
{
  "name": "packet-generator",
  "type": "PacketGenerator",
  "settings": {
    "source-ipv4-range": "198.51.100.10/32",
    "dest-ipv4": "203.0.113.20",
    "protocol-number": "ICMP",
    "include-ping-variants": true,
    "duration-ms": 1000,
    "packets-per-ip": 1
  },
  "next": "count"
}
```

The counter should receive 11 packets, with 5 under protocol 1 and 3 each under 58 and 41.
The variant breakdown should show one of each of the ten variants.

## Configuration

### Settings

- `source-ipv4-range`: required IPv4 CIDR range or list of ranges
- `packets-per-ip`: optional positive integer, default `1`
- `dest-ipv4`: required destination IPv4 address
- `protocol-number`: `TCP`, `UDP`, `ICMP`, or `ALL`
- `include-ping-variants` is an optional boolean. It defaults to `false`. Set it to `true` to add ten Ping and Ping6 packets per source per repeat.
- `duration-ms`: required positive duration in milliseconds
- `dest-port`: required for `TCP`, `UDP`, or `ALL`
- `src-port`: required for `TCP`, `UDP`, or `ALL`

### Ping variants

Each repeat keeps the selected base packet, or all 255 base packets for `ALL`. With
`"include-ping-variants": true`, the generator also wraps the selected packet
(`ICMP` for `ALL`) in the following formats. Every packet has an outer IPv4 header.

| Format | IPv4 protocol | Extra packets per repeat |
| --- | --- | --- |
| PingClient | 1 | Echo Request (8/0), Echo Reply (0/0), Destination Unreachable (3/3) and an Echo Request with an incorrect ICMP checksum |
| Ping6 direct | 58 | Echo Request, Echo Reply and an Echo Request with an incorrect Echo checksum |
| Ping6 IPv6-in-IPv4 | 41 | The same three Ping6 variants with an inner IPv6 header from `2001:db8::1` to `2001:db8::2` |

The extra packets share the configured `duration-ms` and count toward the packet store limit.
Multiply `packets-per-ip` by 11 for a single protocol or 265 for `ALL` to get the total per source.

## Usage and troubleshooting

### Note

With `include-ping-variants` off, each source generates `packets-per-ip` packets for a single
protocol or `packets-per-ip * 255` for `ALL`.
PacketGenerator materializes its packet store before sending, so large ranges and high repeat counts must fit under the
`8 GiB` safety cap.

Give PacketCounter the same `source-ipv4-range`, `protocol-number` and `include-ping-variants`.
Set its `expected-packets-per-ip` to the sender's `packets-per-ip`, even for `ALL`.
PacketCounter adds the variants automatically and reports each one by name.

## Implementation details

### Core Behavior

- chain head only
- accepts one or more IPv4 source ranges and one destination IPv4 address
- writes endpoints into the generated packet bytes. The worker packet
  line is shared across flows
- `packets-per-ip` repeats each source IP `N` times, default `1`
- `ALL` covers base protocols 0 through 254 in every repeat
- source ranges are processed in order and are not interleaved
- prebuilt packet storage is capped at `8 GiB` and also must fit in the platform `size_t` address space
- does not close or finish worker packet lines after sending
- pauses that worker's sends on downstream `Pause` and continues on `Resume` using the original schedule
- waits for queued feedback before sending another packet or reporting completion
- cancels the worker's timer and any pending send when downstream `Finish` arrives

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagSingleton` |
| `layer_group` | `kNodeLayer3` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer3` |
| `required_padding_left` | `0` bytes |
