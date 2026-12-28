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

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Example

```json
{
  "name": "packet-generator",
  "type": "PacketGenerator",
  "settings": {
    "source-ipv4-range": [
      "8.8.8.0/24",
      "1.1.1.0/24"
    ],
    "dest-ipv4": "203.0.113.20",
    "protocol-number": "ICMP",
    "duration-ms": 5000,
    "packets-per-ip": 100
  },
  "next": "raw-ip"
}
```

## Configuration

### Settings

- `source-ipv4-range`: required IPv4 CIDR range or list of ranges
- `packets-per-ip`: optional positive integer, default `1`
- `dest-ipv4`: required destination IPv4 address
- `protocol-number`: `TCP`, `UDP`, `ICMP`, or `ALL`
- `duration-ms`: required positive duration in milliseconds
- `dest-port`: required for `TCP`, `UDP`, or `ALL`
- `src-port`: required for `TCP`, `UDP`, or `ALL`

## Usage and troubleshooting

### Note

When `protocol-number` is `ALL`, the total packets per source IP become `packets-per-ip * 255`.
PacketGenerator materializes its packet store before sending, so large ranges and high repeat counts must fit under the
`8 GiB` safety cap.

For a matching PacketCounter, set `protocol-number` to the expected protocol selection and
`expected-packets-per-ip` to sender `packets-per-ip`, including in `ALL` mode. PacketCounter
calculates its per-IP total and reports each protocol separately. Its protocol selection also
accepts arrays such as `[6, 17]` or `["TCP", "UDP"]`.

## Implementation details

### Core Behavior

- chain head only
- accepts one or more IPv4 source ranges and one destination IPv4 address
- writes endpoints into the generated packet bytes. The worker packet
  line is shared across flows
- `packets-per-ip` repeats each source IP `N` times, default `1`
- `ALL` mode still emits `255` protocol variants per repeat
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
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer3` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer3` |
| `required_padding_left` | `0` bytes |
