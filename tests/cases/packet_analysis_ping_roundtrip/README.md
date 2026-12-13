# Packet analysis ping roundtrip

## Topology

- `sender`: `PacketGenerator` → `ping-client`
- `ping-client`: `PingClient` → `receiver`
- `receiver`: `PacketCounter` (terminal or independently bound endpoint)

## Settings

`sender.duration-ms=100`.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.packet_analysis_ping_roundtrip`

The report contains three ICMPv4 carriers from each original source in
`198.51.100.0/31`. PingClient reuses each packet's IPv4 header and sends
type 8/code 0.
