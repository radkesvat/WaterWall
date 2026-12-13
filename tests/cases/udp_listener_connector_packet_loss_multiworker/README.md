# Udp listener connector packet loss multiworker

## Topology

- `packet-generator`: `PacketGenerator` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `udp-connector-a`
- `udp-connector-a`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener-a`: `UdpListener` → `udp-connector-b`
- `udp-connector-b`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener-b`: `UdpListener` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `packet-counter`
- `packet-counter`: `PacketCounter` (terminal or independently bound endpoint)

## Settings

`packet-generator.duration-ms=200`.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.udp_listener_connector_packet_loss_multiworker`

This case verifies a two-hop UDP loopback path across four workers with explicit packet/stream bridges at the outer edges and
  a middle `UdpListener -> UdpConnector` chain, exercising listener-created Layer-4 lines that immediately feed another
  UDP connector, with zero packet loss required.
