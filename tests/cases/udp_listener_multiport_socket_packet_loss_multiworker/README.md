# Udp listener multiport socket packet loss multiworker

## Topology

- `packet-generator`: `PacketGenerator` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `packet-counter`
- `packet-counter`: `PacketCounter` (terminal or independently bound endpoint)

## Settings

`packet-generator.duration-ms=200`.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.udp_listener_multiport_socket_packet_loss_multiworker`

This case verifies `UdpListener` with the socket multiport backend across four workers while a bridged Layer-4 `UdpConnector`
  sends to an integer destination port inside the listener's port range, with zero packet loss required.
