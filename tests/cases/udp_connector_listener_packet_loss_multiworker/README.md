# Udp connector listener packet loss multiworker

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

- `waterwall.udp_connector_listener_packet_loss_multiworker`

This case verifies a real UDP loopback hop across four workers using
  `PacketGenerator -> PacketsToStream -> UdpConnector` on the sender side and
  `UdpListener -> StreamToPackets -> PacketCounter` on the receiver side, with the packet-analysis report requiring
  zero loss.
