# Udp listener multiport socket packet loss multiworker

## Topology

- `packet-generator`: `PacketGenerator` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `packet-counter`
- `packet-counter`: `PacketCounter` (terminal or independently bound endpoint)

## Settings

Schedule 64 packets 100 ms apart (`duration-ms=6300`) and report at
7400 ms. The generator uses one clock across all workers. Give the
listener time to start before a second packet comes due. A catch-up
burst can reach the UDP socket during a StreamToPackets input hold. The
[bridge fixture](../../unittests/tunnels/packet_bridges/README.md#ipv4-carrier-input)
checks that drop separately.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.udp_listener_multiport_socket_packet_loss_multiworker`

This case verifies `UdpListener` with the socket multiport backend across four workers while a bridged Layer-4 `UdpConnector`
  sends to an integer destination port inside the listener's port range, with zero packet loss required.
