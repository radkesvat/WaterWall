# Udp listener packet bridge roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.91.0.1", "dest-ip": "10.91.0.2", "transport": "udp", "ttl": 64}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.91.0.1", "dest-ip": "10.91.0.2", "transport": "udp", "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_listener_packet_bridge_roundtrip`

This case verifies that `PacketsToStream -> UdpConnector -> UdpListener -> StreamToPackets` preserves packet integrity across
  a real UDP loopback transport while multiple workers create independent UDP peers against one shared listener socket.
