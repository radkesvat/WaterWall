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

This single-worker case verifies all eleven request and response packets across
`PacketsToStream -> UdpConnector -> UdpListener -> StreamToPackets`. A 20 ms
delay between requests gives the listener time to publish each packet before
the next arrives. The [bridge fixture](../../unittests/tunnels/packet_bridges/README.md#ipv4-carrier-input)
checks drops during a burst separately.
