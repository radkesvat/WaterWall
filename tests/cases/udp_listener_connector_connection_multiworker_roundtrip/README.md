# Udp listener connector connection multiworker roundtrip

## Topology

- `tester-client`: `TesterClient` → `udp-connector-a`
- `udp-connector-a`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener-a`: `UdpListener` → `udp-connector-b`
- `udp-connector-b`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener-b`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_listener_connector_connection_multiworker_roundtrip`

This case verifies the same stream-mode full-payload corpus across a two-hop UDP path where the middle chain is
  `UdpListener -> UdpConnector`.
