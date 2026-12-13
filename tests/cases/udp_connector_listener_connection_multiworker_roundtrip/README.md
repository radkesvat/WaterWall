# Udp connector listener connection multiworker roundtrip

## Topology

- `tester-client`: `TesterClient` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_connector_listener_connection_multiworker_roundtrip`

This case verifies a stream-mode `TesterClient -> UdpConnector` and `UdpListener -> TesterServer` loopback across four workers
  using the full normal TesterClient/TesterServer payload corpus split into UDP-sized payloads by the tester nodes.
