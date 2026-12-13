# Udp listener multiport socket connection multiworker roundtrip

## Topology

- `tester-client`: `TesterClient` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_listener_multiport_socket_connection_multiworker_roundtrip`

This case verifies the stream-mode full-payload corpus through `UdpListener` with the socket multiport backend and an
  integer connector destination port inside the listener's port range.
