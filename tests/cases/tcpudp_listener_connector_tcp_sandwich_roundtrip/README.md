# Tcpudp listener connector tcp sandwich roundtrip

## Topology

- `tester-client`: `TesterClient` → `outer-tcp-connector`
- `outer-tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcpudp-listener`: `TcpUdpListener` → `tcpudp-connector`
- `tcpudp-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `outer-tcp-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tcpudp_listener_connector_tcp_sandwich_roundtrip`
