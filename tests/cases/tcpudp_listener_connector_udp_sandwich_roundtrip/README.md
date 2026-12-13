# Tcpudp listener connector udp sandwich roundtrip

## Topology

- `tester-client`: `TesterClient` → `outer-udp-connector`
- `outer-udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `tcpudp-listener`: `TcpUdpListener` → `tcpudp-connector`
- `tcpudp-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `outer-udp-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tcpudp_listener_connector_udp_sandwich_roundtrip`
