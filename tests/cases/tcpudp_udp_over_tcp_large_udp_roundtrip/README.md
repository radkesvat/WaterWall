# Tcpudp udp over tcp large udp roundtrip

## Topology

- `tester-client`: `TesterClient` → `outer-udp-connector`
- `outer-udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `tcpudp-listener`: `TcpUdpListener` → `select-transport`
- `select-transport`: `Router` sends UDP to `uot-client` and other traffic to `discard-stream`
- `discard-stream`: `BlackHole` (passive TCP default)
- `uot-client`: `UdpOverTcpClient` → `carrier-tcp-connector`
- `carrier-tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `carrier-tcp-listener`: `TcpListener` → `uot-server`
- `uot-server`: `UdpOverTcpServer` → `tcpudp-connector`
- `tcpudp-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `outer-udp-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tcpudp_udp_over_tcp_large_udp_roundtrip`

This case verifies that the same UDP-origin sandwich preserves iperf-sized UDP datagrams larger than the 1500-byte small-buffer
  path.

The request producer spaces its split sends by 5 ms so loopback carrier setup can
progress between sends. UdpListener intentionally drops new datagrams while the
connecting TcpConnector has propagated Pause; sending another request in that
window would test that drop policy instead of frame integrity. All nine chunks,
the 22,000-byte payload limit and the byte/order checks remain unchanged.
