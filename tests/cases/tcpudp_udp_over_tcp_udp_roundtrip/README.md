# Tcpudp udp over tcp udp roundtrip

## Topology

- `tester-client`: `TesterClient` → `outer-udp-connector`
- `outer-udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `tcpudp-listener`: `TcpUdpListener` → `select-transport`
- `select-transport`: `Router` sends UDP to `uot-client` and other traffic to `discard-stream`
- `discard-stream`: `BlackHole` (passive TCP default)
- `uot-client`: `UdpOverTcpClient` adds each datagram length → `write-line-mark`
- `write-line-mark`: `HeaderClient` prefixes the TCP stream once with the configured 16-byte line mark → `carrier-tcp-connector`
- `carrier-tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `carrier-tcp-listener`: `TcpListener` → `read-line-mark`
- `read-line-mark`: `HeaderServer` restores the line mark and keeps TCP → `route-marked-stream`
- `route-marked-stream`: `Router` matches both TCP and the configured mark, then sends the stream to `uot-server`
- `discard-unmarked-stream`: `BlackHole` (passive default)
- `uot-server`: `UdpOverTcpServer` → `tcpudp-connector`
- `tcpudp-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `outer-udp-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tcpudp_udp_over_tcp_udp_roundtrip`

This case verifies that a UDP-origin line through the same UdpOverTcp carrier re-enters `TcpUdpConnector` as UDP.

The client spaces datagrams by 5 ms, matching the large-UDP fixture. Carrier
connection setup can pause the source UDP listener, which discards incoming
datagrams while paused. Pacing gives the carrier time to connect before the next
datagram and avoids the missing-chunk failure seen with the default 1 ms spacing
during parallel CI runs.
