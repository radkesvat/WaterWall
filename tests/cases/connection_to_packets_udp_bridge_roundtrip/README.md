# Connection to packets udp bridge roundtrip

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `connection-to-packets`
- `connection-to-packets`: `ConnectionToPackets` → `packets-to-connection`
- `packets-to-connection`: `PacketsToConnection` → `select-transport`
- `select-transport`: `Router` sends UDP to `target-connector` and other traffic to `discard-other-transport`
- `discard-other-transport`: `BlackHole` (passive default)
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`connection-to-packets.mtu=1500`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.connection_to_packets_udp_bridge_roundtrip`
