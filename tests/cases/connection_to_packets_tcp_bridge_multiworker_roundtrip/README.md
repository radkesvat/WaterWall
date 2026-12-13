# Connection to packets tcp bridge multiworker roundtrip

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `connection-to-packets`
- `connection-to-packets`: `ConnectionToPackets` → `packets-to-connection`
- `packets-to-connection`: `PacketsToConnection` → `select-transport`
- `select-transport`: `Router` sends TCP to `target-connector` and other traffic to `discard-other-transport`
- `discard-other-transport`: `BlackHole` (passive default)
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`connection-to-packets.mtu=1500`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.connection_to_packets_tcp_bridge_multiworker_roundtrip`
