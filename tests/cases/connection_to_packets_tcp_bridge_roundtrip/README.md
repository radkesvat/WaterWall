# Connection to packets tcp bridge roundtrip

Exercises a fixed destination selected by ConnectionToPackets from JSON. TcpListener supplies only the incoming TCP source context; no SOCKS node or other node supplies its destination. The internal resolver must prepare the configured IPv4 address and port before the bridge opens the flow.

## Topology

- `tester-client`: `TesterClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `connection-to-packets`
- `connection-to-packets`: `ConnectionToPackets` → `packets-to-connection`
- `packets-to-connection`: `PacketsToConnection` → `select-transport`
- `select-transport`: `Router` sends TCP to `target-connector` and other traffic to `discard-other-transport`
- `discard-other-transport`: `BlackHole` (passive default)
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`connection-to-packets.target-address=10.90.0.2`, `connection-to-packets.port=9001`, `connection-to-packets.mtu=1500`. The separate multiworker TCP and UDP bridge cases retain dynamic SOCKS destination coverage.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.connection_to_packets_tcp_bridge_roundtrip`
