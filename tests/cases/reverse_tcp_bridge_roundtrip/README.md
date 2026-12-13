# Reverse tcp bridge roundtrip

## Topology

- `tester-client`: `TesterClient` → `bridge-client`
- `bridge-client`: `Bridge` → `reverse-client`
- `reverse-client`: `ReverseClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `reverse-server`
- `reverse-server`: `ReverseServer` → `bridge-server`
- `bridge-server`: `Bridge` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.reverse_tcp_bridge_roundtrip`

This case verifies `ReverseClient` and `ReverseServer` across a real TCP loopback transport while a paired `Bridge` links
  `TesterClient` to the reverse-server local side and `TesterServer` to the reverse-client local side.
