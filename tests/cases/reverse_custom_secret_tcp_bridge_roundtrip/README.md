# Reverse custom secret tcp bridge roundtrip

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

- `waterwall.reverse_custom_secret_tcp_bridge_roundtrip`

This case verifies the same reverse TCP bridge path when `ReverseClient` and `ReverseServer` use matching
  `reverse-secret-length` and `reverse-secret` settings.
