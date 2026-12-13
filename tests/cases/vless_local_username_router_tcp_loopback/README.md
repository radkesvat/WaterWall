# Vless local username router tcp loopback

## Topology

- `tester-client`: `TesterClient` → `vless-client`
- `vless-client`: `VlessClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `vless-server`
- `vless-server`: `VlessServer` → `password-router`
- `password-router`: `Router` → `reject-connector`
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `reject-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `password-router` also selects `target-connector` through its configured rules.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.vless_local_username_router_tcp_loopback`

This case verifies `VlessServer` local UUID allowlist mode accepts an object entry with `username`, records both username and
  canonical UUID password on the line, and lets `Router` match both before forwarding to the tester TCP listener.
