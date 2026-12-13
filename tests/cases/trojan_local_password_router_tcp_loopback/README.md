# Trojan local password router tcp loopback

## Topology

- `tester-client`: `TesterClient` → `trojan-client`
- `trojan-client`: `TrojanClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `trojan-server`
- `trojan-server`: `TrojanServer` → `password-router`
- `password-router`: `Router` → `reject-connector`
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `reject-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `password-router` also selects `target-connector` through its configured rules.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.trojan_local_password_router_tcp_loopback`

This case verifies `TrojanServer` local password allowlist mode accepts `settings.users`, records the matched local username and
  raw password on the line without a users database, and lets `Router` match both before forwarding to the tester TCP
  listener.
