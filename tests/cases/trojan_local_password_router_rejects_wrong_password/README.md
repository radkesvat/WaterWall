# Trojan local password router rejects wrong password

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

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.trojan_local_password_router_rejects_wrong_password`

The runtime must exit with status `1` and include the diagnostic `received finish before full response verification`.

Contract exercised: Negative case: verifies `Router` does not take a Trojan local-user route when the authenticated username matches but
  the configured password condition is wrong.
