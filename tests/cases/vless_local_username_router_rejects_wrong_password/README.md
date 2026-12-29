# Vless local username router rejects wrong password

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

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.vless_local_username_router_rejects_wrong_password`

The runtime must exit with status `1` and include the diagnostic `received finish before full response verification`.

The authenticated VLESS username matches, but the UUID password condition fails.
The default connector dials a closed loopback port. Both testers use one
chunk so later writes cannot race the rejection and turn the expected Finish
into a socket error. An incorrect rule match reaches `TesterServer` and
completes the exchange, which fails this negative test.
