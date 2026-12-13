# Router domainresolver connector rule target tcp loopback

## Topology

- `tester-client`: `TesterClient` → `ingress-connector`
- `router`: `Router` → `default-connector`
- `ingress-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `ingress-listener`: `TcpListener` → `router`
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `default-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `router` also selects `target-connector` through its configured rules.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.router_domainresolver_connector_rule_target_tcp_loopback`
