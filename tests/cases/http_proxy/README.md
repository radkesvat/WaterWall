# Http proxy

## Topology

- `auth-client`: `AuthenticationClient` → `auth-db`
- `auth-db`: `AuthenticationServer` (terminal or independently bound endpoint)
- `http-listener`: `TcpListener` → `http-proxy`
- `http-proxy`: `HttpProxyServer` → `http-out`
- `http-out`: `TcpConnector` (terminal or independently bound endpoint)
- `authenticated-listener`: `TcpListener` → `authenticated-proxy`
- `authenticated-proxy`: `HttpProxyServer` → `authenticated-out`
- `authenticated-out`: `TcpConnector` (terminal or independently bound endpoint)
- `route-listener`: `TcpListener` → `route-proxy`
- `route-proxy`: `HttpProxyServer` → `route-selector`
- `route-selector`: `Router` → `route-failure`
- `route-out`: `TcpConnector` (terminal or independently bound endpoint)
- `route-failure`: `TcpConnector` (terminal or independently bound endpoint)
- `socks-listener`: `TcpListener` → `socks-server`
- `socks-server`: `Socks5Server` → `socks-out`
- `socks-out`: `TcpConnector` (terminal or independently bound endpoint)
- `local-listener`: `TcpListener` → `local-proxy`
- `local-proxy`: `HttpProxyServer` → `local-router`
- `local-router`: `Router` → `local-out`
- `local-route-out`: `TcpConnector` (terminal or independently bound endpoint)
- `local-out`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-local-listener`: `TcpListener` → `fallback-local`
- `fallback-local`: `HttpProxyServer` → `fallback-local-protected`
- `fallback-local-protected`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-local-service`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-tracked-listener`: `TcpListener` → `fallback-tracked`
- `fallback-tracked`: `HttpProxyServer` → `fallback-tracked-protected`
- `fallback-tracked-protected`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-tracked-service`: `TcpConnector` (terminal or independently bound endpoint)

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

Additional selection edges: `route-selector` also selects `route-out` through its configured rules; `local-router` also selects `local-route-out` through its configured rules.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.http_proxy_acceptance`
