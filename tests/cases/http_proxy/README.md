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

Ordinary HTTP uses one exchange per connection. The origin checks for
`Connection: close` on each forwarded request. The client checks the same
header on the final response and waits for EOF. A pipelined CONNECT must
never open a tunnel. During a slow response, the probe pipelines a request
for a different origin or a second upload. Only the first request may reach
an origin. The probe then sends the upload on a fresh connection and checks
its digest.

The connection-limit case holds the first response at the origin while a
second connection requests admission. It releases the response and checks
that a fresh connection can use the account. CONNECT and fallback keep
relaying bytes on the original connection.

Additional selection edges: `route-selector` also selects `route-out` through its configured rules; `local-router` also selects `local-route-out` through its configured rules.

## Opening failures

The acceptance probe reserves a loopback port without listening. GET and
POST, including an unfinished upload, must receive one empty 502 and EOF.
CONNECT keeps its early 200. The routed GET still reaches a working origin.

The [Linux namespace test](open_failures.py) builds a separate configuration.
Local DNS returns the same delayed IPv4 address to a connector bound to
`::1`. The client must see 502 on the direct path and through a Router that
selects by port or by the first HTTP bytes. A listening fallback catches
any missed route. A numeric IPv6 request on each path tests a real refusal.
The same port then accepts requests and resets before any response, after
103 or during a 200 body. No reset may produce another status.

When available, the test includes tracked users and both SpeedLimit modes.
Pause permits 502. Drop and a quota abort must close without a response.
The next request from the exhausted account must receive 407.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.http_proxy_acceptance`
- `waterwall.http_proxy_open_failures` (Linux)
