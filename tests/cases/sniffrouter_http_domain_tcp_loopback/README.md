# Sniffrouter http domain tcp loopback

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `sniff-router`
- `sniff-router`: `SniffRouter` → `default-invalid`
- `default-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `sniff-router` also selects `http-server` through its configured rules.

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.sniffrouter_http_domain_tcp_loopback`

This case verifies that `SniffRouter` parses an HTTP/1.1 Host header, matches a wildcard domain from a multi-domain route, and
  forwards to that route's target while the top-level fallback `next` points at an invalid connector. The route enables
  both HTTP and TLS detection to exercise the combined detection setting while matching HTTP.
