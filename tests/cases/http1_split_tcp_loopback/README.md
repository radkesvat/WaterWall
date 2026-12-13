# Http1 split tcp loopback

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http1_split_tcp_loopback`

This case verifies the split HTTP/1.1 transport across real TCP loopback sockets, including a custom upload method, separate
  upload/download paths, a header-carried pair ID, query-carried direction, cookie-carried token, and cache-bypass
  query parameter generation.
