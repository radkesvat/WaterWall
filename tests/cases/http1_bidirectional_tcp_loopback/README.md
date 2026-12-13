# Http1 bidirectional tcp loopback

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

- `waterwall.http1_bidirectional_tcp_loopback`

This case verifies the same HTTP/1.1 bidirectional body-streaming behavior across a real TCP loopback transport.
