# Http websocket bidirectional roundtrip

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http_websocket_bidirectional_roundtrip`

This case verifies HTTP/1.1 WebSocket handshake plus bidirectional framed payload transport when the pair is chained directly.
