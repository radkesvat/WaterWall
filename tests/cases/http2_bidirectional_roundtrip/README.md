# Http2 bidirectional roundtrip

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http2_bidirectional_roundtrip`

This case verifies that direct HTTP/2 request and response DATA can overlap correctly through `HttpClient` and `HttpServer`.
