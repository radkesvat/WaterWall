# Http1 bidirectional roundtrip

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http1_bidirectional_roundtrip`

This case verifies that single-mode `HttpClient(http1)` and `HttpServer(http1)` can stream request and response bodies at the
  same time when chained directly.
