# Http1 split roundtrip

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http1_split_roundtrip`

This case verifies that `HttpClient(http1-mode=split)` opens separate upload/download HTTP/1.1 requests, that
  `HttpServer(http1-mode=split)` pairs them by query ID, direction and token, and that the merged logical stream preserves the
  tester payload sequence across all workers.
