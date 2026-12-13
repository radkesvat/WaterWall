# Http2 request validation rejects mismatch

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.http2_request_validation_rejects_mismatch`

The runtime must exit with status `1` and include the diagnostic `HttpServer: HTTP/2 method mismatch`.

Contract exercised: Negative case: verifies that `HttpServer` rejects a direct HTTP/2 request whose method, path, and authority do not
  match its configured expectations.
