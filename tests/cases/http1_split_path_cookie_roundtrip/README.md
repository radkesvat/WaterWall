# Http1 split path cookie roundtrip

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http1_split_path_cookie_roundtrip`

This case verifies alternate split metadata placement using path-carried IDs, cookie-carried direction markers, a header token,
  path-template cache values, and the `http1-split=true` compatibility alias.
