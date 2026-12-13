# Sniffrouter non http tcp loopback

## Topology

- `tester-client`: `TesterClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `sniff-router`
- `sniff-router`: `SniffRouter` → `tester-server`
- `google-com-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `sniff-router` also selects `google-com-invalid` through its configured rules.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.sniffrouter_non_http_tcp_loopback`

This case verifies that `SniffRouter` sends non-HTTP first payload bytes to its normal `next` branch across a real TCP loopback
  transport; a configured `google.com` route points at an invalid local connector so accidental route selection fails.
