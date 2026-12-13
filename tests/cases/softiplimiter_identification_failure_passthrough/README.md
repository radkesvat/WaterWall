# Softiplimiter identification failure passthrough

## Topology

- `tester-client`: `TesterClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `soft-limiter`
- `soft-limiter`: `SoftIpLimiter` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.softiplimiter_identification_failure_passthrough`
