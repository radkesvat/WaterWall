# Vless fallback invalid probe tcp loopback

## Topology

- `tester-client`: `TesterClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `vless-server`
- `vless-server`: `VlessServer` → `accepted-invalid`
- `accepted-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.vless_fallback_invalid_probe_tcp_loopback`

This case verifies an unauthenticated plaintext probe that does not provide the complete VLESS UUID in the first payload is
  forwarded to the configured fallback branch with its bytes preserved instead of being hard-closed by `VlessServer`.
