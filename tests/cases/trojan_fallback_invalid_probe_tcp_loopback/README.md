# Trojan fallback invalid probe tcp loopback

## Topology

- `tester-client`: `TesterClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `trojan-server`
- `trojan-server`: `TrojanServer` → `accepted-invalid`
- `accepted-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.trojan_fallback_invalid_probe_tcp_loopback`

This case verifies an unauthenticated plaintext probe that is not a complete Trojan password in the first payload is forwarded
  to the configured fallback branch with its bytes preserved instead of being hard-closed by `TrojanServer`.
