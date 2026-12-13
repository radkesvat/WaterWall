# Tls fallback plaintext probe tcp loopback

## Topology

- `tester-client`: `TesterClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `protected-invalid`
- `protected-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tls_fallback_plaintext_probe_tcp_loopback`

This case verifies that plaintext first bytes reaching `TlsServer` over a real TCP loopback hop are forwarded to the configured
  fallback branch with the original bytes preserved, while the protected TLS branch points at an invalid connector.
