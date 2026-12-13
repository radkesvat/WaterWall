# Tls tlslike oversized probe does not fallback

## Topology

- `tcp-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `protected-invalid`
- `protected-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-connector`: `TcpConnector` (terminal or independently bound endpoint)

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.tls_tlslike_oversized_probe_does_not_fallback`

Contract exercised: Uses a raw TCP probe and fallback sentinel to verify oversized TLS-looking first bytes do not cross the fallback branch.
