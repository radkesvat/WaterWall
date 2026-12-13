# Tls handshake timeout slow drip

## Topology

- `tcp-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `protected-invalid`
- `protected-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `fallback-connector`: `TcpConnector` (terminal or independently bound endpoint)

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.tls_handshake_timeout_slow_drip`

Contract exercised: Uses a raw TCP probe to verify a TLS-looking slow-drip handshake is closed by `TlsServer`'s hard handshake deadline even
  though each byte arrives before the listener active-idle timeout.
