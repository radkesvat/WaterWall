# Tlsclient direct close probe

## Topology

- `plain-listener`: `TcpListener` → `tls-client`
- `tls-client`: `TlsClient` → `recording-relay`
- `recording-relay`: `TcpConnector` (terminal or independently bound endpoint)
- `verify-listener`: `TcpListener` → `verify-tls-client`
- `verify-tls-client`: `TlsClient` → `verify-recording-relay`
- `verify-recording-relay`: `TcpConnector` (terminal or independently bound endpoint)

## Settings

`tls-client.sni="tls.integration.test"`, `verify-tls-client.sni="tls.integration.test"`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.tlsclient_direct_close_probe`

Contract exercised: Uses a local TLS 1.2 peer behind a recording TCP relay to verify TlsClient direct-close policy: normal protected-side
  close emits no client alert, peer `close_notify` closes without a client response or FIN wait, corrupted records close
  promptly without a client alert, and certificate verification failure does not hang in shutdown.
