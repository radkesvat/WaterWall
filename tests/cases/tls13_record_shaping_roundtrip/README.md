# Tls13 record shaping roundtrip

## Topology

- `tester-client`: `TesterClient` → `tls-client`
- `tls-client`: `TlsClient` → `tls-server`
- `tls-server`: `TlsServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tls-client.sni="tls.integration.test"`, `tls-server.sni="tls.integration.test"`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tls13_record_shaping_roundtrip`

This case verifies bidirectional TLS 1.3 record shaping with fixed padding and delay values, including ordered deferred close after
  all accepted tester payload bytes have crossed both TLS senders.
