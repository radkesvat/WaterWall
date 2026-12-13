# Tls roundtrip

## Topology

- `tester-client`: `TesterClient` → `tls-client`
- `tls-client`: `TlsClient` → `tls-server`
- `tls-server`: `TlsServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tls-client.sni="tls.integration.test"`, `tls-server.sni="tls.integration.test"`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.tls_roundtrip`

This case verifies `TlsClient` and `TlsServer` chained directly with a self-signed test certificate, peer verification disabled
  on the client, SNI checked by the server, and streaming responses enabled so TLS traffic flows in both directions.
