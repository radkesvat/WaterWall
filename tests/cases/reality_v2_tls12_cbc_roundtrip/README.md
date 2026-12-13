# Reality v2 tls12 cbc roundtrip

## Topology

- `tester-client`: `TesterClient` → `reality-client`
- `reality-client`: `RealityClient` → `reality-connector`
- `reality-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `reality-listener`: `TcpListener` → `reality-server`
- `reality-server`: `RealityServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)
- `cover-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `cover-listener`: `TcpListener` → `cover-tls-server`
- `cover-tls-server`: `TlsServer` → `cover-server`
- `cover-server`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `reality-client.sni="tls.integration.test"`, `tester-server.streaming-response=true`, `cover-tls-server.sni="tls.integration.test"`, `cover-server.mode="passive"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.reality_v2_tls12_cbc_roundtrip`

Contract exercised: Forces `ECDHE-RSA-AES128-SHA` to exercise TLS 1.2 CBC explicit-IV generation,
  block-aligned camouflage sizing, encrypted inner lengths, and filler validation in both directions on four workers.
