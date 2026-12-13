# Reality v2 roundtrip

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

- `waterwall.reality_v2_roundtrip`

This case verifies bidirectional Reality v2 operation through a local TLS 1.3 cover destination with automatic native
  `16384`-byte plaintext fragmentation, without depending on an external site.
