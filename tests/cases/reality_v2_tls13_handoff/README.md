# Reality v2 tls13 handoff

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

- `waterwall.reality_v2_tls13_handoff`

Contract exercised: Forces TLS 1.3 with session tickets disabled and verifies an immediate bidirectional tester workload survives the
  REQUEST/ACK/CONFIRM transition. CONFIRM opens the protected chain and the original payload is delivered exactly once
  without relying on a post-handshake ticket.
