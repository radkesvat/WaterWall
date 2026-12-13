# Reality google roundtrip

## Topology

- `tester-client`: `TesterClient` → `reality-client`
- `reality-client`: `RealityClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `reality-server`
- `reality-server`: `RealityServer` → `tester-server`
- `google-visitor`: `TcpConnector` (terminal or independently bound endpoint)
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `reality-client.sni="google.com"`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.reality_google_roundtrip`

This live-network case runs in the external lane. Select the `live_network` input for a manual CI run. Endpoint availability affects the result.

This case verifies `TesterClient -> RealityClient -> TcpConnector` and `TcpListener -> RealityServer -> TesterServer` across a
  real TCP loopback hop while the Reality visitor branch handshakes with `google.com:443`.
