# Reality tcp sandwich

## Topology

- `speedtest-client`: `SpeedTestClient` → `reality-client`
- `reality-client`: `RealityClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `reality-server`
- `reality-server`: `RealityServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)
- `google-visitor`: `TcpConnector` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=16`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `reality-client.sni="google.com"`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_reality_tcp_sandwich`

This serial speed workload uses a live network endpoint. It requires the
configured endpoint and credentials and is excluded from deterministic runs.
