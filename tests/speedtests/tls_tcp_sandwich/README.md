# Tls tcp sandwich

## Topology

- `speedtest-client`: `SpeedTestClient` → `tls-client`
- `tls-client`: `TlsClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `tls-client.sni="tls.integration.test"`, `tls-server.sni="tls.integration.test"`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_tls_tcp_sandwich`
