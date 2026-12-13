# Udp over tcp udp sandwich

## Topology

- `speedtest-client`: `SpeedTestClient` → `client-udp-connector`
- `client-udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `uot-client-udp-listener`: `UdpListener` → `uot-client`
- `uot-client`: `UdpOverTcpClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `uot-server-tcp-listener`: `TcpListener` → `uot-server`
- `uot-server`: `UdpOverTcpServer` → `server-udp-connector`
- `server-udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `speedtest-server-udp-listener`: `UdpListener` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="udp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=3800`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_udp_over_tcp_udp_sandwich`

Socket-level UDP loss is a diagnostic for this workload. The runner still
requires measured traffic in both directions, payload verification, successful
streams and a complete client report.
