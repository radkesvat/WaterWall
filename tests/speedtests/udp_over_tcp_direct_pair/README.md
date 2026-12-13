# Udp over tcp direct pair

## Topology

- `speedtest-client`: `SpeedTestClient` → `uot-client`
- `uot-client`: `UdpOverTcpClient` → `uot-server`
- `uot-server`: `UdpOverTcpServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="udp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=3800`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_udp_over_tcp_direct_pair`
