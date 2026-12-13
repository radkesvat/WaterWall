# Bgp4 tcp splice roundtrip

## Topology

- `speedtest-client`: `TesterClient` → `client-to-bgp4-client`
- `client-to-bgp4-client`: `TcpConnector` (terminal or independently bound endpoint)
- `bgp4-client-listener`: `TcpListener` → `bgp4-client`
- `bgp4-client`: `Bgp4Client` → `bgp4-client-to-bgp4-server`
- `bgp4-client-to-bgp4-server`: `TcpConnector` (terminal or independently bound endpoint)
- `bgp4-server-listener`: `TcpListener` → `bgp4-server`
- `bgp4-server`: `Bgp4Server` → `bgp4-server-to-speedtest-server`
- `bgp4-server-to-speedtest-server`: `TcpConnector` (terminal or independently bound endpoint)
- `speedtest-server-listener`: `TcpListener` → `speedtest-server`
- `speedtest-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.allow-early-response=true`, `speedtest-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.bgp4_tcp_splice_roundtrip` — WATERWALL_TEST_SPLICE=true.
- `waterwall.bgp4_tcp_no_splice_roundtrip` — WATERWALL_TEST_SPLICE=false.
