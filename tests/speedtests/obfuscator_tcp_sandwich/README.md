# Obfuscator tcp sandwich

## Topology

- `speedtest-client`: `SpeedTestClient` → `client-to-obfuscator`
- `client-to-obfuscator`: `TcpConnector` (terminal or independently bound endpoint)
- `obfuscator-listener`: `TcpListener` → `obfuscator-client`
- `obfuscator-client`: `ObfuscatorClient` → `obfuscator-server`
- `obfuscator-server`: `ObfuscatorServer` → `obfuscator-to-server`
- `obfuscator-to-server`: `TcpConnector` (terminal or independently bound endpoint)
- `speedtest-server-listener`: `TcpListener` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_obfuscator_tcp_sandwich`
