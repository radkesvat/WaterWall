# Softiplimiter trojan tcp loopback

## Topology

- `tester-client`: `TesterClient` → `trojan-client`
- `trojan-client`: `TrojanClient` → `tls-client`
- `tls-client`: `TlsClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `soft-limiter`
- `soft-limiter`: `SoftIpLimiter` → `trojan-server`
- `trojan-server`: `TrojanServer` → `target-connector`
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tls-client.sni="trojan.integration.test"`, `tls-server.sni="trojan.integration.test"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.softiplimiter_trojan_tcp_loopback`
