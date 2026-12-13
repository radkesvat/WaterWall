# Vless uuid domain tcp loopback

## Topology

- `tester-client`: `TesterClient` → `vless-client`
- `vless-client`: `VlessClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `vless-server`
- `vless-server`: `VlessServer` → `target-connector`
- `target-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.vless_uuid_domain_tcp_loopback`

This case verifies the same VLESS TCP path when the preserved destination context is a domain name, including keeping the
  decoded destination port intact before `TcpUdpConnector` resolves and connects.
