# Trojan password udp loopback

## Topology

- `auth-client`: `AuthenticationClient` → `auth-db`
- `auth-db`: `AuthenticationServer` (terminal or independently bound endpoint)
- `tester-client`: `TesterClient` → `trojan-client`
- `trojan-client`: `TrojanClient` → `tls-client`
- `tls-client`: `TlsClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `tls-server`
- `tls-server`: `TlsServer` → `trojan-server`
- `trojan-server`: `TrojanServer` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tls-client.sni="trojan.integration.test"`, `tls-server.sni="trojan.integration.test"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.trojan_password_udp_loopback`

This case verifies `TrojanClient(protocol=udp)` authenticates with a raw password, sends Trojan `UDP ASSOCIATE` over the TLS/TCP
  carrier, wraps UDP datagrams as Trojan UDP packets, and reaches a separate UDP tester listener.
