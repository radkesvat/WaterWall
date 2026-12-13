# Trojan dest protocol udp loopback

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

- `waterwall.trojan_dest_protocol_udp_loopback`

This case verifies `TrojanClient(protocol=dest_context->protocol)` preserves an incoming UDP destination context and completes
  Trojan UDP packet wrapping/unwrapping through `TrojanServer`.
