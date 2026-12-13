# Trojan sha224 dest protocol tcp loopback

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
- `target-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tls-client.sni="trojan.integration.test"`, `tls-server.sni="trojan.integration.test"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.trojan_sha224_dest_protocol_tcp_loopback`

This case verifies `TrojanClient(sha224=..., protocol=dest_context->protocol)` sends the precomputed SHA-224 password digest,
  preserves an incoming TCP destination context, and completes a Trojan TCP `CONNECT` through TLS.
