# Trojan password tcp loopback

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
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tls-client.sni="trojan.integration.test"`, `tls-server.sni="trojan.integration.test"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.trojan_password_tcp_loopback`

This case verifies `TrojanClient(password=...) -> TlsClient -> TcpConnector` against
  `TcpListener -> TlsServer -> TrojanServer` using the real `AuthenticationClient -> AuthenticationServer` user database
  path. The Trojan TCP `CONNECT` target is configured as `localhost` and resolved by
  `dns-behaviour: {"resolve": true, "strategy": "only-ipv4"}` before the server reaches the separate tester TCP listener through
  `dest_context`.
