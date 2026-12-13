# Socks5 noauth dest protocol tcp loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_dest_protocol_tcp_loopback`

This case verifies `Socks5Client(protocol=dest_context->protocol)` preserves an incoming TCP destination protocol and performs
  a SOCKS5 `CONNECT` through shared `TcpUdpListener`/`TcpUdpConnector` proxy endpoints.
