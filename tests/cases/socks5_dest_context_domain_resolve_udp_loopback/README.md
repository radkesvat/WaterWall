# Socks5 dest context domain resolve udp loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `ip-router`
- `ip-router`: `Router` → `reject-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `reject-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `ip-router` also selects `target-connector` through its configured rules.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_dest_context_domain_resolve_udp_loopback`
