# Socks5 noauth udp loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_udp_loopback`

This case verifies `Socks5Client(protocol=udp)` without credentials against `Socks5Server(no-auth=true, udp=true)`. The proxy
  control endpoint is a shared `TcpUdpListener`/`TcpUdpConnector` port, while the server returns a dedicated dynamic
  UDP relay port. The client must negotiate `UDP ASSOCIATE` over TCP and then send tester payloads to the returned relay
  endpoint, not the TCP control port.
