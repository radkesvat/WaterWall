# Socks5 noauth tcp loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_tcp_loopback`

This case verifies `Socks5Client` without credentials against `Socks5Server(no-auth=true)` across a real TCP proxy hop. The
  SOCKS request target is configured as `localhost` and resolved by
  `dns-behaviour: {"resolve": true, "strategy": "only-ipv4"}` before `Socks5Server` reaches the separate tester TCP listener
  through a `TcpConnector` using `dest_context`, so the case covers method `0x00` negotiation, client-side target
  resolution, and CONNECT target forwarding.
  It also proves `Socks5Server(udp=false)` remains valid behind a TCP-only listener and does not require a dynamic UDP
  provider.
