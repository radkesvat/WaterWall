# Socks5 noauth udp router connector loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `relay-router`
- `relay-router`: `Router` → `reject-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `reject-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

Additional selection edges: `relay-router` also selects `proxy-connector` through its configured rules.

## Settings

`proxy-connector.balance-mode="packet"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_udp_router_connector_loopback`

This case verifies metadata-only `Router` selection initializes the proxy path for the SOCKS handshake, and that negotiated UDP
  relay authority survives Router's Init-time detected-protocol reset before reaching a packet-balanced
  `TcpUdpConnector`; the relay's dynamic `BND.PORT`, rather than the configured proxy port, is used.
