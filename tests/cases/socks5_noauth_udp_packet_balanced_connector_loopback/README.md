# Socks5 noauth udp packet balanced connector loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`proxy-connector.balance-mode="packet"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_udp_packet_balanced_connector_loopback`

This case verifies a dynamically negotiated SOCKS UDP relay remains authoritative even when the client-side `TcpUdpConnector`
  uses UDP packet balancing. It covers queued first payload replay as well as ordinary relay writes.
