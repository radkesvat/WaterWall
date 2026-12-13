# Socks5 udp requires dynamic provider

## Topology

- `tcp-listener`: `TcpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.socks5_udp_requires_dynamic_provider`

The runtime must exit with status `1` and include the diagnostic `Socks5Server: could not resolve dynamic UDP provider`.

Contract exercised: Expected startup failure: `Socks5Server(udp=true)` behind a TCP-only `TcpListener` is rejected because the finalized
  preceding path has no dynamic `UdpListener`/`TcpUdpListener` provider.
