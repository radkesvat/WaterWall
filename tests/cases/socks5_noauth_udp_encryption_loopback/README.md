# Socks5 noauth udp encryption loopback

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `encryption-client`
- `encryption-client`: `EncryptionClient` → `proxy-connector`
- `proxy-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpUdpListener` → `encryption-server`
- `encryption-server`: `EncryptionServer` → `socks5-server`
- `socks5-server`: `Socks5Server` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.socks5_noauth_udp_encryption_loopback`

This case verifies the same dynamic relay behavior through
  `Socks5Client -> EncryptionClient -> TcpUdpConnector` and
  `TcpUdpListener -> EncryptionServer -> Socks5Server`. This guards that dynamic UDP ingress and replies traverse the
  normal encrypted chain instead of bypassing its middle tunnels.
