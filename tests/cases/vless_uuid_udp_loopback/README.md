# Vless uuid udp loopback

## Topology

- `tester-client`: `TesterClient` → `vless-client`
- `vless-client`: `VlessClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `vless-server`
- `vless-server`: `VlessServer` → `target-connector`
- `target-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `UdpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.vless_uuid_udp_loopback`

This case verifies `VlessClient(protocol=dest_context->protocol)` sends a plain VLESS v0 UDP request to `VlessServer`, validates
  the response header, wraps datagrams as `uint16_be length + payload`, and reaches a separate UDP tester listener
  through the local UUID allowlist mode.
