# Vless uuid tcp loopback

## Topology

- `tester-client`: `TesterClient` → `vless-client`
- `vless-client`: `VlessClient` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `vless-server`
- `vless-server`: `VlessServer` → `target-connector`
- `target-connector`: `TcpUdpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.vless_uuid_tcp_loopback`

This case verifies `VlessClient(uuid=...)` sends a plain VLESS v0 TCP request to `VlessServer`, validates the `00 00` response
  header, preserves an incoming TCP destination context, and reaches a separate tester TCP listener through the local
  UUID allowlist mode.
