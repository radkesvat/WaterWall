# KCP roundtrip

## Topology

- `tester-client`: `TesterClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `kcp-server`
- `kcp-server`: `KcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.kcp_roundtrip`

This case verifies that `KcpClient` and `KcpServer` preserve stream integrity through their KCP datagram path.
