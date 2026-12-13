# KCP disturber roundtrip

## Topology

- `tester-client`: `TesterClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `disturber`
- `disturber`: `Disturber` → `kcp-server`
- `kcp-server`: `KcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.kcp_disturber_roundtrip`

This case verifies that the KCP stream survives packet loss, duplication, simple reordering, and jitter injected in
  both directions by `Disturber` between the client and server peers.
