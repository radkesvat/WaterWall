# KCP fec disturber roundtrip

## Topology

- `tester-client`: `TesterClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `disturber`
- `disturber`: `Disturber` → `kcp-server`
- `kcp-server`: `KcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.kcp_fec_disturber_roundtrip`

This case verifies the same bidirectionally disturbed KCP path with Reed-Solomon FEC enabled on both peers.
