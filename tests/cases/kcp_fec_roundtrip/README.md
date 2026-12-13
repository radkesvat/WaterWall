# KCP fec roundtrip

## Topology

- `tester-client`: `TesterClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `kcp-server`
- `kcp-server`: `KcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.kcp_fec_roundtrip`

This case verifies the same KCP pair with Reed-Solomon FEC enabled on both peers.
