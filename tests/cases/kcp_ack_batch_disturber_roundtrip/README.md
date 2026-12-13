# KCP ACK batch disturber roundtrip

## Topology

- `tester-client`: `TesterClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `disturber`
- `disturber`: `Disturber` → `kcp-server`
- `kcp-server`: `KcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.kcp_ack_batch_disturber_roundtrip`

This case verifies that the KCP stream survives the same loss, duplication, reordering and jitter in
  both directions with `kcp-ack-batch: 32` on both peers, so ACKs leave in batches of 32 or on the interval update.
