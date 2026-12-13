# ENet roundtrip

## Topology

- `tester-client`: `TesterClient` → `enet-client`
- `enet-client`: `EnetClient` → `enet-server`
- `enet-server`: `EnetServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.enet_roundtrip`

This case verifies that `EnetClient` and `EnetServer` preserve stream integrity through their ENet datagram path.
