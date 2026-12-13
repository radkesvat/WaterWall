# ENet disturber roundtrip

## Topology

- `tester-client`: `TesterClient` → `enet-client`
- `enet-client`: `EnetClient` → `disturber`
- `disturber`: `Disturber` → `enet-server`
- `enet-server`: `EnetServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.enet_disturber_roundtrip`

This case verifies that the ENet stream survives packet loss, duplication, simple reordering, and jitter injected in
  both directions by `Disturber` between the client and server peers.
