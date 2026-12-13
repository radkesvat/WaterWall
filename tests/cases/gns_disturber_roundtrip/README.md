# GNS disturber roundtrip

## Topology

- `tester-client`: `TesterClient` → `gns-client`
- `gns-client`: `GnsClient` → `disturber`
- `disturber`: `Disturber` → `gns-server`
- `gns-server`: `GnsServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.gns_disturber_roundtrip`

This case verifies that the GNS stream survives packet loss, duplication, simple reordering, and jitter injected in
  both directions by `Disturber` between the client and server peers.
