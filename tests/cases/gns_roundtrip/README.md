# GNS roundtrip

## Topology

- `tester-client`: `TesterClient` → `gns-client`
- `gns-client`: `GnsClient` → `gns-server`
- `gns-server`: `GnsServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.gns_roundtrip`

This case verifies that `GnsClient` and `GnsServer` preserve stream integrity through their GameNetworkingSockets datagram path. Both nodes set `send-rate` to 10485760 bytes per second: GameNetworkingSockets sends at a fixed rate, and at the default of 262144 the tester's largest chunks would not finish before its watchdog.
