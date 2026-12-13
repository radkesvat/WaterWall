# GNS direct pair

## Topology

- `speedtest-client`: `SpeedTestClient` → `tou-client`
- `tou-client`: `GnsClient` → `tou-server`
- `tou-server`: `GnsServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `tou-client.send-rate=41943040`, `tou-server.send-rate=41943040`, `speedtest-server.json-summary=true`. GameNetworkingSockets sends at the fixed `send-rate`, which is set a little above the client's target of 300 megabits per second.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_gns_direct_pair`
