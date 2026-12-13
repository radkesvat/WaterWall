# Shutdown production sequence

## Topology

- `tester-client`: `TesterClient` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener`: `UdpListener` → `datagram-encoder`
- `datagram-encoder`: `UdpOverTcpClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `datagram-decoder`
- `datagram-decoder`: `UdpOverTcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=2`.

## [Self-initiated shutdown](../../README.md#runner-verdicts)

- `waterwall.shutdown_production_sequence`

This case sets `WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1`. TesterClient must
report success for all workers and WaterWall must exit 0 without a signal
from the runner. Both must occur within the same deadline. A hung shutdown
fails even after a successful transfer.
