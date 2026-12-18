# Ping packet pairs

## Topology

`PacketGenerator → PingClient → PingServer → Ping6Client → Ping6Server → PacketCounter`

## Settings

Both servers have replies enabled. The native UDP packet visits both pairs on
the same worker packet line, while the two replies return through the worker
queue. The report checks six native arrivals from two source addresses. The
native flow fixtures check each reply and its direction separately. No adapter
or external peer participates.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.packet_analysis_ping_pairs`
