# Packet split upload

## Topology

- `sender` sends packets to `split`.
- `split` sends uploads to `receiver` and binds its return side to `idle`.
- `receiver` counts both source addresses. The passive `idle` sink sends no replies.

## Settings

Two workers send six ICMP packets in memory. Sending to the ordinary chained
neighbor instead of the selected upload entry would lose all six packets.
The native `waterwall.packetsplitstream_unit` also exercises downstream returns,
a private branch entry, startup refusal and both fatal Finish directions.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.packet_analysis_split_stream`
