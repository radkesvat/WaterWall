# Packets stream bridge hard validation udp roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.96.0.1", "dest-ip": "10.96.0.2", "transport": "udp", "ttl": 64}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.96.0.1", "dest-ip": "10.96.0.2", "transport": "udp", "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.packets_stream_bridge_hard_validation_udp_roundtrip`

This case verifies the same `hard` validation path for valid IPv4/UDP packets, including UDP checksum verification.
